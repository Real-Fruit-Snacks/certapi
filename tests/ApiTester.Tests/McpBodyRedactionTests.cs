using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi mcp --redact-pii</c> and <c>--redact-regex</c> look at an answer as it reads, whatever
/// charset, compression or form it comes in. What cannot be read is left out.</summary>
public sealed class McpBodyRedactionTests : IDisposable
{
    private const string Harmless = """{"name":"kept José"}""";
    private const string Json = """{"name":"kept José","password":"SYNTHVALUE","mail":"person@example.test","drink":"un café noir"}""";
    private static readonly string[] Hidden = ["SYNTHVALUE", "person@example.test", "café"];

    private readonly CliFolder _folder = new();
    public void Dispose() => _folder.Dispose();

    private sealed record Sent(string What, byte[] Body, string Type, params string[] Encodings);

    private static byte[] Gzip(byte[] body)
    {
        using var packed = new MemoryStream();
        using (var gzip = new GZipStream(packed, CompressionMode.Compress, true)) gzip.Write(body);
        return packed.ToArray();
    }

    private static byte[] Unzipped(byte[] body)
    {
        while (body is [0x1F, 0x8B, ..])
        {
            using var plain = new MemoryStream();
            using (var gzip = new GZipStream(new MemoryStream(body), CompressionMode.Decompress)) gzip.CopyTo(plain);
            body = plain.ToArray();
        }
        return body;
    }

    /// <summary>The text in every charset, whole and as a file in a form, as it is and compressed in each way.</summary>
    private static List<Sent> Table(string text)
    {
        var sent = new List<Sent>();
        foreach (var (name, charset) in new (string, Encoding)[]
        {
            ("utf-8", new UTF8Encoding(false)), ("iso-8859-1", Encoding.Latin1), ("utf-16", new UnicodeEncoding(false, false)), ("utf-32", new UTF32Encoding(false, false))
        })
            foreach (bool form in new[] { false, true })
            {
                byte[] body = charset.GetBytes(text);
                string type = "application/json; charset=" + name, what = name + (form ? ", in a form" : "");
                if (form)
                {
                    body = [.. Encoding.ASCII.GetBytes($"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: {type}\r\n\r\n"), .. body, .. "\r\n--b--\r\n"u8];
                    type = "multipart/form-data; boundary=b";
                }
                sent.Add(new(what, body, type));
                sent.Add(new(what + ", gzip", Gzip(body), type, "gzip"));
                sent.Add(new(what + ", gzip twice", Gzip(Gzip(body)), type, "gzip", "gzip"));
                sent.Add(new(what + ", gzip and identity", Gzip(body), type, "gzip", "identity"));
            }
        return sent;
    }

    private static StreamsKit.Peer Site(List<Sent> table) => new(async (stream, ct) =>
    {
        var sent = table[int.Parse(Regex.Match((await StreamsKit.HeadAsync(stream, ct)).Split(' ')[1], @"\d+$").Value)];
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {sent.Type}\r\n" + string.Concat(sent.Encodings.Select(e => $"Content-Encoding: {e}\r\n")) +
            $"Content-Length: {sent.Body.Length}\r\nConnection: close\r\n\r\n"), ct);
        await stream.WriteAsync(sent.Body, ct);
    });

    private string Log => _folder.File("audit.jsonl");

    private McpCommand.BuiltMcpServer Server(McpDlpOptions options, string? workspace = null, string? cassette = null, long maxBody = 1 << 20) =>
        McpCommand.BuildFull(null, new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10, includeLocalMachine: false, workspace, noAutoToken: true,
            new CliServices { WorkingDirectory = _folder.File(""), LiveStatePath = _folder.File("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
            TextWriter.Null, new TransportOverrides(), notifier: null, maxBody: maxBody, recordCassettePath: cassette, auditLog: McpAuditLog.Open(Log), dlpPolicy: McpDlpPolicy.Create(options));

    private static JsonNode Call(McpCommand.BuiltMcpServer server, string tool, object arguments)
    {
        using var given = JsonDocument.Parse(JsonSerializer.Serialize(arguments));
        return JsonNode.Parse(server.Tools.Single(t => t.Name == tool).Handler(given.RootElement).Json)!;
    }

    private static JsonNode Get(McpCommand.BuiltMcpServer server, StreamsKit.Peer site, int at = 0) => Call(server, "send_request", new { method = "GET", url = $"{site.Http()}{at}" });

    private static byte[] Body(JsonNode answer) =>
        answer["bodyBase64"] is { } bytes ? Convert.FromBase64String(bytes.GetValue<string>()) : Encoding.UTF8.GetBytes(answer["body"]?.GetValue<string>() ?? "");

    /// <summary>What can be read of it: é is another byte in each charset, so one of them at a time.</summary>
    private static string[] Readings(byte[] body) =>
        [Encoding.UTF8.GetString(Unzipped(body)).Replace("\0", ""), Encoding.Latin1.GetString(Unzipped(body)).Replace("\0", "")];

    private static readonly McpDlpOptions Both = new() { RedactPii = true, RedactRegexPatterns = ["café"] }, PiiOnly = new() { RedactPii = true };

    [Theory]
    [InlineData("send_request")]
    [InlineData("run_saved")]
    public void Nothing_that_is_to_be_hidden_comes_through(string tool)
    {
        var table = Table(Json);
        using var site = Site(table);
        // Saved with the compression left on, a request brings any body as it was sent.
        _folder.Save([.. table.Select((_, i) => ($"r{i}", new RequestModel { Method = "GET", BaseUrl = $"{site.Http()}{i}", Transport = new() { Decompress = false } }))]);
        var server = Server(Both, _folder.Workspace);

        var wrong = new List<string>();
        for (int i = 0; i < table.Count; i++)
        {
            string[] shown = Readings(Body(tool == "run_saved" ? Call(server, tool, new { path = $"r{i}" }) : Get(server, site, i)));
            if (shown.Any(s => Hidden.Any(s.Contains)) || !shown.Any(s => s.Contains("kept José"))) wrong.Add($"{table[i].What}: {shown[0]}");
        }
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
        var log = File.ReadAllLines(Log).Where(l => l.Length > 0).ToList();
        Assert.Equal(table.Count, log.Count);
        Assert.All(log, line => Assert.Contains("\"redacted\":true", line));
        Assert.Equal(table.Count, JsonNode.Parse(server.Tracker.BuildStatsJson(new AppState(), new McpResponseCache()).ToJsonString())!["redactedOutputs"]!.GetValue<int>());
    }

    [Fact]
    public void An_answer_without_any_keeps_its_bytes()
    {
        var table = Table(Harmless);
        using var site = Site(table);
        var plain = Server(new McpDlpOptions());
        var redacting = Server(Both);
        for (int i = 0; i < table.Count; i++)
            Assert.True(Body(Get(plain, site, i)).AsSpan().SequenceEqual(Body(Get(redacting, site, i))), table[i].What);
        Assert.All(File.ReadAllLines(Log).Where(l => l.Length > 0), line => Assert.Contains("\"redacted\":false", line));
    }

    /// <summary>Personal data is ASCII, and found without knowing the charset. A pattern of one's own can name
    /// any character.</summary>
    [Fact]
    public void A_body_in_an_unknown_charset_is_left_out_when_a_pattern_has_to_read_it()
    {
        var table = new List<Sent>
        {
            new("not named", Encoding.Latin1.GetBytes(Json), "application/json"),
            new("not read here", Encoding.Latin1.GetBytes(Json), "application/json; charset=shift_jis"),
        };
        using var site = Site(table);
        for (int i = 0; i < table.Count; i++)
        {
            var left = Get(Server(Both), site, i);
            Assert.Null(left["body"]);
            Assert.Null(left["bodyBase64"]);
            Assert.Contains("so it is left out", left["notes"]!.ToJsonString());

            string shown = Readings(Body(Get(Server(new() { RedactPii = true }), site, i)))[1];
            Assert.Contains("kept José", shown);
            Assert.DoesNotContain("person@example.test", shown);
            Assert.DoesNotContain("SYNTHVALUE", shown);
        }
    }

    private static ApiResponse Answer(byte[] body, string type, bool cut = false, params string[] encodings) => new()
    {
        StatusCode = 200, Body = body, ContentType = type, BodyTruncated = cut,
        Headers = [new("Content-Type", type), .. encodings.Select(e => new KeyValuePair<string, string>("Content-Encoding", e))]
    };

    private static ApiResponse? Redacted(ApiResponse answer, McpDlpOptions? options = null, long most = 1 << 20) =>
        McpDlpPolicy.Create(options ?? Both).RedactBody(answer, most, out _);

    /// <summary>One value at a time, in every charset under right and wrong names, compressed or not, whole or
    /// cut off: it is gone, or the body is.</summary>
    [Fact]
    public void The_value_is_gone_or_the_body_is_left_out()
    {
        var utf16 = new UnicodeEncoding(false, false);
        var (big16, utf32) = (new UnicodeEncoding(true, false), new UTF32Encoding(false, false));
        var charsets = new (string What, Func<string, byte[]> Bytes, string Type, bool Right)[]
        {
            ("UTF-8", Encoding.UTF8.GetBytes, "application/json", true),
            ("UTF-8 with a mark", t => [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(t)], "application/json", true),
            ("UTF-8 as Latin-1", Encoding.UTF8.GetBytes, "application/json; charset=iso-8859-1", true),
            ("UTF-8 as UTF-16", Encoding.UTF8.GetBytes, "application/json; charset=utf-16", true),
            ("UTF-16 with a mark", t => [0xFF, 0xFE, .. utf16.GetBytes(t)], "application/json; charset=utf-16", true),
            ("UTF-16 with a mark as Latin-1", t => [0xFF, 0xFE, .. utf16.GetBytes(t)], "application/json; charset=iso-8859-1", true),
            ("UTF-16BE with a mark", t => [0xFE, 0xFF, .. big16.GetBytes(t)], "application/json", true),
            ("UTF-16", utf16.GetBytes, "application/json; charset=utf-16", true),
            ("UTF-16BE", big16.GetBytes, "application/json; charset=utf-16", true),
            ("UTF-16 without a name", utf16.GetBytes, "application/json", true),
            ("UTF-16 as Latin-1", utf16.GetBytes, "application/json; charset=iso-8859-1", true),
            ("UTF-16 as UTF-8", utf16.GetBytes, "application/octet-stream; charset=utf-8", true),
            ("UTF-32", utf32.GetBytes, "application/json; charset=utf-32", true),
            ("UTF-32 without a name", utf32.GetBytes, "application/json", true),
            ("UTF-16 with half a character in it", t => [0xFF, 0xFE, .. utf16.GetBytes(t), 0, 0xD8, .. utf16.GetBytes("end")], "application/json; charset=iso-8859-1", false),
            ("UTF-16 with an ESC", t => [0xFF, 0xFE, .. utf16.GetBytes(t + "\u001b[0m")], "application/json; charset=iso-8859-1", false),
            ("Latin-1", Encoding.Latin1.GetBytes, "application/json; charset=iso-8859-1", true),
            ("Latin-1 without a name", Encoding.Latin1.GetBytes, "application/json", false),
            ("Latin-1 as UTF-16", Encoding.Latin1.GetBytes, "application/json; charset=utf-16", false),
            ("Latin-1 with a NUL", t => Encoding.Latin1.GetBytes(t + "\0"), "application/json; charset=iso-8859-1", false),
        };
        var wrong = new List<string>();
        foreach (var (options, field, value) in new[]
        {
            (Both, "password", "SYNTHVALUE"), (Both, "a", "person@example.test"), (Both, "a", "123-45-6789"), (Both, "a", "un café noir"),
            (PiiOnly, "password", "SYNTHVALUE"), (PiiOnly, "a", "person@example.test"),
        })
            foreach (var (what, bytes, type, right) in charsets)
                foreach (string pad in new[] { "", " " })
                    foreach (int packed in new[] { 0, 1, 2 })
                        foreach (int cut in new[] { 0, 1, 2, 3 })
                        {
                            byte[] body = bytes($"{{\"{field}\":\"{value}\",\"b\":\"kept\"}}{pad}" + (what.StartsWith("Latin") ? "é" : "文文"));
                            for (int i = 0; i < packed; i++) body = Gzip(body);
                            var shown = Redacted(Answer(body[..^cut], type, cut > 0, [.. Enumerable.Repeat("gzip", packed)]), options);
                            string[] read = shown is null ? [] : Readings(shown.Body);
                            if (read.Any(r => r.Contains(value)) || (right && (packed == 0 || cut == 0) && !read.Any(r => r.Contains("kept"))))
                                wrong.Add($"{value}, {(options == Both ? "" : "without a pattern, ")}{what}{(pad == "" ? "" : ", padded")}, compressed {packed} times, cut by {cut}: {(shown is null ? "left out" : read[0])}");
                        }
        Assert.True(wrong.Count == 0, wrong.Count + "\n" + string.Join("\n", wrong.Take(20)));
    }

    /// <summary>The name of a field is a credential's before a pattern changes it.</summary>
    [Fact]
    public void A_pattern_does_not_hide_the_name_of_a_credential_from_the_search()
    {
        byte[] form = "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSYNTHVALUE\r\n--b--\r\n"u8.ToArray();
        using var site = Site([new("a form", form, "multipart/form-data; boundary=b")]);
        string cassette = _folder.File("s.certsnap");
        var answer = Get(Server(new() { RedactRegexPatterns = ["password"] }, cassette: cassette), site);
        Assert.Contains("form-data", answer["body"]!.GetValue<string>());
        Assert.DoesNotContain("SYNTHVALUE", answer.ToJsonString());
        Assert.DoesNotContain("SYNTHVALUE", Encoding.UTF8.GetString(CassetteArchive.DecodeResponseBodyBytes(Assert.Single(CassetteArchive.Load(cassette).Entries))));
    }

    /// <summary>What comes after the end of compressed data, and data without an end, was not looked through.</summary>
    [Fact]
    public void A_body_that_is_not_one_piece_of_compressed_data_is_left_out()
    {
        static byte[] Deflate(byte[] body, bool zlib)
        {
            using var packed = new MemoryStream();
            using (Stream s = zlib ? new ZLibStream(packed, CompressionMode.Compress, true) : new DeflateStream(packed, CompressionMode.Compress, true)) s.Write(body);
            return packed.ToArray();
        }
        byte[] value = """{"password":"SYNTHVALUE"}"""u8.ToArray(), more = [.. value, .. new byte[20_000]], noise = new byte[30_000];
        new Random(1).NextBytes(noise);
        foreach (var (coding, body) in new (string, byte[])[]
        {
            ("gzip", Gzip("ok"u8.ToArray())), ("deflate", Deflate("ok"u8.ToArray(), true)), ("deflate", Deflate("ok"u8.ToArray(), false)),
            ("gzip", Gzip(Encoding.ASCII.GetBytes(Convert.ToBase64String(noise)))), ("deflate", Deflate(Encoding.ASCII.GetBytes(Convert.ToBase64String(noise)), true))
        })
        {
            Assert.Same(body, Redacted(Answer(body, "text/plain", false, coding))!.Body);
            foreach (byte[] bad in new byte[][] { [.. body, .. value], [.. body, .. more], [.. body, 1], body[..^1], body[..^3] })
                Assert.Null(Redacted(Answer(bad, "text/plain", false, coding)));
        }
        Assert.Null(Redacted(Answer([0x1F, 0x8B, 8, 8, 0, 0, 0, 0, 0, 0, .. value], "text/plain", false, "gzip")));   // a header that never ends
    }

    /// <summary>A few hundred bytes can hold gigabytes: the limit counts for what comes out.</summary>
    [Fact]
    public void A_body_that_unpacks_to_more_than_the_limit_is_left_out()
    {
        byte[] bomb = Gzip(Gzip(Encoding.ASCII.GetBytes(new string(' ', 200_000) + "{}")));
        using var site = Site([new("a bomb", bomb, "application/json", "gzip", "gzip")]);
        var left = Get(Server(new() { RedactPii = true }, maxBody: 100_000), site);
        Assert.Null(left["body"]);
        Assert.Null(left["bodyBase64"]);
        Assert.Contains("--max-body", left["notes"]!.ToJsonString());
        Assert.NotNull(Redacted(Answer(bomb, "application/json", false, "gzip", "gzip"), most: 200_002));
        Assert.Null(Redacted(Answer(bomb, "application/json", false, "gzip", "gzip"), most: 200_001));
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    [InlineData("br", "gzip")]
    public void The_limit_counts_to_the_last_piece_and_in_a_cassette(params string[] encodings)
    {
        byte[] body = Encoding.ASCII.GetBytes($$"""{"name":"{{new string('k', 30_000)}}"}""");
        int size = body.Length;
        foreach (string encoding in encodings) body = encoding == "gzip" ? Gzip(body) : Brotli(body);
        Assert.NotNull(Redacted(Answer(body, "application/json", false, encodings), most: size));
        Assert.Null(Redacted(Answer(body, "application/json", false, encodings), most: size - 1));

        using var site = Site([new("too much", body, "application/json", encodings)]);
        _folder.Save(("big", new RequestModel { Method = "GET", BaseUrl = site.Http() + "0", Transport = new() { Decompress = false } }));
        string cassette = _folder.File("s.certsnap");
        var left = Call(Server(PiiOnly, _folder.Workspace, cassette, maxBody: 1024), "run_saved", new { path = "big" });
        Assert.Null(left["body"]);
        Assert.Contains("--max-body", left["notes"]!.ToJsonString());
        Assert.Empty(CassetteArchive.DecodeResponseBodyBytes(Assert.Single(CassetteArchive.Load(cassette).Entries)));
    }

    private static byte[] Brotli(byte[] body)
    {
        using var packed = new MemoryStream();
        using (var brotli = new BrotliStream(packed, CompressionMode.Compress, true)) brotli.Write(body);
        return packed.ToArray();
    }

    /// <summary>Small servers written in C send it.</summary>
    [Fact]
    public void The_nul_that_ends_a_text_is_no_other_charset()
    {
        foreach (var options in new[] { PiiOnly, Both })
        {
            var harmless = Answer("{\"ok\":1,\"name\":\"José\"}\0"u8.ToArray(), "application/json");
            Assert.Same(harmless, Redacted(harmless, options));
            Assert.Equal("{\"password\":\"[REDACTED]\",\"mail\":\"[REDACTED_EMAIL]\"}\0\0",
                Encoding.UTF8.GetString(Redacted(harmless with { Body = "{\"password\":\"SYNTHVALUE\",\"mail\":\"person@example.test\"}\0\0"u8.ToArray() }, options)!.Body));
            Assert.Null(Redacted(harmless with { Body = "{\"ok\":\0 1}\0"u8.ToArray() }, options));
        }
    }

    /// <summary>The last letter of UTF-16 can end with that NUL as well, and the others be letters of ASCII.</summary>
    [Fact]
    public void A_charset_that_is_named_goes_before_a_closing_nul() =>
        Assert.Equal("[REDACTED_CUSTOM]!", Encoding.Unicode.GetString(Redacted(Answer(Encoding.Unicode.GetBytes("你好!"), "text/plain; charset=utf-16"), new() { RedactRegexPatterns = ["你好"] })!.Body));

    [Fact]
    public void The_size_is_the_one_of_the_answer_that_came()
    {
        byte[] body = Encoding.UTF8.GetBytes(Json);
        using var site = Site([new("hidden", body, "application/json")]);
        var shown = Get(Server(Both), site);
        Assert.NotEmpty(Body(shown));
        Assert.NotEqual(body.Length, Body(shown).Length);
        Assert.Equal(body.Length, shown["sizeBytes"]!.GetValue<int>());
    }

    /// <summary>The headers of an answer belong to the body that is shown.</summary>
    [Fact]
    public void A_body_that_was_unpacked_is_not_called_compressed()
    {
        using var site = Site([new("hidden", Gzip(Gzip("""{"password":"SYNTHVALUE"}"""u8.ToArray())), "application/json", "gzip", "gzip"),
            new("nothing to hide", Gzip(Gzip("{}"u8.ToArray())), "application/json", "gzip", "gzip")]);
        var server = Server(Both);
        Assert.False(Get(server, site)["headers"]!.AsObject().ContainsKey("Content-Encoding"));
        Assert.True(Get(server, site, 1)["headers"]!.AsObject().ContainsKey("Content-Encoding"));

        byte[] packed = Gzip("""{"password":"SYNTHVALUE"}"""u8.ToArray());
        var answer = Answer(packed, "application/json", false, "gzip");
        answer = answer with { Headers = [.. answer.Headers, new("content-length", $"{packed.Length}")] };
        Assert.Equal(["Content-Type"], Redacted(answer)!.Headers.Select(h => h.Key));
    }

    /// <summary>A body that is left out anyway is not searched: a slow pattern would withhold the whole answer.</summary>
    [Fact]
    public void Patterns_do_not_run_over_a_body_that_is_left_out()
    {
        var random = new Random(1);
        string text = string.Create(200_000, random, (letters, from) => { for (int i = 0; i < letters.Length; i++) letters[i] = from.Next(2) == 0 ? 'a' : 'b'; });
        var slow = new McpDlpOptions { RedactRegexPatterns = ["[ab]*a[ab]{20}c"], RedactWithin = TimeSpan.FromTicks(1) };
        Assert.Null(Redacted(Answer([0xFF, .. Encoding.ASCII.GetBytes(text)], "text/plain", false, "zstd"), slow));
        Assert.Throws<RegexMatchTimeoutException>(() => Redacted(Answer(Encoding.ASCII.GetBytes(text), "text/plain"), slow));
    }

    [Fact]
    public void Utf8_stays_utf8_under_another_name()
    {
        // Two letters of ASCII are a Chinese one in UTF-16.
        var options = new McpDlpOptions { RedactRegexPatterns = [@"[\u4E00-\u9FFF]{2}"] };
        var harmless = Answer("""{"name":"abcdefghijkl"}"""u8.ToArray(), "application/json; charset=utf-16");
        Assert.Same(harmless, Redacted(harmless, options));
        Assert.Equal("""{"a":"[REDACTED_CUSTOM]","b":"José"}""", Encoding.UTF8.GetString(Redacted(harmless with { Body = """{"a":"文字","b":"José"}"""u8.ToArray() }, options)!.Body));
    }

    [Theory]
    [InlineData(5, false)]
    [InlineData(40, true)]
    public void Forms_in_forms_are_read_to_a_depth(int depth, bool leftOut)
    {
        string body = "mail=person@example.test", type = "text/plain";
        for (int i = 0; i < depth; i++) (body, type) = ($"--b{i}\r\nContent-Type: {type}\r\n\r\n{body}\r\n--b{i}--\r\n", $"multipart/mixed; boundary=b{i}");
        var shown = Redacted(Answer(Encoding.ASCII.GetBytes(body), type));
        Assert.Equal(leftOut, shown is null);
        if (shown is not null) Assert.Contains("[REDACTED_EMAIL]", Encoding.ASCII.GetString(shown.Body));
    }

    [Fact]
    public void A_pattern_does_not_take_an_escape_apart()
    {
        using var site = Site([new("Latin-1", Encoding.Latin1.GetBytes("""{"name":"José \u6587","id":"1234"}"""), "application/json; charset=iso-8859-1")]);
        var shown = JsonNode.Parse(Get(Server(new() { RedactRegexPatterns = ["[0-9]{4}"] }), site)["body"]!.GetValue<string>())!;
        Assert.Equal("José 文", shown["name"]!.GetValue<string>());
        Assert.Equal("[REDACTED_CUSTOM]", shown["id"]!.GetValue<string>());
    }

    [Fact]
    public void A_recorded_answer_is_looked_through_in_the_same_way()
    {
        var table = Table(Json);
        using var site = Site(table);
        string cassette = _folder.File("s.certsnap");
        var server = Server(Both, cassette: cassette);
        for (int i = 0; i < table.Count; i++) Get(server, site, i);

        var entries = CassetteArchive.Load(cassette).Entries;
        Assert.Equal(table.Count, entries.Count);
        for (int i = 0; i < table.Count; i++)
        {
            string[] kept = Readings(CassetteArchive.DecodeResponseBodyBytes(entries[i]));
            Assert.True(kept.Any(s => s.Contains("kept José")) && !kept.Any(s => Hidden.Any(s.Contains)), $"{table[i].What}: {kept[0]}");
        }
    }
}
