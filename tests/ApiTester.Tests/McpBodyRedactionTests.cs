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

    private McpCommand.BuiltMcpServer Server(McpDlpOptions options, string? workspace = null, string? cassette = null) =>
        McpCommand.BuildFull(null, new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10, includeLocalMachine: false, workspace, noAutoToken: true,
            new CliServices { WorkingDirectory = _folder.File(""), LiveStatePath = _folder.File("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
            TextWriter.Null, new TransportOverrides(), notifier: null, recordCassettePath: cassette, auditLog: McpAuditLog.Open(Log), dlpPolicy: McpDlpPolicy.Create(options));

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

    private static readonly McpDlpOptions Both = new() { RedactPii = true, RedactRegexPatterns = ["café"] };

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
            Assert.Contains("is not text certapi can read, so it is left out", left["notes"]!.ToJsonString());

            string shown = Readings(Body(Get(Server(new() { RedactPii = true }), site, i)))[1];
            Assert.Contains("kept José", shown);
            Assert.DoesNotContain("person@example.test", shown);
            Assert.DoesNotContain("SYNTHVALUE", shown);
        }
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
