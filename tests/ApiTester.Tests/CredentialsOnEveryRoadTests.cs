using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>The same few credentials on every way into a file or an answer that is handed on, in every form a
/// body comes in: what one of them hides, all of them hide.</summary>
public sealed class CredentialsOnEveryRoadTests
{
    private const string Value = "SYNTHVALUE";
    private const string Json = """{"name":"kept José","password":"SYNTHVALUE","token":{"current":"SYNTHVALUE"},"list":[{"credentials":[{"primary":"SYNTHVALUE"}]}]}""";
    private static readonly string Ascii = Json.Replace("é", "e");

    /// <summary>A body, its type and its Content-Encoding headers.</summary>
    private sealed record Sent(string What, byte[] Body, string Type, params string[] Encodings)
    {
        public List<KeyValuePair<string, string>> Headers => [new("Content-Type", Type), .. Encodings.Select(e => new KeyValuePair<string, string>("Content-Encoding", e))];
    }

    private static byte[] Gzip(byte[] body)
    {
        using var packed = new MemoryStream();
        using (var gzip = new GZipStream(packed, CompressionMode.Compress, true)) gzip.Write(body);
        return packed.ToArray();
    }

    private static byte[] FileInForm(byte[] file, string type) =>
        [.. Encoding.ASCII.GetBytes($"--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nkept\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: {type}\r\n\r\n"),
         .. file, .. "\r\n--b--\r\n"u8];

    private static readonly (string Name, Encoding Encoding)[] Wide =
    [
        ("UTF-16LE", new UnicodeEncoding(false, true)), ("UTF-16BE", new UnicodeEncoding(true, true)),
        ("UTF-32LE", new UTF32Encoding(false, true)), ("UTF-32BE", new UTF32Encoding(true, true)),
    ];

    private static List<Sent> Forms()
    {
        const string json = "application/json", form = "application/x-www-form-urlencoded", multipart = "multipart/form-data; boundary=b";
        byte[] utf8 = Encoding.UTF8.GetBytes(Json);
        var forms = new List<Sent>
        {
            new("UTF-8", utf8, json),
            new("UTF-8 with a mark", [.. Encoding.UTF8.Preamble, .. utf8], json),
            new("Latin-1", Encoding.Latin1.GetBytes(Json), json),
            new("Latin-1 with an escape", Encoding.Latin1.GetBytes(Json.Replace("José", "José\\u4e00")), json),
            new("gzip", Gzip(utf8), json, "gzip"),
            new("gzip, then identity in a header of its own", Gzip(utf8), json, "gzip", "identity"),
            new("identity, then gzip", Gzip(utf8), json, "identity, gzip"),
            new("gzip twice, in two headers", Gzip(Gzip(utf8)), json, "gzip", "gzip"),
            new("form", Encoding.UTF8.GetBytes("name=kept&password=SYNTHVALUE&token[current]=SYNTHVALUE&credentials[0][primary]=SYNTHVALUE&api_key%5Bvalue%5D=SYNTHVALUE"), form),
            new("file in a form", FileInForm(utf8, json), multipart),
            new("file in a form, Latin-1", FileInForm(Encoding.Latin1.GetBytes(Json), json), multipart),
        };
        foreach (var (name, encoding) in Wide)
            foreach (string text in new[] { Json, Ascii })
                foreach (bool mark in new[] { true, false })
                {
                    byte[] body = [.. mark ? encoding.GetPreamble() : [], .. encoding.GetBytes(text)];
                    string what = name + (mark ? " with a mark" : "") + (text == Ascii ? ", ASCII letters" : "");
                    forms.Add(new(what, body, json));
                    forms.Add(new("file in a form, " + what, FileInForm(body, json), multipart));
                    if (text == Json) forms.Add(new("gzip, " + what, Gzip(body), json, "gzip"));
                }
        return forms;
    }

    private static string Letters(byte[] body)
    {
        while (body is [0x1F, 0x8B, ..])
        {
            using var plain = new MemoryStream();
            using (var gzip = new GZipStream(new MemoryStream(body), CompressionMode.Decompress)) gzip.CopyTo(plain);
            body = plain.ToArray();
        }
        return Encoding.Latin1.GetString(body).Replace("\0", "");
    }

    private static string Letters(string? text, string? encoding) =>
        Letters(encoding == "base64" ? Convert.FromBase64String(text!) : Encoding.UTF8.GetBytes(text ?? ""));

    private static IEnumerable<(string Road, string Kept)> InFiles(Sent sent)
    {
        var (body, type, headers) = (sent.Body, sent.Type, sent.Headers);
        var request = new ApiRequest { Method = HttpMethod.Post, Url = "https://api.example/x", Headers = headers, BodyBytes = body, ContentType = type };
        var response = new ApiResponse { StatusCode = 200, Headers = headers, Body = body, ContentType = type };

        var har = HarWriter.FromExchange(request, new ApiResponse { StatusCode = 200 }, includeSecrets: false).Request.PostData!;
        yield return ("HAR of a request", Letters(har.Text, har.Encoding));

        var entry = CassetteArchive.FromExchange(0, request, response);
        yield return ("cassette, request", Letters(entry.RequestBody, entry.RequestBodyEncoding));
        yield return ("cassette, response", Letters(entry.ResponseBody, entry.ResponseBodyEncoding));

        // Recorded with its credentials, and handed on without them.
        var raw = new CassetteDocument { SecretsIncluded = true, Entries = { CassetteArchive.FromExchange(0, request, response, includeSecrets: true) } };
        Assert.Contains(Value, Letters(raw.Entries[0].ResponseBody, raw.Entries[0].ResponseBodyEncoding));
        var inspected = Assert.Single(CassetteArchive.RedactDocument(raw).Entries);
        yield return ("cassette inspect, request", Letters(inspected.RequestBody, inspected.RequestBodyEncoding));
        yield return ("cassette inspect, response", Letters(inspected.ResponseBody, inspected.ResponseBodyEncoding));
        yield return ("cassette inspect, as text", "kept" + CassetteArchive.FormatInspectText(CassetteArchive.RedactDocument(raw), 0, includeSecrets: false).Replace("\0", ""));
        var exported = Assert.Single(CassetteArchive.ExportHar(raw).Log.Entries);
        yield return ("cassette export, request", Letters(exported.Request.PostData!.Text, exported.Request.PostData.Encoding));
        yield return ("cassette export, response", Letters(exported.Response.Content.Text, exported.Response.Content.Encoding));
        var imported = Assert.Single(CassetteArchive.FromHar(CassetteArchive.ExportHar(raw, includeSecrets: true)).Entries);
        yield return ("cassette from a HAR, response", Letters(imported.ResponseBody, imported.ResponseBodyEncoding));

        var recorder = new GatewayRecorder(includeSecrets: false);
        recorder.Record("POST", "https://api.example/x", headers, body, type, 200, "OK", headers, body, 1);
        using var folder = new CliFolder();
        recorder.Save(folder.File("rec.har"));
        var relayed = Assert.Single(HarReader.Parse(folder.Read("rec.har")).Log.Entries);
        yield return ("serve --record, request", Letters(relayed.Request.PostData!.Text, relayed.Request.PostData.Encoding));
        yield return ("serve --record, response", Letters(relayed.Response.Content.Text, relayed.Response.Content.Encoding));
    }

    private static void AssertHidden(List<string> wrong) => Assert.True(wrong.Count == 0, string.Join("\n", wrong));

    [Fact]
    public void No_recording_holds_them()
    {
        var wrong = new List<string>();
        foreach (var sent in Forms())
            foreach (var (road, kept) in InFiles(sent))
                if (kept.Contains(Value) || !kept.Contains("kept")) wrong.Add($"{sent.What}: {road}: {kept}");
        AssertHidden(wrong);
    }

    /// <summary>Answers /0, /1, … with the forms of the table, after the whole request.</summary>
    private static StreamsKit.Peer Site(List<Sent> forms) => new(async (stream, ct) =>
    {
        var sent = forms[int.Parse(Regex.Match((await StreamsKit.HeadAsync(stream, ct)).Split(' ')[1], @"\d+$").Value)];
        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n" + string.Concat(sent.Headers.Select(h => $"{h.Key}: {h.Value}\r\n")) +
            $"Content-Length: {sent.Body.Length}\r\nConnection: close\r\n\r\n"), ct);
        await stream.WriteAsync(sent.Body, ct);
    });

    [Fact]
    public async Task Nor_does_the_one_of_the_mitm_proxy()
    {
        var forms = Forms();
        using var site = Site(forms);
        await using var mitm = new MitmProxy();
        mitm.Start();
        using var http = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy($"http://127.0.0.1:{mitm.Port}"), UseProxy = true }) { Timeout = TimeSpan.FromSeconds(30) };
        for (int i = 0; i < forms.Count; i++)
        {
            using var content = new ByteArrayContent(forms[i].Body);
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(forms[i].Type);
            foreach (string encoding in forms[i].Encodings) content.Headers.TryAddWithoutValidation("Content-Encoding", encoding);
            using var answer = await http.PostAsync($"{site.Http()}{i}", content);
            Assert.Equal(forms[i].Body, await answer.Content.ReadAsByteArrayAsync());
        }
        await ServersTests.WaitUntil(() => mitm.GetCapturedExchanges().Count == forms.Count);

        var wrong = new List<string>();
        using var har = JsonDocument.Parse(mitm.ExportHarJson());
        var entries = har.RootElement.GetProperty("log").GetProperty("entries").EnumerateArray().ToList();
        for (int i = 0; i < forms.Count; i++)
            foreach (var body in new[] { entries[i].GetProperty("request").GetProperty("postData"), entries[i].GetProperty("response").GetProperty("content") })
            {
                string kept = Letters(body.TryGetProperty("text", out var text) ? text.GetString() : null, body.TryGetProperty("encoding", out var encoding) ? encoding.GetString() : null);
                if (kept.Contains(Value) || !(kept.Contains("kept") || (kept.Length == 0 && body.TryGetProperty("comment", out _)) || !forms[i].Type.Contains("json")))
                    wrong.Add($"{forms[i].What}: {body}");
            }
        AssertHidden(wrong);
    }

    /// <summary>What the server writes when it is asked for /0, /1, …, each after the answer to the one before.</summary>
    private static string Answers(StreamsKit.Peer site, int count, params string[] options)
    {
        using var folder = new CliFolder();
        return folder.RunWith(written => new McpAuditLogGapsTests.Steps(Enumerable.Range(0, count).SelectMany(i => new object[]
        {
            JsonSerializer.Serialize(new { jsonrpc = "2.0", id = i, method = "tools/call", @params = new { name = "send_request", arguments = new { method = "GET", url = $"{site.Http()}{i}" } } }),
            McpAuditLogGapsTests.Answered(written, i)
        }).ToArray()), ["mcp", "--allow", "127.0.0.1", "--no-config", .. options]).Out;
    }

    [Fact]
    public void Nor_does_an_answer_of_the_mcp_server()
    {
        var forms = Forms();
        using var site = Site(forms);
        string answers = Answers(site, forms.Count, "--redact-pii");

        var wrong = new List<string>();
        foreach (string line in answers.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            using var answer = JsonDocument.Parse(line);
            if (!answer.RootElement.TryGetProperty("id", out var id)) continue;
            var result = answer.RootElement.GetProperty("result").GetProperty("structuredContent");
            string kept = result.TryGetProperty("body", out var text) ? Letters(text.GetString(), null) : Letters(result.GetProperty("bodyBase64").GetString(), "base64");
            if (line.Contains(Value) || kept.Contains(Value) || !kept.Contains("kept")) wrong.Add($"{forms[id.GetInt32()].What}: {kept}");
        }
        Assert.Equal(forms.Count, Regex.Count(answers, "\"structuredContent\":"));
        AssertHidden(wrong);
    }

    /// <summary>Compressed in a way that is not read here: the body is left out, or it is said that nobody
    /// looked through it.</summary>
    [Theory]
    [InlineData("application/graphql")]
    [InlineData("application/yaml")]
    [InlineData("text/html")]
    [InlineData("application/octet-stream")]
    public void A_body_nobody_could_look_through_is_named(string type)
    {
        byte[] body = [0x28, 0xB5, 0x2F, 0xFD, 0x04, 0x00, 0x51, 0xFF, 0x80];
        KeyValuePair<string, string>[] headers = [new("Content-Type", type), new("Content-Encoding", "zstd"), new("Content-Encoding", "identity")];
        var request = new ApiRequest { Method = HttpMethod.Post, Url = "https://api.example/x", Headers = headers, BodyBytes = body, ContentType = type };

        var sent = HarWriter.FromExchange(request, new ApiResponse { StatusCode = 200 }, includeSecrets: false).Request.PostData!;
        Assert.Equal("", sent.Text ?? "");
        Assert.Contains("(zstd) is not read here", sent.Comment);
        Assert.Equal(Convert.ToBase64String(body), HarWriter.FromExchange(request, new ApiResponse { StatusCode = 200 }, includeSecrets: true).Request.PostData!.Text);

        var recorder = new GatewayRecorder(includeSecrets: false);
        recorder.Record("POST", "https://api.example/x", headers, body, type, 200, "OK", headers, body, 1);
        using var folder = new CliFolder();
        recorder.Save(folder.File("rec.har"));
        var relayed = Assert.Single(HarReader.Parse(folder.Read("rec.har")).Log.Entries);
        Assert.Contains("(zstd) is not read here", relayed.Request.PostData!.Comment);
        Assert.Contains("(zstd) is not read here", relayed.Response.Content.Comment);

        var entry = CassetteArchive.FromExchange(0, request, new ApiResponse { StatusCode = 200, Headers = headers, Body = body, ContentType = type });
        Assert.Equal("request and response", CassetteArchive.UnreadBody(entry));
    }

    [Fact]
    public void The_mcp_server_says_so_too()
    {
        using var site = Site([new("zstd", [0x28, 0xB5, 0x2F, 0xFD, 0x04, 0xFF], "application/json", "zstd"), new("picture", [0x89, 0x50, 0xFF, 0], "image/png")]);
        const string note = "the body is not text certapi can read";
        string[] answers = Answers(site, 2, "--redact-pii").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains(note, Assert.Single(answers, a => a.Contains("\"id\":0,")));
        Assert.DoesNotContain(note, Assert.Single(answers, a => a.Contains("\"id\":1,")));
        Assert.DoesNotContain(note, Answers(site, 2));
    }

    /// <summary>What the body says besides stays: the letters, the escapes and the order of the fields.</summary>
    [Fact]
    public void The_rest_of_such_a_body_is_what_it_was()
    {
        const string text = """{"name":"José\u4e00\u0001 \\u00e9","password":"SYNTHVALUE","city":"\u0416"}""";
        byte[] kept = HarWriter.RedactBytes(Encoding.Latin1.GetBytes(text), "application/json");
        Assert.Equal(text.Replace(Value, "REDACTED"), Encoding.Latin1.GetString(kept));
        kept = CassetteArchive.RedactBytes(Encoding.Latin1.GetBytes(text), "application/json");
        using var read = JsonDocument.Parse(Encoding.Latin1.GetString(kept));
        Assert.Equal("José\u4e00\u0001 \\u00e9", read.RootElement.GetProperty("name").GetString());
        Assert.Equal("\u0416", read.RootElement.GetProperty("city").GetString());
        Assert.DoesNotContain(Value, read.RootElement.GetRawText());
    }

    /// <summary>A request with a file in its form, which is read from the disk again for the recording.</summary>
    [Fact]
    public void A_file_of_a_form_is_looked_through_as_well()
    {
        using var folder = new CliFolder();
        folder.Write("login.json", Json);
        File.WriteAllBytes(folder.File("wide.json"), [.. Encoding.Unicode.Preamble, .. Encoding.Unicode.GetBytes(Json)]);
        MultipartPart[] parts = [new("a", null, folder.File("login.json"), "application/json"), new("b", null, folder.File("wide.json"))];

        var form = HarWriter.FromParts(parts, includeSecrets: false);
        string hidden = Letters(form.Text, form.Encoding);
        Assert.DoesNotContain(Value, hidden);
        Assert.Equal(2, Regex.Count(hidden, "kept"));
        var all = HarWriter.FromParts(parts, includeSecrets: true);
        Assert.Equal(6, Regex.Count(Letters(all.Text, all.Encoding), Value));
    }

    /// <summary>Marks in front of a mark, which one call each would take the whole stack for.</summary>
    [Fact]
    public void Any_number_of_byte_order_marks_is_skipped()
    {
        byte[] marks = Enumerable.Repeat(new byte[] { 0xEF, 0xBB, 0xBF }, 100_000).SelectMany(m => m).ToArray();
        byte[] body = [.. marks, .. Encoding.Latin1.GetBytes(Json)];
        Assert.DoesNotContain(Value, Encoding.Latin1.GetString(HarWriter.RedactBytes(body, "application/json")));
        Assert.DoesNotContain(Value, Encoding.Latin1.GetString(CassetteArchive.RedactBytes(body, "application/json")));
        byte[] broken = [.. marks, 0xFF];
        Assert.Equal(broken, HarWriter.RedactBytes(broken, "application/json"));
    }
}
