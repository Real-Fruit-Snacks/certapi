using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A sign-in that is recorded does not leave its password in the file, whether it was sent as text, as
/// bytes or compressed.</summary>
public sealed class RecordedRequestBodyTests : IDisposable
{
    private const string Password = "SYNTHPASSWORD";
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-rec-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static byte[] Gzip(byte[] body)
    {
        using var packed = new MemoryStream();
        using (var gzip = new GZipStream(packed, CompressionMode.Compress, true)) gzip.Write(body);
        return packed.ToArray();
    }

    private static readonly byte[] Json = Encoding.UTF8.GetBytes($$"""{"user":"ann","password":"{{Password}}"}""");
    private static readonly byte[] Form =
    [
        .. Encoding.UTF8.GetBytes($"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{Password}\r\n--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.jpg\"\r\n\r\n"),
        0xFF, 0xD8, 0xFE, 0, .. Encoding.UTF8.GetBytes("\r\n--b--\r\n")
    ];

    public static TheoryData<string> Sent => ["json", "gzip", "form", "gzip form"];

    private static (byte[] Body, string Type, string? Encoding) Login(string sent) => sent switch
    {
        "json" => (Json, "application/json", null),
        "gzip" => (Gzip(Json), "application/json", "gzip"),
        "form" => (Form, "multipart/form-data; boundary=b", null),
        _ => (Gzip(Form), "multipart/form-data; boundary=b", "gzip")
    };

    /// <summary>The bytes a recorded body stands for, unpacked.</summary>
    private static string Kept(JsonElement body)
    {
        string text = body.GetProperty("text").GetString()!;
        if (!body.TryGetProperty("encoding", out _)) return text;
        byte[] bytes = Convert.FromBase64String(text);
        if (bytes is not [0x1F, 0x8B, ..]) return Encoding.Latin1.GetString(bytes);
        using var plain = new MemoryStream();
        using (var gzip = new GZipStream(new MemoryStream(bytes), CompressionMode.Decompress)) gzip.CopyTo(plain);
        return Encoding.Latin1.GetString(plain.ToArray());
    }

    [Theory, MemberData(nameof(Sent))]
    public void Serve_record(string sent)
    {
        var (body, type, encoding) = Login(sent);
        var headers = new List<KeyValuePair<string, string>> { new("Content-Type", type) };
        if (encoding is not null) headers.Add(new("Content-Encoding", encoding));
        var recorder = new GatewayRecorder();
        // The answer in a charset that is not UTF-8, as older servers send it.
        recorder.Record("POST", "https://a.example/login", headers, body, type, 200, "OK",
            [new("Content-Type", "application/json; charset=iso-8859-1")], Encoding.Latin1.GetBytes($$"""{"name":"José","access_token":"{{Password}}"}"""), 1);
        string file = Path.Combine(_dir, "rec.har");
        recorder.Save(file);

        using var har = JsonDocument.Parse(File.ReadAllText(file));
        var entry = har.RootElement.GetProperty("log").GetProperty("entries")[0];
        string request = Kept(entry.GetProperty("request").GetProperty("postData")), response = Kept(entry.GetProperty("response").GetProperty("content"));
        Assert.DoesNotContain(Password, request);
        Assert.Contains(sent.Contains("form") ? "photo" : "ann", request);
        Assert.DoesNotContain(Password, response);
        Assert.Contains("Jos", response);
    }

    private async Task<JsonElement> ThroughMitmAsync(byte[] body, string type, string? encoding)
    {
        await using var site = new RawHttpServer(_ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        await using var mitm = new MitmProxy(new MitmOptions(CaDirectory: Path.Combine(_dir, "ca")));
        mitm.Start();
        using var http = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy($"http://127.0.0.1:{mitm.Port}"), UseProxy = true }) { Timeout = TimeSpan.FromSeconds(20) };
        using var request = new HttpRequestMessage(HttpMethod.Post, site.BaseUrl + "/login") { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(type);
        if (encoding is not null) request.Content.Headers.ContentEncoding.Add(encoding);
        using var answer = await http.SendAsync(request);

        // The site gets what was sent; only the recording is cleaned.
        Assert.Equal(body, Assert.Single(site.Requests).Body);
        using var har = JsonDocument.Parse(mitm.ExportHarJson());
        return har.RootElement.GetProperty("log").GetProperty("entries")[0].GetProperty("request").Clone();
    }

    [Theory, MemberData(nameof(Sent))]
    public async Task Mitm_export(string sent)
    {
        var (body, type, encoding) = Login(sent);
        var request = await ThroughMitmAsync(body, type, encoding);

        string kept = Kept(request.GetProperty("postData"));
        Assert.DoesNotContain(Password, kept);
        Assert.Contains(sent.Contains("form") ? "photo" : "ann", kept);
        // Text that was unpacked is not called compressed.
        bool packed = request.GetProperty("headers").EnumerateArray().Any(h => h.GetProperty("name").GetString()!.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase));
        Assert.False(packed);
    }

    [Fact]
    public async Task What_cannot_be_unpacked_is_left_out_and_says_so()
    {
        var request = await ThroughMitmAsync([0x28, 0xB5, 0x2F, 0xFD, 1, 2, 3], "application/json", "zstd");

        string written = request.GetRawText();
        Assert.DoesNotContain(Convert.ToBase64String([0x28, 0xB5, 0x2F, 0xFD, 1, 2, 3]), written);
        Assert.Contains("zstd", written);
        Assert.Contains("--include-secrets", written);
    }

    [Theory]
    [InlineData("json", "application/json", false)]
    [InlineData("password", null, false)]
    [InlineData("json", "application/json", true)]
    public void A_part_of_a_form_is_read_by_its_own_type(string name, string? type, bool includeSecrets)
    {
        string value = type is null ? Password : Encoding.UTF8.GetString(Json);
        var form = HarWriter.FromParts([new(name, value, null, type), new("note", "kept", null, null)], includeSecrets)!;

        Assert.Equal(includeSecrets, form.Text!.Contains(Password));
        Assert.Contains("kept", form.Text);
    }
}
