using System.IO;
using System.IO.Compression;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A recorded body comes back byte for byte, whatever its type says about the charset, and without
/// every compression it was in.</summary>
public sealed class RecordedBytesTests
{
    public static TheoryData<string, byte[], string> Bodies => new()
    {
        { "UTF-32 without a mark", Encoding.UTF32.GetBytes("{}"), "application/json; charset=utf-32" },
        { "UTF-16 without a mark", Encoding.Unicode.GetBytes("{}"), "application/json; charset=utf-16" },
        { "UTF-16BE without a mark", Encoding.BigEndianUnicode.GetBytes("{}"), "application/json; charset=utf-16be" },
        { "UTF-8 under the name of UTF-16", "{}"u8.ToArray(), "application/json; charset=utf-16" },
        { "UTF-8 under the name of Latin-1", "José"u8.ToArray(), "text/plain; charset=iso-8859-1" },
        { "Latin-1", Encoding.Latin1.GetBytes("José"), "text/plain; charset=iso-8859-1" },
        { "UTF-8", "José"u8.ToArray(), "text/plain" },
    };

    [Theory]
    [MemberData(nameof(Bodies))]
    public void A_body_is_replayed_as_it_was_sent(string what, byte[] body, string type)
    {
        KeyValuePair<string, string>[] headers = [new("Content-Type", type)];
        var request = new ApiRequest { Method = HttpMethod.Get, Url = "https://api.example/x" };
        var response = new ApiResponse { StatusCode = 200, Headers = headers, Body = body, ContentType = type };
        using var folder = new CliFolder();
        var recorder = new GatewayRecorder(includeSecrets: false);
        recorder.Record("GET", request.Url, [], [], null, 200, "OK", headers, body, 1);
        recorder.Save(folder.File("rec.har"));

        var cassette = new CassetteDocument { Entries = { CassetteArchive.FromExchange(0, request, response) } };
        var written = new Har();
        written.Log.Entries.Add(HarWriter.FromExchange(request, response, includeSecrets: false));
        foreach (var (road, har) in new[] { ("a cassette", CassetteArchive.ExportHar(cassette)), ("send --har", written), ("serve --record", HarReader.Parse(folder.Read("rec.har"))) })
        {
            byte[] replayed = new HarReplaySource(har).Match("GET", "/x")!.Body;
            Assert.True(body.AsSpan().SequenceEqual(replayed), $"{what}, {road}: {Convert.ToHexString(replayed)}");
        }
    }

    private static string Gzip(string text, int times)
    {
        byte[] body = Encoding.UTF8.GetBytes(text);
        for (int i = 0; i < times; i++)
        {
            using var packed = new MemoryStream();
            using (var gzip = new GZipStream(packed, CompressionMode.Compress, true)) gzip.Write(body);
            body = packed.ToArray();
        }
        return Convert.ToBase64String(body);
    }

    /// <summary>The one answer of the recording has two such headers.</summary>
    [Theory]
    [InlineData("twin", "gzip", "gzip")]
    [InlineData("twin", "gzip", "identity")]
    [InlineData("serve", "identity", "gzip")]
    public async Task Each_header_that_names_a_compression_counts(string command, string first, string second)
    {
        using var folder = new Folder();
        string har = folder.File("s.har", """
            {"log":{"version":"1.2","entries":[{"time":1,"request":{"method":"GET","url":"http://site.test/x","headers":[],"queryString":[]},
             "response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"},{"name":"Content-Encoding","value":"FIRST"},{"name":"Content-Encoding","value":"SECOND"}],
             "content":{"size":1,"mimeType":"application/json","encoding":"base64","text":"PACKED"}}}]}}
            """.Replace("FIRST", first).Replace("SECOND", second).Replace("PACKED", Gzip("""{"next":"http://site.test/y"}""", first == second ? 2 : 1)));
        await using var server = await RunningCommand.StartAsync(port => command == "twin" ? ["twin", "--har", har, "--port", $"{port}"]
            : ["serve", "http://site.test", "--port", $"{port}", "--no-config", "--replay", har, "--browser", "--rewrite-body"]);

        var answer = await Wire.SendAsync(server.Port, "GET /x HTTP/1.1", "Connection: close");

        Assert.DoesNotContain("Content-Encoding", answer.Text);
        Assert.Equal(command == "twin" ? """{"next":"http://site.test/y"}""" : $$"""{"next":"{{server.Origin}}/y"}""", answer.Body);
    }
}
