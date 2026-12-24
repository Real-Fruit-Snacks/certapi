using System.IO;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A HAR file has every field HAR 1.2 requires, under its name in the format: a browser refuses to
/// open one without them. Files with the older spelling, and other programs' files, are still read.</summary>
public sealed class HarRequiredFieldsTests
{
    private static RawHttpServer Redirecting() => new(r => r.Path == "/start"
        ? RawHttpServer.Response(302, "Found", "", "Location: /end", "Set-Cookie: sid=1")
        : RawHttpServer.Response(200, "OK", "[1]", "Content-Type: application/json"));

    private static void Check(string har, int entries, string redirect)
    {
        using var document = JsonDocument.Parse(har);
        var log = document.RootElement.GetProperty("log");
        Assert.Equal(entries, log.GetProperty("entries").GetArrayLength());
        foreach (var entry in log.GetProperty("entries").EnumerateArray())
        {
            Assert.Equal(JsonValueKind.Object, entry.GetProperty("cache").ValueKind);
            Assert.Empty(entry.GetProperty("cache").EnumerateObject());
            foreach (string side in new[] { "request", "response" })
            {
                Assert.Equal(JsonValueKind.Array, entry.GetProperty(side).GetProperty("cookies").ValueKind);
                Assert.Equal(-1, entry.GetProperty(side).GetProperty("headersSize").GetInt32());
                Assert.Equal(-1, entry.GetProperty(side).GetProperty("bodySize").GetInt32());
            }
            foreach (string phase in new[] { "send", "wait", "receive" })
                Assert.True(entry.GetProperty("timings").GetProperty(phase).GetDouble() >= 0, phase);
            Assert.False(entry.GetProperty("response").TryGetProperty("redirectUrl", out _));
        }
        Assert.EndsWith(redirect, log.GetProperty("entries")[0].GetProperty("response").GetProperty("redirectURL").GetString());
    }

    [Fact]
    public async Task What_send_and_a_cassette_write()
    {
        await using var server = Redirecting();
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("send", server.BaseUrl + "/start", "--har", folder.File("a.har"), "-b", "a=b").Code);
        Check(folder.Read("a.har"), 2, "/end");

        Assert.Equal(0, folder.Run("send", server.BaseUrl + "/start", "--no-redirect", "--cassette", folder.File("c.certsnap")).Code);
        Assert.Equal(0, folder.Run("cassette", "export-har", folder.File("c.certsnap"), "-o", folder.File("c.har")).Code);
        Check(folder.Read("c.har"), 1, "/end");
    }

    [Fact]
    public void What_the_gateway_records()
    {
        string file = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".har");
        var recorder = new GatewayRecorder();
        recorder.Record("GET", "http://site.test/start", [], [], null, 302, "Found", [new("Location", "/end")], [], 5);
        try
        {
            recorder.Save(file);
            Check(File.ReadAllText(file), 1, "/end");
        }
        finally { File.Delete(file); }
    }

    [Theory]
    [InlineData("redirectUrl")]
    [InlineData("redirectURL")]
    public void Both_spellings_and_other_programs_values_are_read(string spelling)
    {
        var entry = Assert.Single(HarReader.Parse($$$"""
            {"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":1,
             "request":{"method":"GET","url":"http://h/a","headers":[],"queryString":[],"cookies":[{"name":"a","value":"b","httpOnly":true}],"headersSize":null,"bodySize":12.5},
             "response":{"status":302,"statusText":"Found","headers":[],"cookies":null,"content":{"size":0,"mimeType":""},"{{{spelling}}}":"/end","headersSize":"?","bodySize":0},
             "cache":{"beforeRequest":null,"afterRequest":{"hitCount":1}},"timings":{"blocked":-1,"send":-1,"wait":3,"receive":-1}}]}}
            """).Log.Entries);
        Assert.Equal("/end", entry.Response.RedirectUrl);
        Assert.Equal(302, entry.Response.Status);
    }
}
