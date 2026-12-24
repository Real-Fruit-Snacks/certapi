using System.Text;
using System.Text.Json;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What a request turns into after a redirect. The cases were taken from curl 8.21.</summary>
public class CurlMethodOnRedirectTests
{
    private static async Task<List<string>> Sent(int status, params string[] args)
    {
        await using var server = new RawHttpServer(r => r.Path == "/from"
            ? RawHttpServer.Response(status, "Moved", "", "Location: /to") : RawHttpServer.Response(200, "OK"));
        var r = Run(5, [.. args, server.BaseUrl + "/from"]);
        Assert.True(r.Code == 0, r.Err);
        return server.Requests.Select(q => $"{q.RequestLine.Split(' ')[0]} [{Encoding.UTF8.GetString(q.Body)}]").ToList();
    }

    [Theory]
    [InlineData(301, "POST", "POST []")]
    [InlineData(302, "POST", "POST []")]
    [InlineData(303, "POST", "POST []")]
    [InlineData(307, "POST", "POST [x=1]")]
    [InlineData(301, "PUT", "PUT []")]
    [InlineData(303, "PUT", "PUT []")]
    [InlineData(303, "DELETE", "DELETE []")]
    [InlineData(302, "GET", "GET []")]
    public async Task Curl_keeps_the_method_given_with_X(int status, string method, string then) =>
        Assert.Equal([$"{method} [x=1]", then], await Sent(status, "curl", "-s", "-L", "-X", method, "-d", "x=1"));

    [Theory]
    [InlineData(302, "GET []")]
    [InlineData(303, "GET []")]
    [InlineData(307, "POST [x=1]")]
    public async Task Curl_turns_a_post_that_follows_from_its_data_into_a_get(int status, string then) =>
        Assert.Equal(["POST [x=1]", then], await Sent(status, "curl", "-s", "-L", "-d", "x=1"));

    [Theory]
    [InlineData(301, true, "POST [file]", "POST [file]")]
    [InlineData(303, true, "POST [file]", "POST []")]
    [InlineData(301, false, "PUT [file]", "PUT [file]")]
    [InlineData(303, false, "PUT [file]", "GET []")]
    public async Task Curl_keeps_an_upload_except_after_a_303(int status, bool post, string first, string then)
    {
        string file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, "file");
            string[] method = post ? ["-X", "POST"] : [];
            Assert.Equal([first, then], await Sent(status, ["curl", "-s", "-L", .. method, "-T", file]));
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public async Task Send_goes_on_with_a_get() =>
        Assert.Equal(["POST [x=1]", "GET []"], await Sent(302, "send", "-X", "POST", "-d", "x=1", "--no-auto-token"));

    [Fact]
    public async Task An_archive_shows_the_method_that_was_sent()
    {
        string har = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".har");
        try
        {
            await Sent(302, "curl", "-s", "-L", "-X", "POST", "-d", "x=1", "--har", har);
            using var doc = JsonDocument.Parse(File.ReadAllText(har));
            var last = doc.RootElement.GetProperty("log").GetProperty("entries")[1].GetProperty("request");
            Assert.Equal("POST", last.GetProperty("method").GetString());
            Assert.False(last.TryGetProperty("postData", out var body) && body.ValueKind == JsonValueKind.Object);
        }
        finally { File.Delete(har); }
    }
}
