using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A curl snippet follows redirects as the saved request does.</summary>
public class CurlSnippetRedirectTests
{
    private static string Curl(string method, bool follow = true, int limit = 20, string? body = null, IReadOnlyList<MultipartPart>? parts = null) =>
        CodeGenerator.Curl(new CodeRequest(method, "http://h/x", [], body)
        {
            Parts = parts, Transport = new TransportOptions { FollowRedirects = follow, MaxRedirects = limit }
        }).Replace(" \\\n ", "");

    [Fact]
    public void It_follows_when_the_request_does_with_the_requests_own_limit()
    {
        Assert.Equal("curl -X GET 'http://h/x' -L", Curl("GET"));
        Assert.Equal("curl --head 'http://h/x' -L --max-redirs 3", Curl("HEAD", limit: 3));
        Assert.Equal("curl -X GET 'http://h/x'", Curl("GET", follow: false, limit: 3));
        Assert.Equal("curl -X GET 'http://h/x' \\\n  -L", CodeGenerator.Curl(new CodeRequest("GET", "http://h/x", [], null)));
    }

    /// <summary>With -X POST curl would repeat the POST after a 302, where the request goes on with a GET.</summary>
    [Fact]
    public void A_post_that_follows_is_one_because_of_its_body()
    {
        Assert.DoesNotContain("-X", Curl("POST", body: "a"));
        Assert.DoesNotContain("-X", Curl("POST", parts: [new MultipartPart("a", "1", null)]));
        Assert.DoesNotContain("--data", Curl("POST", parts: [new MultipartPart("a", "1", null)]));
        Assert.Contains("--data-raw ''", Curl("POST"));
        Assert.StartsWith("curl -X POST 'http://h/x'", Curl("POST", follow: false, body: "a"));
        Assert.StartsWith("curl -X PUT 'http://h/x' -L", Curl("PUT", body: "a"));
    }

    [Theory]
    [InlineData("GET", null)]
    [InlineData("POST", "a=1")]
    [InlineData("POST", null)]
    [InlineData("DELETE", null)]
    public async Task The_curl_that_windows_has_sends_the_same_requests(string method, string? body)
    {
        string curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!OperatingSystem.IsWindows() || !File.Exists(curl)) return;
        await using var server = new RawHttpServer(r => r.Path == "/x" ? RawHttpServer.Response(200, "OK") : RawHttpServer.Response(302, "Found", "", "Location: /x"));
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel { Method = method, BaseUrl = server.BaseUrl, Path = "/redir", Body = body, ContentType = "text/plain" }));

        await Task.Run(() => folder.Run("run", "r"));
        var byRun = server.Requests.ToList();
        Assert.Equal(2, byRun.Count);

        var (code, snippet, warnings) = folder.Run("export", "code", "curl", "r");
        Assert.Equal((0, ""), (code, warnings));
        CodeExportTests.RunCurl(curl, CodeExportTests.ShellWords(snippet.Replace("\r\n", "\n")));
        var byCurl = server.Requests.Skip(2).ToList();
        Assert.Equal(byRun.Select(r => r.RequestLine), byCurl.Select(r => r.RequestLine));
        Assert.Equal(byRun.Select(r => Convert.ToHexString(r.Body)), byCurl.Select(r => Convert.ToHexString(r.Body)));
        Assert.Equal(byRun[0].Header("Content-Length") ?? "0", byCurl[0].Header("Content-Length") ?? "0");
        Assert.Equal(byRun[0].Header("Content-Type")?.Split(';')[0], byCurl[0].Header("Content-Type"));
    }
}
