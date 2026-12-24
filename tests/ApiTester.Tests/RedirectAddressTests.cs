using System.Net.Http;
using ApiTester.Core;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Where a redirect leads: the address exactly as the server gave it, and under its own name.</summary>
public class RedirectAddressTests
{
    private static RawHttpServer Redirecting(string location, int status = 302) => new(r =>
        r.Path.StartsWith("/from", StringComparison.Ordinal)
            ? RawHttpServer.Response(status, "Found", "", "Location: " + location) : RawHttpServer.Response(200, "OK", "there"));

    [Fact]
    public async Task A_typed_host_header_stays_with_the_server_it_was_typed_for()
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        await using var first = Redirecting(other.BaseUrl + "/final");
        var r = Run(5, "send", first.BaseUrl + "/from", "-H", "Host: api.example", "--no-auto-token");
        Assert.Equal(0, r.Code);
        Assert.Equal("api.example", Assert.Single(first.Requests).Header("Host"));
        Assert.Equal($"127.0.0.1:{other.Port}", Assert.Single(other.Requests).Header("Host"));
    }

    [Fact]
    public async Task A_typed_host_header_is_kept_on_the_same_server()
    {
        await using var server = Redirecting("/final");
        Run(5, "send", server.BaseUrl + "/from", "-H", "Host: api.example", "--no-auto-token");
        Assert.Equal(["api.example", "api.example"], server.Requests.Select(r => r.Header("Host")));
    }

    [Theory]
    [InlineData("/t%20")]
    [InlineData("/t?q=a%20")]
    [InlineData("/t%20and%22more?q=%C3%A9")]
    public async Task An_address_is_followed_and_reported_as_it_was_given(string path)
    {
        await using var server = Redirecting(path);
        var r = Run(5, "send", server.BaseUrl + "/from", "--no-auto-token", "-q", "-o", "NUL", "--write-out", "%{url_effective}");
        Assert.Equal(["/from", path], server.Requests.Select(q => q.Path));
        Assert.Contains(server.BaseUrl + path, r.Out);
    }

    [Fact]
    public async Task An_address_that_is_not_followed_is_reported_as_it_was_given()
    {
        await using var server = Redirecting("/a%20b%20");
        var r = Run(5, "send", server.BaseUrl + "/from", "--no-auto-token", "--no-redirect", "-q", "-o", "NUL", "--write-out", "%{redirect_url}");
        Assert.Contains(server.BaseUrl + "/a%20b%20", r.Out);
    }

    [Fact]
    public async Task Cors_follows_the_address_as_it_was_given()
    {
        await using var server = new RawHttpServer(r => r.Path == "/from"
            ? RawHttpServer.Response(302, "Found", "", "Location: /t%20", "Access-Control-Allow-Origin: *")
            : RawHttpServer.Response(200, "OK", "", "Access-Control-Allow-Origin: *"));
        Run(5, "cors", server.BaseUrl + "/from", "--origin", "https://app.example");
        Assert.Equal(["/from", "/t%20"], server.Requests.Select(q => q.Path));
    }

    /// <summary>An archive written before an address was recorded in its escaped form still leads
    /// from one entry to the next, and so does a new one.</summary>
    [Theory]
    [InlineData("/a b?q=é")]
    [InlineData("/a%20b?q=%C3%A9")]
    public async Task A_recorded_redirect_leads_to_its_target_in_either_form(string recorded)
    {
        await using var server = Redirecting("/a%20b?q=%C3%A9");
        string har = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".har");
        try
        {
            string url = server.BaseUrl + "/from";
            Assert.Equal(0, Run(5, "send", url, "--no-auto-token", "-q", "--har", har).Code);
            File.WriteAllText(har, File.ReadAllText(har).Replace("/a%20b?q=%C3%A9", recorded));
            var r = Run(5, "send", url, "--no-auto-token", "--diff", har);
            Assert.True(r.Code == 0, r.Out + r.Err);
        }
        finally { File.Delete(har); }
    }
}
