using System.Text.Json;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>The addresses <c>certapi crawl</c> asks for and reports.</summary>
public sealed class CrawlAddressTests
{
    [Fact]
    public async Task A_link_is_followed_as_it_is_written()
    {
        await using var server = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(200, "OK", "<a href='/end%20'>a</a><a href='/end'>b</a>", "Content-Type: text/html")
            : RawHttpServer.Response(200, "OK", "", "Content-Type: text/plain"));
        var r = Run(5, "crawl", server.BaseUrl + "/", "--no-robots", "--json");
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(["/", "/end", "/end%20"], server.Requests.Select(q => q.Path).Order(StringComparer.Ordinal));
        Assert.Contains("/end%20\"", r.Out);
    }

    [Theory]
    [InlineData("/a%20b")]
    [InlineData("/a b")]
    public async Task A_pattern_may_have_the_address_as_shown_or_decoded(string pattern)
    {
        await using var server = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(200, "OK", "<a href='/a%20b'>a</a><a href='/c'>c</a>", "Content-Type: text/html")
            : RawHttpServer.Response(200, "OK"));
        Assert.Equal(0, Run(5, "crawl", server.BaseUrl + "/", "--no-robots", "--exclude", pattern).Code);
        Assert.Equal(["/", "/c"], server.Requests.Select(q => q.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Json_leaves_out_the_password_of_the_address()
    {
        await using var server = new RawHttpServer(r => r.Path switch
        {
            "/" => RawHttpServer.Response(200, "OK", "<a href='/a?page=2'>a</a>", "Content-Type: text/html"),
            _ => RawHttpServer.Response(302, "Found", "", $"Location: http://svc:CANARY@127.0.0.1/away")
        });
        var r = Run(5, "crawl", server.BaseUrl.Replace("//", "//svc:CANARY@") + "/", "--no-robots", "--json");
        Assert.True(r.Code == 0, r.Err);
        Assert.DoesNotContain("CANARY", r.Out + r.Err);
        var last = JsonDocument.Parse(r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries)[1]).RootElement;
        Assert.Equal(server.BaseUrl.Replace("//", "//svc:REDACTED@") + "/a?page=2", last.GetProperty("Url").GetString());
        Assert.Equal("http://svc:REDACTED@127.0.0.1/away", last.GetProperty("Location").GetString());
        Assert.All(server.Requests, q => Assert.StartsWith("Basic ", q.Header("Authorization")));
    }
}
