using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`certapi crawl` says which pages it did not get to, and shows no credential of an address.</summary>
public sealed class CrawlReportTests
{
    private static readonly string Slow = new string('a', 40) + "!";

    private static RawHttpServer Site(string page, string robots = "") => new(r =>
        r.Path == "/robots.txt" ? RawHttpServer.Response(200, "OK", robots, "Content-Type: text/plain")
        : r.Path == "/index.html" ? RawHttpServer.Response(200, "OK", page, "Content-Type: text/html")
        : RawHttpServer.Response(200, "OK", "x", "Content-Type: text/plain"));

    /// <summary>A pattern that needs too long for one address: the others are still visited, and that one
    /// is reported.</summary>
    [Fact]
    public async Task An_address_a_pattern_could_not_be_tried_on_is_reported()
    {
        await using var server = Site($"<a href='/{Slow}'>1</a><a href='/two'>2</a><a href='/three'>3</a>");
        using var folder = new CliFolder();

        var r = folder.Run("crawl", server.BaseUrl + "/index.html", "--exclude", "^http://[^/]+/(a+)+$", "--json", "--no-config");

        Assert.Equal(1, r.Code);
        Assert.Contains("--exclude pattern took longer", r.Out);
        Assert.Contains(server.Requests, q => q.Path == "/two");
        Assert.Contains(server.Requests, q => q.Path == "/three");
        Assert.DoesNotContain(server.Requests, q => q.Path.Contains('!'));
    }

    [Fact]
    public async Task A_robots_file_with_many_stars_costs_no_page()
    {
        string path = "/" + new string('a', 200);
        await using var server = Site($"<a href='{path}'>1</a><a href='/two'>2</a>", "User-agent: *\nDisallow: /*a*a*a*a*a*a*a*a*a*a*b\n");
        using var folder = new CliFolder();

        var r = folder.Run("crawl", server.BaseUrl + "/index.html", "--no-config");

        Assert.True(r.Code == 0, r.Out + r.Err);
        Assert.Contains("3 URL(s): 3 ok, 0 broken", r.Err.Replace(" 0 redirected,", ""));
        Assert.Contains(server.Requests, q => q.Path == path);
    }

    [Theory]
    [InlineData("/private", "/private/x", true)]
    [InlineData("/private", "/public", false)]
    [InlineData("/*.pdf$", "/a/b.pdf", true)]
    [InlineData("/*.pdf$", "/a/b.pdf?x=1", false)]
    [InlineData("/*.pdf", "/a/b.pdf?x=1", true)]
    [InlineData("/a*b*c", "/a1b2c3", true)]
    [InlineData("/a*b*c", "/a1c2b3", false)]
    [InlineData("/a*a$", "/a", false)]
    [InlineData("/a*a$", "/aa", true)]
    [InlineData("/exact$", "/exact", true)]
    [InlineData("/exact$", "/exactly", false)]
    [InlineData("*", "/x", true)]
    [InlineData("/a.c", "/abc", false)]
    [InlineData("/*$", "/", true)]
    [InlineData("/A", "/a", false)]
    public void The_wildcards_of_a_robots_file(string pattern, string path, bool disallowed) =>
        Assert.Equal(!disallowed, RobotsRules.Parse($"User-agent: *\nDisallow: {pattern}\n").Allows(new Uri("http://a.test" + path)));

    [Fact]
    public async Task The_json_output_hides_the_credentials_of_an_address()
    {
        await using var server = new RawHttpServer(r => r.Path.StartsWith("/x", StringComparison.Ordinal)
            ? RawHttpServer.Response(302, "Found", "", "Location: /y?token=synth-three") : RawHttpServer.Response(200, "OK", "x"));
        using var folder = new CliFolder();

        var r = folder.Run("crawl", server.BaseUrl + "/x?api_key=synth-one&token=synth-two&page=2", "--json", "--no-config");

        Assert.True(r.Code == 0, r.Err);
        Assert.DoesNotContain("synth-", r.Out);
        Assert.Contains("page=2", r.Out);
        Assert.Contains(server.Requests, q => q.Path == "/y?token=synth-three");   // sent as it is
    }
}
