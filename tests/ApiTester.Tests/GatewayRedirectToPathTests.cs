using ApiTester.Core;

namespace ApiTester.Tests.Servers;

/// <summary>An address without a host in a response of a site that is mounted at a path: what the
/// browser makes of it has to lead back to that site.</summary>
public class GatewayRedirectToPathTests
{
    private static string Rewritten(string mount, string header, string value)
    {
        var options = new BrowserOptions(false, null, false, RewriteLocation: true, false, new Uri("http://127.0.0.1:8080"));
        var result = BrowserRewriter.RewriteResponseHeaders(new KeyValuePair<string, string>[] { new(header, value) }, null,
            new GatewayRoute(mount, new Uri("https://site.test")), options, out var warnings);
        Assert.Empty(warnings);
        return Assert.Single(result).Value;
    }

    [Theory]
    [InlineData("Location", "/login?next=/home", "/api/login?next=/home")]
    [InlineData("Location", "/", "/api/")]
    [InlineData("Location", "/api/echo", "/api/api/echo")]
    [InlineData("Content-Location", "/items/7", "/api/items/7")]
    [InlineData("Refresh", "5; url=/login", "5; url=/api/login")]
    [InlineData("Refresh", "0;URL='/login'", "0;URL='/api/login'")]
    [InlineData("Link", "</items?page=2>; rel=\"next\", </app.css>; rel=preload", "</api/items?page=2>; rel=\"next\", </api/app.css>; rel=preload")]
    public void A_path_from_the_site_s_root_gets_the_mount_in_front(string header, string value, string expected)
    {
        Assert.Equal(expected, Rewritten("/api", header, value));
        Assert.Equal(value, Rewritten("/", header, value));
    }

    [Theory]
    [InlineData("Location", "next")]
    [InlineData("Location", "../up")]
    [InlineData("Location", "?page=2")]
    [InlineData("Location", "")]
    [InlineData("Content-Location", "7.json")]
    [InlineData("Refresh", "5")]
    [InlineData("Refresh", "5; url=next")]
    [InlineData("Link", "<next>; rel=\"next\"")]
    public void A_path_from_the_page_s_own_place_stays_as_it_is(string header, string value) =>
        Assert.Equal(value, Rewritten("/api", header, value));

    [Fact]
    public void A_site_named_in_the_path_keeps_its_place_too() =>
        Assert.Equal("/_/https://site.test/login", Rewritten("/_/https://site.test", "Location", "/login"));

    [Fact]
    public async Task Following_the_redirect_reaches_the_same_site_with_another_one_at_the_root()
    {
        await using var root = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "root"));
        await using var api = new RawHttpServer(r => r.Path == "/old"
            ? RawHttpServer.Response(302, "Found", "", "Location: /new") : RawHttpServer.Response(200, "OK", "api"));
        await using var serve = await RunningCommand.StartAsync(port =>
            new[] { "serve", root.BaseUrl, "--port", $"{port}", "--upstream", $"api={api.BaseUrl}", "--rewrite-location" });
        var moved = await Wire.SendAsync(serve.Port, "GET /api/old HTTP/1.1", "Connection: close");
        string location = moved.Text.Split("\r\n").Single(l => l.StartsWith("Location: "))["Location: ".Length..];

        Assert.Equal("/api/new", location);
        Assert.Equal("api", (await Wire.SendAsync(serve.Port, $"GET {location} HTTP/1.1", "Connection: close")).Body);
    }
}
