using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi serve` for browsers: the origins it takes, a profile's CORS that is switched off, the
/// suffix of --vhost, and the part of a redirect after the #.</summary>
public class ServeOriginsAndRedirectsTests
{
    [Theory]
    [InlineData("Location", "http://UPSTREAM/app#/login", "/app#/login")]
    [InlineData("Location", "http://UPSTREAM/cb?x=1#access_token=a&state=b%2Fc", "/cb?x=1#access_token=a&state=b%2Fc")]
    [InlineData("Location", "http://UPSTREAM/plain", "/plain")]
    [InlineData("Refresh", "0; url=http://UPSTREAM/app#/login", "/app#/login")]
    [InlineData("Content-Location", "http://UPSTREAM/app#/login", "/app#/login")]
    public async Task The_fragment_of_a_redirect_comes_back_with_it(string header, string value, string expected)
    {
        RawHttpServer? site = null;
        site = new RawHttpServer(_ => RawHttpServer.Response(header == "Location" ? 302 : 200, "X", "",
            $"{header}: {value.Replace("UPSTREAM", "127.0.0.1:" + site!.Port)}"));
        await using var held = site;
        await using var serve = await RunningCommand.StartAsync(port =>
            ["serve", "--upstream", $"api={site.BaseUrl}", "--port", $"{port}", "--no-config", "--no-proxy", "--rewrite-location"]);

        var answer = await Wire.SendAsync(serve.Port, "GET /api/x HTTP/1.1", "Connection: close");

        string line = answer.Text.Split("\r\n").Single(l => l.StartsWith(header + ":", StringComparison.OrdinalIgnoreCase));
        Assert.EndsWith($"127.0.0.1:{serve.Port}/api{expected}", line);
    }

    /// <summary>With --vhost the gateway names another host of its own.</summary>
    [Fact]
    public void The_fragment_comes_back_with_a_redirect_to_another_site_of_the_gateway()
    {
        var options = new BrowserOptions(false, null, false, true, false, LocalOrigin: new Uri("http://api.gw.localhost:8819"))
        { GatewayPathFor = to => to.Host == "hr.corp" ? "http://hr.gw.localhost:8819" + to.PathAndQuery : null };

        var sent = BrowserRewriter.RewriteResponseHeaders([new("Location", "https://hr.corp/app?x=1#/login")], null,
            new GatewayRoute("/", new Uri("https://api.corp")), options, out _);

        Assert.Equal("http://hr.gw.localhost:8819/app?x=1#/login", Assert.Single(sent, h => h.Key == "Location").Value);
    }

    [Theory]
    [InlineData("https://app.test/", "https://app.test")]
    [InlineData("https://app.test/some/page", "https://app.test")]
    [InlineData("https://App.Test:443", "https://app.test")]
    [InlineData("http://localhost:3000", "http://localhost:3000")]
    [InlineData("null", "null")]
    [InlineData("tauri://localhost", "tauri://localhost")]
    [InlineData("chrome-extension://abcdef/", "chrome-extension://abcdef")]
    public async Task An_origin_is_taken_as_a_browser_writes_it(string typed, string sent)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        await using var serve = await RunningCommand.StartAsync(port =>
            ["serve", site.BaseUrl, "--port", $"{port}", "--no-config", "--no-proxy", "--cors", typed]);

        var answer = await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Origin: " + sent, "Connection: close");

        Assert.StartsWith("HTTP/1.1 200 ", answer.Text);
        Assert.Contains("Access-Control-Allow-Origin: " + sent + "\r\n", answer.Text);
    }

    [Theory]
    [InlineData("app.test")]
    [InlineData("*")]
    [InlineData("https://*.app.test")]
    [InlineData("https://")]
    public void A_value_that_no_page_can_have_as_its_origin_is_a_usage_error(string typed)
    {
        var r = StreamsKit.Run(5, "serve", "https://site.invalid", "--port", "8819", "--cors", "https://fine.test," + typed, "--check");

        Assert.Equal(2, r.Code);
        Assert.Contains($"--cors '{typed}'", r.Err);
    }

    private static (int Code, string Out, string Err) WithProfile(string serve, params string[] options)
    {
        using var folder = new Folder();
        string config = folder.File("cfg.json", """{"profiles":{"corp":{"serve":{""" + serve + "}}}}");
        var so = new System.IO.StringWriter();
        var se = new System.IO.StringWriter();
        int code = ApiTester.Cli.CliApp.Run(["serve", "https://site.invalid", "--port", "8819", "--check", "--config", config, "--profile", "corp", .. options],
            so, se, services: RunningCommand.Services(default));
        return (code, so.ToString(), se.ToString());
    }

    private const string Shaped = "\"corsHeaders\":[\"X-A\"],\"corsExpose\":[\"X-B\"],\"corsMethods\":[\"GET\"],\"corsMaxAge\":60,\"corsCredentials\":false";

    [Theory]
    [InlineData("\"browser\":true,\"cors\":true,", "--no-browser", "--no-cors")]
    [InlineData("\"cors\":true,", "--no-cors")]
    [InlineData("\"browser\":true,", "--no-browser")]
    public void Switching_a_profile_s_CORS_off_takes_what_shapes_it_along(string on, params string[] off)
    {
        var r = WithProfile(on + Shaped, off);
        Assert.True(r.Code == 0, r.Err);

        var with = WithProfile(on + Shaped);
        Assert.True(with.Code == 0, with.Err);
        Assert.NotEqual(r.Out, with.Out);

        var typed = WithProfile(on + Shaped, [.. off, "--cors-headers", "X-C"]);
        Assert.Equal(2, typed.Code);
        Assert.Contains("--cors-headers", typed.Err);
    }

    [Theory]
    [InlineData("bad_suffix!")]
    [InlineData("a b")]
    [InlineData("gw.localhost/x")]
    public void A_vhost_suffix_that_is_no_host_name_is_a_usage_error(string suffix)
    {
        var r = StreamsKit.Run(5, "serve", "https://site.invalid", "--port", "8819", "--vhost", suffix, "--check");

        Assert.Equal(2, r.Code);
        Assert.Contains($"--vhost '{suffix}'", r.Err);
        Assert.Equal(0, StreamsKit.Run(5, "serve", "https://site.invalid", "--port", "8819", "--vhost", "gw.localhost", "--check").Code);
    }
}
