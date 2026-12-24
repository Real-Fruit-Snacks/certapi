using ApiTester.Cli;

namespace ApiTester.Tests.Servers;

/// <summary>`serve --token` as a bearer token: the scheme's name may be written in any case.</summary>
public class ServeTokenSchemeTests
{
    [Theory]
    [InlineData("Bearer")]
    [InlineData("bearer")]
    [InlineData("BEARER")]
    [InlineData("bearer", "--h2-listener")]
    public async Task The_token_is_taken_and_kept_from_the_site(string scheme, params string[] listener)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        await using var serve = await RunningCommand.StartAsync(port =>
            new[] { "serve", site.BaseUrl, "--port", $"{port}", "--token", "a-long-enough-token" }.Concat(listener));

        Assert.StartsWith("HTTP/1.1 200", (await Wire.SendAsync(serve.Port, "GET /a HTTP/1.1", $"Authorization: {scheme} a-long-enough-token", "Connection: close")).Text);
        Assert.StartsWith("HTTP/1.1 401", (await Wire.SendAsync(serve.Port, "GET /b HTTP/1.1", $"Authorization: {scheme} another-token", "Connection: close")).Text);
        Assert.Null(Assert.Single(site.Requests).Header("Authorization"));
    }

    [Fact]
    public void The_help_says_whose_pages_cors_admits_without_a_value()
    {
        string help = ServersTests.Run("serve", "--help").Output;
        Assert.DoesNotContain("own Origin is echoed", help);
        Assert.Contains("pages on this machine", help);
    }
}
