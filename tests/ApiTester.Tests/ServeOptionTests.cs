using System.IO;
using ApiTester.Cli;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi serve` does what an option says or refuses the option; it never takes one and leaves
/// it without effect.</summary>
public class ServeOptionTests
{
    [Theory]
    [InlineData("--http3", "--http3")]
    [InlineData("--location", "--location")]
    [InlineData("-L", "--location")]
    [InlineData("--max-redirs 3", "--max-redirs")]
    [InlineData("--show-redirects", "--show-redirects")]
    [InlineData("--compressed", "--compressed")]
    [InlineData("--COMPRESSED", "--compressed")]
    [InlineData("--shadow http://127.0.0.1:1 --shadow-cert-password x", "--shadow-cert")]
    [InlineData("--shadow http://127.0.0.1:1 --shadow-key-file x.key", "--shadow-cert")]
    [InlineData("--retry-on 500", "--retry <n>")]
    [InlineData("--retry-delay 5", "--retry <n>")]
    [InlineData("--retry-unsafe", "--retry <n>")]
    [InlineData("--no-retry-transport", "--retry <n>")]
    [InlineData("--cert-password x", "--cert-file")]
    [InlineData("--key-file x.key", "--cert-file")]
    [InlineData("--key=x.key", "--cert-file")]
    [InlineData("--cert-pin 1", "--cert ")]
    public void An_option_that_cannot_apply_is_a_usage_error(string option, string named)
    {
        var (code, _, error) = StreamsKit.Run(1, ["serve", "http://127.0.0.1:1", "--port", "1", "--no-proxy", "--check", .. option.Split(' ')]);

        Assert.Equal(ExitCodes.Usage, code);
        Assert.Contains(named, error);
    }

    [Theory]
    [InlineData("--no-redirect")]
    [InlineData("--no-decompress")]
    [InlineData("--http1.1")]
    [InlineData("--retry 2 --retry-on 500 --retry-delay 5 --retry-unsafe --no-retry-transport")]
    [InlineData("--RETRY 2 --retry-on 500")]
    public void An_option_that_asks_for_what_the_gateway_does_is_taken(string option)
    {
        var (code, _, error) = StreamsKit.Run(1, ["serve", "http://127.0.0.1:1", "--port", "1", "--no-proxy", "--check", .. option.Split(' ')]);

        Assert.True(code == ExitCodes.Ok, error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Open_shows_the_first_site_whichever_listener_runs(bool h2)
    {
        string? opened = null;
        await using var serve = await RunningCommand.StartAsync(
            port => ["serve", "--upstream", "api=http://127.0.0.1:1", "--port", $"{port}", "--no-config", "--no-proxy", .. h2 ? new[] { "--h2-listener" } : [], "--open"],
            run: (args, output, error, services) => CliApp.Run(args, output, error, services: new CliServices
            {
                Cancel = services.Cancel, UserConfigPath = null, LiveStatePath = services.LiveStatePath,
                ListCertificates = services.ListCertificates, OpenFile = url => opened = url
            }));

        await ServersTests.WaitUntil(() => opened is not null);
        Assert.Equal($"{serve.Origin}/api/", opened);
    }

    [Fact]
    public async Task Recorded_answers_get_the_response_rewrites_too()
    {
        using var folder = new Folder();
        string har = folder.File("s.har", GatewayHeadAnswerTests.Recording("GET", "application/json", """{"next":"http://site.test/y"}""",
            """{"name":"Content-Type","value":"application/json"},{"name":"Set-Cookie","value":"a=b; Domain=site.test; Secure"},{"name":"Location","value":"http://site.test/y"},{"name":"X-Old","value":"1"}"""));
        await using var serve = await RunningCommand.StartAsync(port => ["serve", "http://site.test", "--port", $"{port}", "--no-config", "--replay", har,
            "--browser", "--rewrite-body", "--response-header", "X-New: 2", "--remove-response-header", "X-Old"]);

        var answer = await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Origin: http://localhost:3000", "Connection: close");

        Assert.StartsWith("HTTP/1.1 200 ", answer.Text);
        Assert.Contains("Access-Control-Allow-Origin: http://localhost:3000", answer.Text);
        Assert.Contains("Set-Cookie: a=b\r\n", answer.Text);
        Assert.Contains($"Location: {serve.Origin}/y", answer.Text);
        Assert.Contains("X-New: 2", answer.Text);
        Assert.DoesNotContain("X-Old:", answer.Text);
        Assert.Equal($$"""{"next":"{{serve.Origin}}/y"}""", answer.Body);
    }

    [Fact]
    public async Task A_recorded_path_that_has_the_mount_already_does_not_get_it_twice()
    {
        using var folder = new Folder();
        string har = folder.File("s.har", GatewayHeadAnswerTests.Recording("GET", "text/plain", "", """{"name":"Location","value":"/api/y"}""", status: 302)
            .Replace("http://site.test/x", "http://127.0.0.1:1/api/x"));
        await using var serve = await RunningCommand.StartAsync(port => ["serve", "--upstream", "api=http://site.test", "--port", $"{port}",
            "--no-config", "--replay", har, "--browser"]);

        var answer = await Wire.SendAsync(serve.Port, "GET /api/x HTTP/1.1", "Connection: close");

        Assert.Contains("Location: /api/y\r\n", answer.Text);
    }
}
