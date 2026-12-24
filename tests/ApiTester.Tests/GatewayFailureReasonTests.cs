using System.Net.WebSockets;
using System.IO;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>When a site cannot be reached, the gateway's 502 and its log say why, in the words `send` has
/// for it.</summary>
public class GatewayFailureReasonTests
{
    private static async Task<(string Body, string Log)> FailAsync(MockServer site, params string[] options)
    {
        using var http = ServeFixture.NewClient();
        await using var serve = await RunningCommand.StartAsync(port => ["serve", $"https://localhost:{site.Port}", "--port", $"{port}",
            "--no-config", "--no-proxy", .. options]);
        using var response = await http.GetAsync(serve.Origin + "/x");
        Assert.Equal(502, (int)response.StatusCode);
        string body = await response.Content.ReadAsStringAsync();
        await ServersTests.WaitUntil(() => serve.Error.Contains("-> 502"));
        return (body, serve.Error);
    }

    [Theory]
    [InlineData(MockTlsDefect.None, "its issuer is not trusted here", false)]
    [InlineData(MockTlsDefect.Expired, "it expired on", false)]
    [InlineData(MockTlsDefect.WrongHost, "it was not issued for localhost", true)]
    public async Task An_untrusted_certificate_is_explained(MockTlsDefect defect, string reason, bool h2)
    {
        using var folder = new Folder();
        var made = MockCertificates.Generate(MockTlsMode.Https, folder.At("certs"), defect);
        await using var site = MockServer.Start(0, MockTlsMode.Https, made.ServerCertificate);

        var (body, log) = await FailAsync(site, h2 ? ["--h2-listener"] : []);

        Assert.Contains(reason, body);
        Assert.Contains(reason, log);
        Assert.DoesNotContain("see inner exception", body);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_server_that_wants_a_client_certificate_is_reported_as_that(bool h2)
    {
        using var folder = new Folder();
        var made = MockCertificates.Generate(MockTlsMode.Mtls, folder.At("certs"));
        await using var site = MockServer.Start(0, MockTlsMode.Mtls, made.ServerCertificate);

        var (body, log) = await FailAsync(site, ["--ca-file", folder.At(Path.Combine("certs", "mock-ca.cer")), .. h2 ? new[] { "--h2-listener" } : []]);

        Assert.Contains("asked for a client certificate", body);
        Assert.Contains("asked for a client certificate", log);
    }

    [Fact]
    public async Task The_log_says_why_a_websocket_was_not_relayed()
    {
        using var certificate = StreamsKit.ServerCertificate();
        using var site = new StreamsKit.Peer(StreamsKit.DrainAsync, certificate);
        await using var serve = await RunningCommand.StartAsync(port => ["serve", $"https://127.0.0.1:{site.Port}", "--port", $"{port}",
            "--no-config", "--no-proxy", "--allow-upgrade"]);

        using var client = new ClientWebSocket();
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        await client.ConnectAsync(new Uri($"ws://127.0.0.1:{serve.Port}/feed"), limit.Token);
        Assert.Equal("", await StreamsKit.ReceiveAsync(client, limit.Token));
        await ServersTests.WaitUntil(() => serve.Error.Contains("it is self-signed"));
    }
}
