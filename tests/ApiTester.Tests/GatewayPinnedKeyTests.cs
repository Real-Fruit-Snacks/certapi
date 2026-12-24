using System.IO;
using System.Net.WebSockets;
using System.Security.Cryptography;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>--pinnedpubkey holds for the gateway's connections: a server with another key gets nothing.</summary>
public class GatewayPinnedKeyTests
{
    private const string OtherKey = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task Only_a_server_with_a_pinned_key_is_answered_from(bool h2, bool insecure)
    {
        using var folder = new Folder();
        var made = MockCertificates.Generate(MockTlsMode.Https, folder.At("certs"));
        await using var site = MockServer.Start(0, MockTlsMode.Https, made.ServerCertificate);
        string own = "sha256//" + Convert.ToBase64String(SHA256.HashData(made.ServerCertificate.PublicKey.ExportSubjectPublicKeyInfo()));
        string[] trust = insecure ? ["--insecure"] : ["--ca-file", folder.At(Path.Combine("certs", "mock-ca.cer"))];
        using var http = ServeFixture.NewClient();

        async Task<(int, string)> GetAsync(string pin)
        {
            await using var serve = await RunningCommand.StartAsync(port => ["serve", $"https://localhost:{site.Port}", "--port", $"{port}",
                "--no-config", "--no-proxy", "--pinnedpubkey", pin, .. trust, .. h2 ? new[] { "--h2-listener" } : []]);
            using var response = await http.GetAsync(serve.Origin + "/x");
            return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
        }

        var (status, body) = await GetAsync(OtherKey);
        Assert.Equal(502, status);
        Assert.Contains(ApiClient.PinRefusedMessage, body);
        Assert.Equal(200, (await GetAsync(own)).Item1);
    }

    [Fact]
    public async Task A_websocket_is_not_relayed_to_a_server_with_another_key()
    {
        using var certificate = StreamsKit.ServerCertificate();
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            using var socket = await StreamsKit.UpgradeAsync(stream, ct);
            await StreamsKit.SendAsync(socket, "relayed", ct);
        }, certificate);
        await using var serve = await RunningCommand.StartAsync(port => ["serve", $"https://127.0.0.1:{site.Port}", "--port", $"{port}",
            "--no-config", "--no-proxy", "--insecure", "--allow-upgrade", "--pinnedpubkey", OtherKey]);

        using var client = new ClientWebSocket();
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        await client.ConnectAsync(new Uri($"ws://127.0.0.1:{serve.Port}/feed"), limit.Token);
        Assert.Equal("", await StreamsKit.ReceiveAsync(client, limit.Token));   // a close, and no message
        await ServersTests.WaitUntil(() => serve.Error.Contains("--pinnedpubkey"));
    }
}
