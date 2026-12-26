using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using ApiTester.Cli;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A WebSocket through `certapi serve --allow-upgrade`: what the upstream chose is what the
/// client is told, and the request it gets is the one a plain request would be.</summary>
public class GatewayUpgradeTests
{
    /// <summary>Upgrades every connection, choosing this sub-protocol, and then waits for the client.</summary>
    private static StreamsKit.Peer Site(string? chosen, Action<string>? asked = null) => new(async (stream, ct) =>
    {
        string head = await StreamsKit.HeadAsync(stream, ct);
        asked?.Invoke(head);
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(
            StreamsKit.Header(head, "Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n" +
            (chosen is null ? "" : $"Sec-WebSocket-Protocol: {chosen}\r\n") + "\r\n"), ct);
        await stream.WriteAsync(StreamsKit.Frame(1, Encoding.ASCII.GetBytes("hello")), ct);
        await StreamsKit.DrainAsync(stream, ct);
    });

    private static Task<RunningCommand> ServeAsync(int upstream, params string[] options) =>
        RunningCommand.StartAsync(port => ["serve", $"http://127.0.0.1:{upstream}", "--port", $"{port}", "--no-config", "--no-proxy", "--allow-upgrade", .. options]);

    private static async Task<ClientWebSocket> ConnectAsync(RunningCommand serve, CancellationToken ct, params string[] offered)
    {
        var client = new ClientWebSocket();
        foreach (string protocol in offered) client.Options.AddSubProtocol(protocol);
        await client.ConnectAsync(new Uri($"ws://127.0.0.1:{serve.Port}/feed"), ct);
        return client;
    }

    [Theory]
    [InlineData("graphql-ws")]
    [InlineData("graphql-transport-ws")]
    [InlineData(null)]
    public async Task The_client_is_told_the_subprotocol_the_upstream_chose(string? chosen)
    {
        using var site = Site(chosen);
        await using var serve = await ServeAsync(site.Port);
        using var limit = new CancellationTokenSource(ServeFixture.Limit);

        using var client = await ConnectAsync(serve, limit.Token, "graphql-transport-ws", "graphql-ws");

        Assert.Equal("hello", await StreamsKit.ReceiveAsync(client, limit.Token));
        Assert.Equal(chosen ?? "", client.SubProtocol ?? "");
    }

    [Fact]
    public async Task An_upstream_that_never_answers_is_given_up_after_the_timeout_that_was_asked_for()
    {
        using var site = StreamsKit.Peer.Silent();
        await using var serve = await ServeAsync(site.Port, "--timeout", "1");
        using var limit = new CancellationTokenSource(ServeFixture.Limit);

        using var client = await ConnectAsync(serve, limit.Token);

        Assert.Equal("", await StreamsKit.ReceiveAsync(client, limit.Token));
        Assert.Equal(1011, (int?)client.CloseStatus);
        await ServersTests.WaitUntil(() => serve.Error.Contains("no answer to the upgrade within 1 s"));
    }

    [Fact]
    public async Task Request_header_rules_and_the_kept_token_reach_the_upstream()
    {
        using var folder = new Folder();
        string? asked = null;
        using var site = Site(null, head => asked = head);
        var state = new AppState();
        state.SessionTokens.Add(new SessionToken { Origin = $"http://127.0.0.1:{site.Port}", Token = "kept-token", CapturedUtc = DateTime.UtcNow });
        state.SaveTo(folder.At("workspace.json"));

        await using var serve = await ServeAsync(site.Port, "--auto-token", "--workspace", folder.At("workspace.json"), "--request-header", "X-Team: people");
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        using var client = await ConnectAsync(serve, limit.Token);
        await StreamsKit.ReceiveAsync(client, limit.Token);

        Assert.Equal("Bearer kept-token", StreamsKit.Header(asked!, "Authorization"));
        Assert.Equal("people", StreamsKit.Header(asked!, "X-Team"));
    }

    [Fact]
    public async Task What_the_callers_Connection_header_names_is_not_passed_on_and_what_the_gateway_adds_is()
    {
        string? asked = null;
        using var site = Site(null, head => asked = head);
        await using var serve = await ServeAsync(site.Port, "--request-header", "X-Team: people");

        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", serve.Port);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(
            $"GET /feed HTTP/1.1\r\nHost: 127.0.0.1:{serve.Port}\r\nUpgrade: websocket\r\nConnection: Upgrade, X-Own, X-Team\r\nX-Own: 1\r\nX-End: 2\r\n" +
            "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"));
        await ServersTests.WaitUntil(() => asked is not null);

        Assert.Null(StreamsKit.Header(asked!, "X-Own"));
        Assert.Equal("2", StreamsKit.Header(asked!, "X-End"));
        Assert.Equal("people", StreamsKit.Header(asked!, "X-Team"));
    }
}
