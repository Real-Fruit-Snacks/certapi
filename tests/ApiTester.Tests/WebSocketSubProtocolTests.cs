using System.IO;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A sub-protocol typed as a header is offered, and the server's choice of it accepted.</summary>
public class WebSocketSubProtocolTests
{
    /// <summary>A server that takes <paramref name="accepted"/>, answers one message and closes.</summary>
    private static Peer Server(string accepted, List<string?> offered) => new(async (stream, ct) =>
    {
        string head = await HeadAsync(stream, ct);
        lock (offered) offered.Add(Header(head, "Sec-WebSocket-Protocol"));
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(
            Header(head, "Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n" +
            $"Sec-WebSocket-Protocol: {accepted}\r\n\r\n"), ct);
        using var socket = WebSocket.CreateFromStream(stream, isServer: true, accepted, Timeout.InfiniteTimeSpan);
        await ReceiveAsync(socket, ct);
        await SendAsync(socket, "answer", ct);
        await stream.WriteAsync(CloseFrame(1000, ""), ct);
        await DrainAsync(stream, ct);
    });

    [Fact]
    public void Ws_opens_with_the_sub_protocol_the_server_picks_from_the_header()
    {
        var offered = new List<string?>();
        using var server = Server("bar", offered);

        var r = Run(5, "ws", server.Ws, "-H", "Sec-WebSocket-Protocol: foo, bar", "-H", "sec-websocket-protocol: Foo", "-m", "hi", "--expect", "1");

        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("answer", r.Out);
        Assert.Equal("foo, bar", Assert.Single(offered));
    }

    [Fact]
    public void Graphql_subscribe_offers_its_own_first_and_then_the_typed_ones()
    {
        var offered = new List<string?>();
        using var server = Server("graphql-transport-ws", offered);

        Run(5, "graphql", "subscribe", server.Ws, "subscription { x }", "-H", "Sec-WebSocket-Protocol: graphql-transport-ws, extra", "--timeout", "5");

        Assert.Equal("graphql-transport-ws, extra", Assert.Single(offered));
    }

    [Fact]
    public void One_that_cannot_be_a_name_is_an_error_not_a_crash()
    {
        var r = Run(5, "ws", "ws://127.0.0.1:9/", "-H", "Sec-WebSocket-Protocol: a b", "-m", "hi", "--expect", "1");
        Assert.Equal(1, r.Code);
        Assert.Contains("error: Sec-WebSocket-Protocol: ", r.Err);
    }
}
