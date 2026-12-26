using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The mock server echoes WebSocket messages up to 16 MB, and closes with 1009 above that. The length a
/// frame claims is not memory it gets.</summary>
public class WebSocketMessageLimitTests
{
    private const int Limit = 16 * 1024 * 1024;

    /// <summary>A connection that has been upgraded, to write frames on by hand.</summary>
    private static async Task<NetworkStream> UpgradedAsync(int port, CancellationToken ct)
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, ct);
        var stream = client.GetStream();
        await stream.WriteAsync("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"u8.ToArray(), ct);
        Assert.StartsWith("HTTP/1.1 101", await StreamsKit.HeadAsync(stream, ct));
        return stream;
    }

    [Theory]
    [InlineData(1L << 30)]
    [InlineData((long)Limit + 1)]
    [InlineData(long.MinValue)]
    [InlineData(long.MaxValue)]
    public async Task A_frame_that_claims_too_much(long claimed)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var stream = await UpgradedAsync(mock.Port, limit.Token);
        byte[] length = BitConverter.GetBytes(claimed);
        if (BitConverter.IsLittleEndian) Array.Reverse(length);

        long before = GC.GetTotalAllocatedBytes();
        await stream.WriteAsync((byte[])[0x82, 0x80 | 127, .. length, 1, 2, 3, 4], limit.Token);
        var answer = new byte[4];
        await stream.ReadExactlyAsync(answer, limit.Token);

        Assert.Equal([0x88, 2, 0x03, 0xF1], answer);
        Assert.InRange(GC.GetTotalAllocatedBytes() - before, 0, 100 * 1024 * 1024);
    }

    [Fact]
    public async Task A_message_that_grows_too_long_in_pieces()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var socket = new ClientWebSocket();
        socket.Options.Proxy = null;
        await socket.ConnectAsync(new Uri($"ws://127.0.0.1:{mock.Port}/ws"), limit.Token);
        var piece = new byte[Limit / 4];
        for (int i = 0; i < 4; i++) await socket.SendAsync(piece, WebSocketMessageType.Binary, false, limit.Token);
        await socket.SendAsync(new byte[1], WebSocketMessageType.Binary, true, limit.Token);

        var answer = await socket.ReceiveAsync(new byte[16], limit.Token);
        Assert.Equal(WebSocketMessageType.Close, answer.MessageType);
        Assert.Equal(WebSocketCloseStatus.MessageTooBig, socket.CloseStatus);
    }

    [Fact]
    public async Task A_client_that_sends_far_too_much_at_once_still_hears_why()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var socket = new ClientWebSocket();
        socket.Options.Proxy = null;
        await socket.ConnectAsync(new Uri($"ws://127.0.0.1:{mock.Port}/ws"), limit.Token);
        await socket.SendAsync(new byte[2 * Limit], WebSocketMessageType.Binary, true, limit.Token);

        await socket.ReceiveAsync(new byte[16], limit.Token);
        Assert.Equal(WebSocketCloseStatus.MessageTooBig, socket.CloseStatus);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(70_000)]
    [InlineData(Limit)]
    public async Task What_fits_comes_back(int length)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var socket = new ClientWebSocket();
        socket.Options.Proxy = null;
        await socket.ConnectAsync(new Uri($"ws://127.0.0.1:{mock.Port}/ws"), limit.Token);
        // Twice, because the first must not count towards the second.
        for (int i = 0; i < 2; i++)
        {
            await socket.SendAsync(new byte[length], WebSocketMessageType.Binary, true, limit.Token);
            var buffer = new byte[65536];
            int got = 0;
            WebSocketReceiveResult part;
            do { part = await socket.ReceiveAsync(buffer, limit.Token); got += part.Count; } while (!part.EndOfMessage);
            Assert.Equal((WebSocketMessageType.Binary, length), (part.MessageType, got));
        }
    }
}
