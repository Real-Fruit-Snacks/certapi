using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`serve --h2-listener` announces 128 streams at once. A stream that has ended for the caller is
/// still counted for a moment, so a caller that keeps to the limit may be a little above it.</summary>
public class Http2StreamLimitTests
{
    [Fact]
    public async Task Streams_a_little_above_the_announced_number_are_served_and_far_above_it_refused()
    {
        int held = 0;
        using var site = new StreamsKit.Peer(async (stream, stop) =>
        {
            await StreamsKit.HeadAsync(stream, stop);
            Interlocked.Increment(ref held);
            await Task.Delay(Timeout.Infinite, stop);
        });
        await using var serve = await RunningCommand.StartAsync(port =>
            ["serve", site.Http(), "--port", $"{port}", "--no-config", "--no-proxy", "--h2-listener", "--max-connections", "500", "--max-requests", "500"]);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, serve.Port);
        var wire = client.GetStream();
        await wire.WriteAsync(Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        await wire.WriteAsync(Wire.Frame(4, 0, 0, []));

        for (int i = 0; i < 140; i++) await wire.WriteAsync(Wire.Http2Get(2 * i + 1, "/held"));
        await ServersTests.WaitUntil(() => Volatile.Read(ref held) == 140);

        for (int i = 140; i < 400; i++) await wire.WriteAsync(Wire.Http2Get(2 * i + 1, "/held"));
        using var limit = new CancellationTokenSource(Wire.Limit);
        while (true)
        {
            var head = new byte[9];
            await wire.ReadExactlyAsync(head, limit.Token);
            var payload = new byte[head[0] << 16 | head[1] << 8 | head[2]];
            await wire.ReadExactlyAsync(payload, limit.Token);
            if (head[3] != 3) continue;
            Assert.Equal(7, BinaryPrimitives.ReadInt32BigEndian(payload));   // REFUSED_STREAM
            break;
        }
    }
}
