using System.Buffers.Binary;
using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>The HTTP/2 bench opens no more streams than the server takes at a time.</summary>
public sealed class BenchStreamLimitTests
{
    private static readonly TransportOptions Http2 = new() { Version = HttpVersionMode.Http2, FollowRedirects = false, Proxy = ProxyMode.None };

    private static Task WriteFrameAsync(Stream stream, byte type, byte flags, int streamId, byte[] payload, CancellationToken ct)
    {
        byte[] frame = [(byte)(payload.Length >> 16), (byte)(payload.Length >> 8), (byte)payload.Length, type, flags, 0, 0, 0, 0, .. payload];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5), streamId);
        return stream.WriteAsync(frame, ct).AsTask();
    }

    private static async Task<(byte Type, int StreamId)> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        var head = new byte[9];
        await stream.ReadExactlyAsync(head, ct);
        await stream.ReadExactlyAsync(new byte[head[0] << 16 | head[1] << 8 | head[2]], ct);
        return (head[3], BinaryPrimitives.ReadInt32BigEndian(head.AsSpan(5)));
    }

    /// <summary>Takes two streams at a time and says so after a while. It answers each after 5 ms.</summary>
    [Fact]
    public async Task The_limit_is_awaited_and_kept()
    {
        int open = 0, most = 0, refused = 0;
        using var peer = new Peer(async (stream, ct) =>
        {
            await stream.ReadExactlyAsync(new byte[24], ct);
            using var writing = new SemaphoreSlim(1, 1);
            async Task Send(byte type, byte flags, int id, byte[] payload)
            {
                await writing.WaitAsync(ct);
                try { await WriteFrameAsync(stream, type, flags, id, payload, ct); }
                finally { writing.Release(); }
            }
            _ = Task.Run(async () =>
            {
                await Task.Delay(100, ct);
                await Send(4, 0, 0, [0, 3, 0, 0, 0, 2]);
            }, ct);
            while (true)
            {
                var (type, id) = await ReadFrameAsync(stream, ct);
                if (type != 1) continue;
                int now = Interlocked.Increment(ref open);
                most = Math.Max(most, now);
                if (now > 2)
                {
                    Interlocked.Decrement(ref open);
                    refused++;
                    await Send(3, 0, id, [0, 0, 0, 7]);
                    continue;
                }
                _ = Task.Run(async () =>
                {
                    await Task.Delay(5, ct);
                    Interlocked.Decrement(ref open);
                    await Send(1, 5, id, [0x88]);
                }, ct);
            }
        });
        var result = await Bench.RunAsync(new ApiRequest { Method = HttpMethod.Get, Url = peer.Http() }, null, Http2,
            new BenchOptions(Count: 40, Concurrency: 1, UseRawEngine: true, StreamsPerConnection: 20), null, default);
        Assert.Equal((40, 2, 0), (result.Succeeded, most, refused));
    }

    /// <summary>A refused stream was not carried out: the request goes again.</summary>
    [Fact]
    public async Task A_refused_stream_goes_again()
    {
        int refused = 0;
        using var peer = new Peer(async (stream, ct) =>
        {
            await stream.ReadExactlyAsync(new byte[24], ct);
            await WriteFrameAsync(stream, 4, 0, 0, [], ct);
            while (true)
            {
                var (type, id) = await ReadFrameAsync(stream, ct);
                if (type != 1) continue;
                if (id % 4 == 1) refused++;
                await (id % 4 == 1 ? WriteFrameAsync(stream, 3, 0, id, [0, 0, 0, 7], ct) : WriteFrameAsync(stream, 1, 5, id, [0x88], ct));
            }
        });
        var result = await Bench.RunAsync(new ApiRequest { Method = HttpMethod.Get, Url = peer.Http() }, null, Http2,
            new BenchOptions(Count: 5, Concurrency: 1, UseRawEngine: true, StreamsPerConnection: 1), null, default);
        Assert.Equal((5, 5), (result.Succeeded, refused));
    }
}
