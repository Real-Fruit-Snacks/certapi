using System.IO;
using System.Net.Http;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Both engines of `bench` ask an HTTP/2 server for the site that a Host header names.</summary>
public class BenchHostHeaderTests
{
    [Theory]
    [InlineData(true, "other.example", "other.example")]
    [InlineData(false, "other.example", "other.example")]
    [InlineData(true, "other.example:8443", "other.example:8443")]
    [InlineData(true, null, "127.0.0.1:")]
    [InlineData(true, " ", "127.0.0.1:")]
    public async Task The_site_asked_for(bool raw, string? host, string authority)
    {
        var got = new MemoryStream();
        using var peer = new Peer(async (stream, ct) =>
        {
            await stream.WriteAsync(new byte[] { 0, 0, 0, 4, 0, 0, 0, 0, 0 }, ct);
            var buffer = new byte[65536];
            for (int read; (read = await stream.ReadAsync(buffer, ct)) > 0;)
            {
                got.Write(buffer, 0, read);
                if (!Requests(got.ToArray()).Any()) continue;
                await stream.WriteAsync(new byte[] { 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88 }, ct);   // 200, and the end of it
            }
        });
        var request = new ApiRequest { Method = HttpMethod.Get, Url = peer.Http(), Headers = host is null ? [] : [new("Host", host)] };
        await Bench.RunAsync(request, null, new TransportOptions { Version = HttpVersionMode.Http2, FollowRedirects = false, Proxy = ProxyMode.None },
            new BenchOptions(Count: 1, Concurrency: 1, UseRawEngine: raw), null, default).WaitAsync(TimeSpan.FromSeconds(30));

        string sent = Requests(got.ToArray()).First();
        Assert.Contains(":authority: " + authority, sent);
        Assert.DoesNotContain(" host: ", sent);
    }

    private static IEnumerable<string> Requests(byte[] bytes) =>
        Http2FrameReader.Read(bytes, WireDirection.Sent, null, true).Frames.Select(f => f.ToString()).Where(f => f.Contains(":authority"));
}
