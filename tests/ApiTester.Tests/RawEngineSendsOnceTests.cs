using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>The raw engines send a request that may change something once, also when a kept connection
/// ends without an answer.</summary>
public sealed class RawEngineSendsOnceTests
{
    /// <summary>Answers the first request of each connection. Then it takes a second one and hangs up,
    /// or hangs up right after the answer.</summary>
    private sealed class Site : IDisposable
    {
        private readonly Peer _peer;
        public ConcurrentQueue<string> Lines { get; } = new();
        public string Url => _peer.Http();

        public Site(bool takeSecond) => _peer = new Peer(async (stream, ct) =>
        {
            for (int i = 0; i < (takeSecond ? 2 : 1); i++)
            {
                Lines.Enqueue((await HeadAsync(stream, ct)).Split("\r\n")[0]);
                if (i == 0) await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), ct);
            }
        });

        public void Dispose() => _peer.Dispose();
    }

    [Theory]
    [InlineData("POST", 2)]
    [InlineData("GET", 3)]
    public void Fuzz(string method, int received)
    {
        using var site = new Site(takeSecond: true);
        using var dir = new TempDirectory();
        File.WriteAllLines(dir.At("w.txt"), [$"{method} /1", $"{method} /2"]);
        Run(5, "fuzz", site.Url, "-w", dir.At("w.txt"), "--raw-engine", "--no-auto-token", "--concurrency", "1", "-q", "--no-proxy");
        Assert.Equal(received, site.Lines.Count);
    }

    [Theory]
    [InlineData("POST", 2)]
    [InlineData("GET", 3)]
    public void Bench(string method, int received)
    {
        using var site = new Site(takeSecond: true);
        Run(5, "bench", site.Url, "-X", method, "-n", "2", "-c", "1", "--raw-engine", "--no-proxy");
        Assert.Equal(received, site.Lines.Count);
    }

    [Fact]
    public async Task A_connection_closed_between_two_posts_is_replaced()
    {
        using var site = new Site(takeSecond: false);
        var request = new ApiRequest { Method = HttpMethod.Post, Url = site.Url, Body = "a" };
        using var worker = new RawHttpBenchWorker(request, null, new TransportOptions { FollowRedirects = false, Proxy = ProxyMode.None }, null);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(200, (await worker.SendOnceAsync(default))!.Value.Status);
            await Task.Delay(100);
        }
        Assert.Equal(3, site.Lines.Count);
    }
}
