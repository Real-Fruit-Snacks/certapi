using System.IO;
using System.Net.WebSockets;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A command whose work was cut short says so, and does not end as if all of it had been done.</summary>
public class CutShortTests
{
    private static string Lines(int count) => string.Concat(Enumerable.Range(1, count).Select(i => $"line {i}\n"));

    /// <summary>A server that takes so many messages, then ends the connection.</summary>
    private static Peer Takes(int messages, Func<Stream, CancellationToken, Task>? end) => new(async (stream, ct) =>
    {
        using var socket = await UpgradeAsync(stream, ct);
        for (int i = 0; i < messages; i++) await ReceiveAsync(socket, ct);
        if (end is null) return;
        await end(stream, ct);
        await DrainAsync(stream, ct);
    });

    [Theory]
    [InlineData(0)]
    [InlineData(1008)]
    [InlineData(1000)]
    public void Ws_that_only_sends_fails_when_the_connection_ends_before_the_input(int code)
    {
        using var server = Takes(3, code == 0 ? null : (stream, ct) => stream.WriteAsync(CloseFrame(code, "enough"), ct).AsTask());
        var r = RunWith(null, 5, Lines(50_000), "ws", server.Ws, "--expect", "0", "-q");
        Assert.Equal(1, r.Code);
        Assert.Contains("the connection ended before the input did", r.Err);
        if (code != 0) Assert.Contains("enough", r.Err);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]      // the server ends it itself after the last line
    public void Ws_that_only_sends_succeeds_when_everything_went_out(bool closes)
    {
        using var server = Takes(3, closes ? (stream, ct) => stream.WriteAsync(CloseFrame(1000, "bye"), ct).AsTask() : async (stream, ct) =>
        {
            using var socket = WebSocket.CreateFromStream(stream, true, null, Timeout.InfiniteTimeSpan);
            await ReceiveAsync(socket, ct);
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "bye", ct);
        });
        var r = RunWith(null, 5, Lines(3), "ws", server.Ws, "--expect", "0");
        Assert.Equal((0, ""), (r.Code, string.Concat(r.Err.Split('\n').Where(l => l.StartsWith("error", StringComparison.Ordinal)))));
        Assert.EndsWith("closed (0 messages received).", r.Err.TrimEnd());
    }

    [Theory]
    [InlineData("--invoke")]
    [InlineData("--stream")]
    public void Signalr_fails_when_the_hub_closes_with_a_call_unanswered(string kind)
    {
        using var hub = Hub(async (socket, _, ct) =>
        {
            await ReceiveAsync(socket, ct);
            await SendAsync(socket, "{\"type\":7}\u001e", ct);
        });
        var r = Run(5, "signalr", hub.Ws, kind, "Get [42]", "-q");
        Assert.Equal(1, r.Code);
        Assert.Contains("error: Get did not complete", r.Err);
    }

    [Theory]
    [InlineData("--json")]
    [InlineData("-q")]
    public void Signalr_prints_no_more_events_than_count_asks_for(string option)
    {
        using var hub = Hub(async (socket, _, ct) =>
        {
            await SendAsync(socket, string.Concat(Enumerable.Range(0, 5).Select(i => Event($"E{i}"))), ct);
            await ReceiveAsync(socket, ct);
        });
        var r = Run(5, "signalr", hub.Ws, "--count", "2", option);
        Assert.Equal(0, r.Code);
        Assert.Equal(["E0", "E1"], r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Trim()[(option == "--json" ? l.IndexOf('E') : 0)..][..2]));
    }

    [Fact]
    public void Signalr_prints_letters_as_they_are()
    {
        using var hub = Hub(async (socket, _, ct) =>
        {
            await ReceiveAsync(socket, ct);
            await SendAsync(socket, "{\"type\":3,\"invocationId\":\"1\",\"result\":\"caf\u00e9 <b>\"}\u001e", ct);
        });
        Assert.Equal("\"caf\u00e9 <b>\"", Run(5, "signalr", hub.Ws, "--invoke", "Get").Out.Trim());
    }

    [Fact]
    public async Task A_batch_that_is_stopped_gives_no_result_for_a_request_it_never_sent()
    {
        for (int round = 0; round < 5; round++)
        {
            int arrived = 0;
            using var stop = new CancellationTokenSource();
            using var server = new Peer(async (stream, ct) =>
            {
                await HeadAsync(stream, ct);
                if (Interlocked.Increment(ref arrived) == 16) stop.Cancel();
                await Task.Delay(Timeout.Infinite, ct);
            });
            var results = new List<BatchResult>();
            string input = string.Concat(Enumerable.Range(0, 400).Select(i => $"GET {server.Http()}{i}\n"));
            await BatchRunner.RunAsync(new StringReader(input), new ApiClient(), null, new TransportOptions { Proxy = ProxyMode.None },
                new BatchOptions(Concurrency: 16), r => { lock (results) results.Add(r); }, ct: stop.Token);
            Assert.Equal(16, results.Count);
        }
    }
}
