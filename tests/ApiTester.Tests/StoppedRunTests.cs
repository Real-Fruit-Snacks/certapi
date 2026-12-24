using System.IO;
using System.Text;
using System.Text.Json;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A command that Ctrl+C ends before its work is done says how far it got and exits 1.</summary>
public sealed class StoppedRunTests
{
    [Fact]
    public async Task Mqtt_names_the_messages_it_published()
    {
        using var stop = new CancellationTokenSource();
        using var broker = new Peer(async (stream, ct) =>
        {
            await PacketAsync(stream, ct);   // CONNECT
            await stream.WriteAsync(new byte[] { 0x20, 0x02, 0x00, 0x00 }, ct);
            var (_, body) = await PacketAsync(stream, ct);   // PUBLISH to "x"
            await stream.WriteAsync(new byte[] { 0x40, 0x02, body[3], body[4] }, ct);
            await PacketAsync(stream, ct);
            stop.Cancel();   // the second message has no answer yet
            await DrainAsync(stream, ct);
        });
        var r = await StoppableRun.WithInput(stop.Token, "one\ntwo\nthree\n",
            "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "--publish", "x", "--qos", "1", "-q");
        Assert.Equal("error: cancelled before everything was published (1 message published)", r.Err.Trim());
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public async Task Mqtt_that_only_listens_is_ended_without_an_error()
    {
        using var stop = new CancellationTokenSource();
        using var broker = new Peer(async (stream, ct) =>
        {
            await MqttAsync(stream, 4, ct);
            stop.CancelAfter(200);
            await DrainAsync(stream, ct);
        });
        var r = await StoppableRun.Async(stop.Token, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a");
        Assert.Contains("cancelled.", r.Err);
        Assert.Equal(0, r.Code);
    }

    [Theory]
    [InlineData]
    [InlineData("--json")]
    public async Task Crawl_says_how_many_pages_it_did_not_visit(params string[] more)
    {
        using var stop = new CancellationTokenSource();
        await using var site = new RawHttpServer(r =>
        {
            if (r.Path == "/a") { stop.Cancel(); Thread.Sleep(300); }
            return RawHttpServer.Response(200, "OK", "<a href=/a>a</a><a href=/b>b</a><a href=/c>c</a>", "Content-Type: text/html");
        });
        var r = await StoppableRun.Async(stop.Token, ["crawl", site.BaseUrl + "/", "--no-robots", "--parallel", "1", .. more]);
        Assert.Contains("cancelled with 3 found URL(s) not visited", r.Err);
        Assert.DoesNotContain("Request cancelled", r.Out + r.Err);
        Assert.Equal(1, r.Code);
    }

    [Theory]
    [InlineData("cancelled after 2 of 100 requests", "-n", "100")]
    [InlineData(" of 60 s", "--duration", "60")]
    public async Task Bench_says_how_much_of_the_plan_it_carried_out(string said, params string[] plan)
    {
        using var stop = new CancellationTokenSource();
        int answered = 0;
        await using var site = new RawHttpServer(_ =>
        {
            if (Interlocked.Increment(ref answered) == 3) { stop.Cancel(); Thread.Sleep(300); }
            return RawHttpServer.Response(200, "OK", "ok");
        });
        var r = await StoppableRun.Async(stop.Token, ["bench", site.BaseUrl + "/", "-c", "1", .. plan]);
        Assert.Contains("note: cancelled after", r.Out);
        Assert.Contains(said, r.Out);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public async Task Bench_says_so_in_its_json_as_well()
    {
        using var stop = new CancellationTokenSource();
        await using var site = new RawHttpServer(_ => { stop.Cancel(); Thread.Sleep(300); return RawHttpServer.Response(200, "OK", "ok"); });
        var r = await StoppableRun.Async(stop.Token, "bench", site.BaseUrl + "/", "-c", "1", "-n", "5", "--json");
        Assert.Contains(JsonDocument.Parse(r.Out).RootElement.GetProperty("notes").EnumerateArray(), n => n.GetString() == "cancelled after 0 of 5 requests");
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public async Task Cassette_replay_stops_and_does_not_call_the_rest_different()
    {
        using var dir = new TempDirectory();
        var doc = new CassetteDocument();
        for (int i = 0; i < 5; i++)
            doc.Entries.Add(new CassetteEntry { Index = i, Method = "GET", Url = "http://recorded.test/" + i, StatusCode = 200, ResponseBody = "ok", ResponseContentType = "text/plain" });
        CassetteArchive.Save(doc, dir.At("c.certsnap"), compress: false);
        using var stop = new CancellationTokenSource();
        await using var site = new RawHttpServer(r =>
        {
            if (r.Path == "/2") { stop.Cancel(); Thread.Sleep(300); }
            return RawHttpServer.Response(200, "OK", "ok", "Content-Type: text/plain");
        });
        string[] replay = ["cassette", "replay", dir.At("c.certsnap"), "--base-url", site.BaseUrl, "--diff", "--json"];
        var r = await StoppableRun.Async(stop.Token, replay);
        Assert.Contains("cancelled: 3 of 5 entries were not replayed", r.Err);
        var report = JsonDocument.Parse(r.Out).RootElement;
        Assert.Equal(2, report.GetProperty("totalCompared").GetInt32());
        Assert.Equal(2, report.GetProperty("entries").GetArrayLength());
        Assert.DoesNotContain("Transport error", r.Out);
        Assert.Equal(1, r.Code);
        Assert.Equal(3, site.Requests.Count);
    }
}
