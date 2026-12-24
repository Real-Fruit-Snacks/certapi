using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What `certapi guard` does with a target that never answers, a webhook that takes no alerts,
/// and targets that look the same once their secrets are left out.</summary>
public class GuardRoundsTests
{
    private static GuardTargetConfig Target(string url, double maxLatencyMs = 100) =>
        new() { Name = url, Url = url, MaxLatencyMs = maxLatencyMs };

    [Fact]
    public async Task A_target_that_never_answers_is_down_and_does_not_hold_up_the_others()
    {
        using var silent = StreamsKit.Peer.Silent();
        await using var good = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, [Target(good.BaseUrl + "/", 20_000), Target(silent.Http())])
        {
            ShortestProbe = TimeSpan.FromMilliseconds(500)
        };

        for (int round = 1; round <= 2; round++)
        {
            var summary = await guard.ProbeOnceAsync(CancellationToken.None).WaitAsync(Wire.Limit);
            Assert.Equal([true, false], summary.Targets.Select(t => t.Healthy));
            Assert.Equal(round, good.Requests.Count);
        }
    }

    [Fact]
    public async Task Its_pages_answer_HEAD_without_a_body()
    {
        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, [Target("http://127.0.0.1:1/")]);
        guard.StartMetricsServer();
        using var http = new System.Net.Http.HttpClient { Timeout = Wire.Limit };
        foreach (string page in new[] { "metrics", "health" })
        {
            using var answer = await http.SendAsync(new(System.Net.Http.HttpMethod.Head, $"http://127.0.0.1:{guard.MetricsPort}/{page}"));
            Assert.True(answer.Content.Headers.ContentLength > 0);
        }
    }

    [Theory]
    [InlineData(500, 10)]
    [InlineData(8_000, 16)]
    [InlineData(20_000, 30)]
    [InlineData(45_000, 45)]   // slower than that is still allowed, so the probe waits for it
    [InlineData(0, 30)]        // no limit given
    public async Task A_probe_gets_twice_the_latency_its_target_is_allowed_within_bounds(double allowedMs, int seconds)
    {
        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, [Target("http://127.0.0.1:1/")]);
        Assert.Equal(TimeSpan.FromSeconds(seconds), guard.ProbeTimeout(allowedMs));
    }

    [Fact]
    public async Task An_alert_that_does_not_arrive_is_reported_without_the_token_in_the_address()
    {
        await using var site = new RawHttpServer(r => RawHttpServer.Response(r.Path.StartsWith("/hook") ? 403 : 500, "No"));
        var refused = StreamsKit.Run(5, "guard", site.BaseUrl + "/x", "--once", "--webhook", site.BaseUrl + "/hook/T0KEN?key=S3CRET");
        Assert.Equal(1, refused.Code);
        Assert.Contains($"warning: an alert was not delivered to the webhook at {site.BaseUrl}: ", refused.Err);
        Assert.Contains("403", refused.Err);
        Assert.DoesNotContain("T0KEN", refused.Err);
        Assert.DoesNotContain("S3CRET", refused.Err);

        var nobody = StreamsKit.Run(5, "guard", site.BaseUrl + "/x", "--once", "--webhook", "http://127.0.0.1:1/hook");
        Assert.Contains("warning: an alert was not delivered to the webhook at http://127.0.0.1:1: ", nobody.Err);
    }

    [Fact]
    public async Task A_webhook_that_keeps_failing_is_reported_once_and_so_is_its_recovery()
    {
        bool takesAlerts = false;
        await using var site = new RawHttpServer(r => RawHttpServer.Response(r.Path == "/hook" && takesAlerts ? 200 : 500, "x"));
        using var client = new ApiClient();
        var said = new List<string>();
        await using var guard = new PostureGuard(client, [Target(site.BaseUrl + "/x")], webhookUrl: site.BaseUrl + "/hook", onWebhook: said.Add);

        for (int i = 0; i < 3; i++) await guard.ProbeOnceAsync(CancellationToken.None).WaitAsync(Wire.Limit);
        Assert.Contains("HTTP 500", Assert.Single(said));
        takesAlerts = true;
        for (int i = 0; i < 2; i++) await guard.ProbeOnceAsync(CancellationToken.None).WaitAsync(Wire.Limit);
        Assert.Equal(2, said.Count);
        Assert.Contains("again", said[1]);
    }

    [Fact]
    public async Task Targets_that_differ_only_in_their_query_have_series_of_their_own_and_show_no_secret()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        var (code, output, error) = StreamsKit.Run(5, "guard", site.BaseUrl + "/x?api_key=S3CRET1", site.BaseUrl + "/x?api_key=S3CRET2",
            site.BaseUrl + "/x?api_key=S3CRET3", "--once", "--prometheus");

        Assert.True(code == 0, error);
        Assert.DoesNotContain("S3CRET", output + error);
        var series = output.Split('\n').Where(l => l.Length > 0 && l[0] != '#').Select(l => l[..l.LastIndexOf(' ')]).ToList();
        Assert.Equal(3, series.Count(s => s.StartsWith("certapi_guard_up{")));
        Assert.Equal(series.Distinct(), series);
    }

    [Fact]
    public async Task The_time_of_a_line_says_that_it_is_utc()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        var r = StreamsKit.Run(5, "guard", site.BaseUrl + "/", "--once");
        Assert.True(r.Code == 0, r.Err);
        Assert.Matches(@"^\[\d\d:\d\d:\d\dZ\] UP", r.Out);
    }
}
