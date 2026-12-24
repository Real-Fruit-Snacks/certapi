using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A Content-Type that was typed goes out whether or not there is a body, as curl sends it.</summary>
public class TypeWithoutBodyTests
{
    private static RawHttpServer Site() => new(_ => RawHttpServer.Response(200, "OK", "ok"));

    [Theory]
    [InlineData("GET")]
    [InlineData("HEAD")]
    [InlineData("DELETE")]
    [InlineData("POST")]
    public async Task Send_sends_it(string method)
    {
        await using var site = Site();
        var r = StreamsKit.Run(15, "send", site.BaseUrl + "/x", "-X", method, "--no-proxy", "-s", "-H", "Content-Type: application/vnd.api+json");
        Assert.True(r.Code == 0, r.Err);
        var asked = Assert.Single(site.Requests);
        Assert.Equal("application/vnd.api+json", asked.Header("Content-Type"));
        Assert.Null(asked.Header("Transfer-Encoding"));
        Assert.Empty(asked.Body);
    }

    [Fact]
    public async Task The_other_headers_that_describe_a_body_are_sent_too()
    {
        await using var site = Site();
        var r = StreamsKit.Run(15, "send", site.BaseUrl + "/x", "--no-proxy", "-s", "-H", "Expires: 0", "-H", "Content-Language: de");
        Assert.True(r.Code == 0, r.Err);
        var asked = Assert.Single(site.Requests);
        Assert.Equal("0", asked.Header("Expires"));
        Assert.Equal("de", asked.Header("Content-Language"));
        Assert.Null(asked.Header("Content-Type"));
    }

    [Fact]
    public async Task A_request_without_one_is_sent_as_before()
    {
        await using var site = Site();
        Assert.Equal(0, StreamsKit.Run(15, "send", site.BaseUrl + "/x", "--no-proxy", "-s").Code);
        Assert.Equal(0, StreamsKit.Run(15, "send", site.BaseUrl + "/x", "--no-proxy", "-s", "-H", "Content-Length: 0").Code);
        Assert.Equal(0, StreamsKit.Run(15, "send", site.BaseUrl + "/x", "--no-proxy", "-s", "--content-type", "text/plain").Code);
        Assert.Equal(3, site.Requests.Count);
        Assert.All(site.Requests, asked =>
        {
            Assert.Null(asked.Header("Content-Type"));
            Assert.Null(asked.Header("Content-Length"));
        });
    }

    [Fact]
    public async Task A_dry_run_shows_it()
    {
        await using var site = Site();
        var r = StreamsKit.Run(15, "send", site.BaseUrl + "/x", "--no-proxy", "--dry-run", "-H", "Content-Type: application/vnd.api+json");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("application/vnd.api+json", r.Out);
        Assert.Empty(site.Requests);
    }

    [Fact]
    public async Task A_redirect_that_drops_the_body_drops_its_type()
    {
        await using var site = new RawHttpServer(asked => asked.Path == "/x"
            ? RawHttpServer.Response(303, "See Other", "", "Location: /y") : RawHttpServer.Response(200, "OK", "ok"));
        var r = StreamsKit.Run(15, "send", site.BaseUrl + "/x", "--no-proxy", "-s", "-d", "{}", "-H", "Content-Type: application/json");
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(["application/json", null], site.Requests.Select(asked => asked.Header("Content-Type")));
    }

    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task Serve_passes_it_on(params string[] listener)
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => ["serve", site.BaseUrl, "--port", $"{port}", "--no-proxy", .. listener]);
        await Wire.SendAsync(serve.Port, "GET /typed HTTP/1.1", "Content-Type: application/json", "Expires: 0", "Connection: close");
        await Wire.SendAsync(serve.Port, "GET /plain HTTP/1.1", "Connection: close");

        var typed = site.Requests.Single(asked => asked.Path == "/typed");
        Assert.Equal("application/json", typed.Header("Content-Type"));
        Assert.Equal("0", typed.Header("Expires"));
        Assert.Null(typed.Header("Transfer-Encoding"));
        var plain = site.Requests.Single(asked => asked.Path == "/plain");
        Assert.Null(plain.Header("Content-Type"));
        Assert.Null(plain.Header("Content-Length"));
    }

    [Fact]
    public async Task A_shadow_gets_it_too()
    {
        await using var site = Site();
        var done = new TaskCompletionSource<ShadowDiffRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var shadow = new TrafficShadowEngine(new ShadowOptions(new Uri(site.BaseUrl)), diff => done.TrySetResult(diff));
        Assert.True(shadow.TryEnqueue(new ShadowJob("GET", "/x", [new("Expires", "0")], "application/json", [], new ResponseSnapshot(200, [], "ok"u8.ToArray(), null), 1)));
        await done.Task.WaitAsync(Wire.Limit);

        var asked = Assert.Single(site.Requests);
        Assert.Equal("application/json", asked.Header("Content-Type"));
        Assert.Equal("0", asked.Header("Expires"));
    }

    [Theory]
    [InlineData]
    [InlineData("--raw-engine")]
    public async Task Bench_sends_it_too(params string[] engine)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        var r = StreamsKit.Run(10, ["bench", server.BaseUrl + "/", "-n", "1", "-c", "1", "-H", "Content-Type: application/vnd.x+json", .. engine]);
        Assert.True(r.Code == 0, r.Err);
        Assert.All(server.Requests, q => Assert.Equal("application/vnd.x+json", q.Header("Content-Type")));
        Assert.NotEmpty(server.Requests);
    }
}
