using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>The header lines of a site's answer reach the other end as the site wrote them: nothing is
/// split where the HTTP stack sees a list, and two lines stay two.</summary>
public class HeadersAsSentTests
{
    private static readonly string[] Lines =
    [
        "Server: a b/1 (c)", "Vary: Accept,Origin", "Cache-Control: no-cache,private", "Via: 1.1 a, 1.0 b (c)",
        "Retry-After: Sunday, 06-Nov-94 08:49:37 GMT", "Allow: GET,HEAD", "Content-Language: de,en", "X-Two: one", "X-Two: two",
        "Vary: Cookie", "Set-Cookie: a=1; Path=/", "Set-Cookie: b=2; Expires=Wed, 09 Jun 2100 10:18:14 GMT",
        "Location: /a b", "Expires: 0", "Last-Modified: yesterday"
    ];

    private static StreamsKit.Peer Site(int status = 200, string body = "ok", string type = "text/plain") => new(async (stream, ct) =>
    {
        await StreamsKit.HeadAsync(stream, ct);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} Fine\r\n{string.Join("\r\n", Lines)}\r\nContent-Type: {type};charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"), ct);
    });

    [Theory]
    [InlineData(200)]
    [InlineData(200, "--h2-listener")]
    [InlineData(503, "--h2-listener", "--retry", "1", "--retry-delay", "0")]
    public async Task Serve_passes_each_line_on(int status, params string[] options)
    {
        using var site = Site(status);
        await using var serve = await RunningCommand.StartAsync(port => ["serve", site.Http(), "--port", $"{port}", "--no-proxy", .. options]);
        var answer = await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close");

        string[] got = answer.Text[..answer.Text.IndexOf("\r\n\r\n", StringComparison.Ordinal)].Split("\r\n");
        // Windows' HTTP service writes the Server line itself, and puts lines of one name into one.
        var expected = Lines.Append("Content-Type: text/plain;charset=utf-8");
        if (options.Length > 0) Assert.Equal(expected.Order(), got.Intersect(expected).Order());
        else Assert.All(expected.Where(l => !l.StartsWith("Server") && !l.StartsWith("Vary") && !l.StartsWith("X-Two")), line => Assert.Contains(line, got));
        Assert.EndsWith("ok", answer.Text);
    }

    [Fact]
    public async Task A_shadow_that_answers_the_same_is_not_told_apart_by_how_its_headers_are_split()
    {
        using var site = Site();
        var given = Lines.Append("Content-Type: text/plain;charset=utf-8").Select(l => new KeyValuePair<string, string>(l[..l.IndexOf(':')], l[(l.IndexOf(':') + 2)..])).ToList();
        var done = new TaskCompletionSource<ShadowDiffRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var shadow = new TrafficShadowEngine(new ShadowOptions(new Uri(site.Http())), diff => done.TrySetResult(diff));
        Assert.True(shadow.TryEnqueue(new ShadowJob("GET", "/x", [], null, [], new ResponseSnapshot(200, given, "ok"u8.ToArray(), "text/plain;charset=utf-8"), 1)));

        var result = await done.Task.WaitAsync(Wire.Limit);
        Assert.Null(result.ShadowError);
        Assert.Empty(result.HeaderDiffs);
    }

    [Fact]
    public async Task A_shadow_that_answers_differently_is_quoted_as_it_answered()
    {
        using var site = Site();
        var done = new TaskCompletionSource<ShadowDiffRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var shadow = new TrafficShadowEngine(new ShadowOptions(new Uri(site.Http())), diff => done.TrySetResult(diff));
        Assert.True(shadow.TryEnqueue(new ShadowJob("GET", "/x", [], null, [], new ResponseSnapshot(200, [], "ok"u8.ToArray(), null), 1)));

        var differences = (await done.Task.WaitAsync(Wire.Limit)).HeaderDiffs;
        string? Of(string name) => Assert.Single(differences, d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).After;
        Assert.Equal("no-cache,private", Of("Cache-Control"));
        Assert.Equal("Sunday, 06-Nov-94 08:49:37 GMT", Of("Retry-After"));
        Assert.Equal("a b/1 (c)", Of("Server"));
        Assert.Equal("GET,HEAD", Of("Allow"));
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public void The_browser_gets_each_line_as_it_was_sent()
    {
        using var site = Site(body: "<title>t</title>", type: "text/html");
        var r = ServersTests.Run("browse", site.Http(), "--no-proxy", "-q", "--timeout", "60", "--wait", "0", "--script",
            "(() => { let r = new XMLHttpRequest(); r.open('GET', '/y', false); r.send(); return ['Server', 'Allow', 'X-Two', 'Expires', 'Location'].map(n => r.getResponseHeader(n)).join('|'); })()");
        if (r.Error.Contains("WebView2 Runtime is not installed")) return;
        Assert.True(r.Code == 0, r.Error);
        Assert.Equal("\"a b/1 (c)|GET,HEAD|one, two|0|/a b\"", r.Output.Trim());
    }
}
