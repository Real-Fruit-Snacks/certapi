using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What <c>doctor</c> sends to a proxy and what it makes of the answer. The proxies here are plain
/// sockets on 127.0.0.1; nothing goes further.</summary>
public class DoctorProxyTests
{
    private const string Password = "pw-SECRET";

    private static async Task<DoctorReport> Ask(string proxy, string url = "https://target.example/", TimeSpan? connectTimeout = null)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return await ConnectionDoctor.RunAsync(url, null, Array.Empty<X509Certificate2>(),
            new TransportOptions { Proxy = ProxyMode.Explicit, ProxyUrl = proxy, ProxyUser = "svc", ProxyPassword = Password, ConnectTimeout = connectTimeout },
            _ => Task.FromResult<string?>(null), limit.Token);
    }

    [Theory]
    [InlineData("https", "https://target.example/", "is an https:// proxy")]
    [InlineData("https", "http://target.example/", "is an https:// proxy")]
    [InlineData("HTTPS", "https://target.example/", "is an https:// proxy")]
    [InlineData("socks5", "https://target.example/", "is a SOCKS proxy")]
    public async Task A_proxy_it_cannot_speak_to_is_sent_nothing(string scheme, string url, string said)
    {
        await using var proxy = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));

        var report = await Ask($"{scheme}://127.0.0.1:{proxy.Port}", url);

        Assert.Empty(proxy.Requests);
        var stage = report.Stages[^1];
        Assert.Equal(("proxy", false), (stage.Name, stage.Ok));
        Assert.Contains(said, stage.Summary);
        Assert.Contains($"--proxy {scheme.ToLowerInvariant()}://", stage.Advice);
    }

    [Fact]
    public async Task A_plain_proxy_still_gets_the_password_it_asks_for()
    {
        await using var proxy = new RawHttpServer(_ => "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");

        var report = await Ask(proxy.BaseUrl);

        Assert.Equal("Basic " + Convert.ToBase64String("svc:pw-SECRET"u8), Assert.Single(proxy.Requests).Header("Proxy-Authorization"));
        Assert.Equal("the proxy refused the tunnel: HTTP/1.1 403 Forbidden", report.Stages[^1].Summary);
    }

    [Fact]
    public async Task A_proxy_that_never_answers_is_the_finding()
    {
        using var over = new ManualResetEventSlim();
        await using var proxy = new RawHttpServer(_ => { over.Wait(TimeSpan.FromSeconds(30)); return ""; });
        var clock = Stopwatch.StartNew();

        var report = await Ask(proxy.BaseUrl, connectTimeout: TimeSpan.FromSeconds(1));
        over.Set();

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), clock.Elapsed.ToString());
        var stage = report.Stages[^1];
        Assert.Equal(("connect", false), (stage.Name, stage.Ok));
        Assert.Equal("no answer from the proxy within 1 s (--connect-timeout)", stage.Summary);
    }

    [Theory]
    [InlineData("HTTP/1.1 503 after 200 ms", false)]
    [InlineData("HTTP/1.1 502 200", false)]
    [InlineData("HTTP/1.1 2000 OK", false)]
    [InlineData("200 OK", false)]
    [InlineData("HTTP/1.1 200 Connection established", true)]
    [InlineData("HTTP/1.0 200", true)]
    public async Task Only_a_status_of_200_opens_the_tunnel(string line, bool opened)
    {
        await using var proxy = new RawHttpServer(_ => line + "\r\n\r\n");

        var report = await Ask(proxy.BaseUrl);

        Assert.Equal(opened, report.Stages.Single(s => s.Name == "connect").Ok);
    }

    [Theory]
    [InlineData("https://target.example/")]
    [InlineData("http://target.example/")]
    public async Task What_the_other_side_says_reaches_the_terminal_without_control_characters(string url)
    {
        await using var proxy = new RawHttpServer(_ =>
            "HTTP/1.1 407 No\u001b]0;owned\u0007\u001b[2J\r\nProxy-Authenticate: Basic realm=\"\u001b[31m\"\r\nContent-Length: 0\r\n\r\n");

        var report = await Ask(proxy.BaseUrl, url);

        string shown = string.Concat(report.Stages.Select(s => s.Summary + s.Advice + string.Concat(s.Detail ?? [])));
        Assert.Contains("407 No?]0;owned??[2J", shown);
        Assert.DoesNotContain(shown, char.IsControl);
    }
}
