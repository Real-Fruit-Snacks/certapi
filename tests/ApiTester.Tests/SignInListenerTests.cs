using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

/// <summary>What else may connect to the port the sign-in's redirect is awaited on.</summary>
public class SignInListenerTests
{
    [Theory]
    [InlineData("silent")]
    [InlineData("closed")]
    [InlineData("half a request")]
    [InlineData("/favicon.ico")]
    [InlineData("/?utm=1")]
    public async Task The_redirect_is_awaited_past_anything_else(string before)
    {
        int port = OAuthRedirect.FreeLoopbackPort();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var waiting = OAuthRedirect.WaitForCodeAsync(port, stop.Token);
        using var http = new HttpClient();

        using var other = new TcpClient();
        await other.ConnectAsync(IPAddress.Loopback, port, stop.Token);
        if (before == "closed") other.Close();
        else if (before == "half a request") await other.GetStream().WriteAsync("GET /?co"u8.ToArray(), stop.Token);
        else if (before.StartsWith('/'))
            Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync($"http://127.0.0.1:{port}{before}", stop.Token)).StatusCode);

        Assert.Contains("Authorization complete", await http.GetStringAsync($"http://127.0.0.1:{port}/?code=abc&state=s", stop.Token));
        var result = await waiting;
        Assert.Equal(("abc", "s", null), (result.Code, result.State, result.Error));
    }

    [Fact]
    public async Task The_code_counts_when_the_browser_leaves_before_the_page()
    {
        int port = OAuthRedirect.FreeLoopbackPort();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var waiting = OAuthRedirect.WaitForCodeAsync(port, stop.Token);
        using (var browser = new TcpClient { LingerState = new LingerOption(true, 0) })
        {
            await browser.ConnectAsync(IPAddress.Loopback, port, stop.Token);
            await browser.GetStream().WriteAsync(Encoding.ASCII.GetBytes("GET /?code=abc&state=s HTTP/1.1\r\n\r\n"), stop.Token);
            await browser.GetStream().ReadExactlyAsync(new byte[1], stop.Token);
        }
        Assert.Equal("abc", (await waiting).Code);
    }

    [Fact]
    public async Task Cancelling_ends_the_wait_with_connections_open()
    {
        int port = OAuthRedirect.FreeLoopbackPort();
        using var stop = new CancellationTokenSource();
        var waiting = OAuthRedirect.WaitForCodeAsync(port, stop.Token);
        using var other = new TcpClient();
        await other.ConnectAsync(IPAddress.Loopback, port);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(10)));
    }
}
