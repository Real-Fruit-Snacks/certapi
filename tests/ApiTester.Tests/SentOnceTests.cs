using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A server that takes a request and closes the connection without an answer gets a request
/// that may change something once, from every part of the program that sends one.</summary>
public class SentOnceTests
{
    /// <summary>Answers the first request and closes the connection on every other.</summary>
    private sealed class ClosingSite : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        public System.Collections.Concurrent.ConcurrentQueue<string> Heads { get; } = new();
        public string BaseUrl => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
        public int Count(string start) => Heads.Count(head => head.StartsWith(start, StringComparison.Ordinal));

        public ClosingSite(string page = "ok", string type = "text/plain")
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        {
                            var stream = client.GetStream();
                            while (true)
                            {
                                string head = await StreamsKit.HeadAsync(stream, _stop.Token);
                                Heads.Enqueue(head);
                                if (!head.StartsWith("GET ", StringComparison.Ordinal)) return;
                                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {type}\r\nContent-Length: {page.Length}\r\n\r\n{page}"), _stop.Token);
                            }
                        }
                    });
                }
            });
        }

        public void Dispose() { _stop.Cancel(); _listener.Stop(); }
    }

    [Theory]
    [InlineData("DELETE")]
    [InlineData("PURGE")]
    public async Task A_shadow_gets_a_request_without_a_body_once(string method)
    {
        using var site = new ClosingSite();
        var done = new TaskCompletionSource<ShadowDiffRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var shadow = new TrafficShadowEngine(new ShadowOptions(new Uri(site.BaseUrl)), diff => done.TrySetResult(diff));
        Assert.True(shadow.TryEnqueue(new ShadowJob(method, "/orders/7", [], null, [], new ResponseSnapshot(204, [], [], null), 1)));

        var result = await done.Task.WaitAsync(Wire.Limit);
        Assert.NotNull(result.ShadowError);
        Assert.Equal(1, site.Count(method + " "));
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public void A_page_in_the_browser_has_its_request_without_a_body_sent_once()
    {
        const string Page = "<title>t</title><script>fetch('/orders/7', { method: 'DELETE' }).then(r => document.title = 'answer ' + r.status)</script>";
        using var site = new ClosingSite(Page, "text/html");
        var r = ServersTests.Run("browse", site.BaseUrl + "/", "--no-proxy", "-q", "--timeout", "60", "--wait", "1500", "--script", "document.title");
        if (r.Error.Contains("WebView2 Runtime is not installed")) return;
        Assert.Equal("\"answer 502\"", r.Output.Trim());
        Assert.Equal(1, site.Count("DELETE "));
    }
}
