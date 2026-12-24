using System.Collections.Concurrent;
using System.IO;
using System.Net.Security;
using System.Text;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What --proxy-header names reaches the proxy, in the CONNECT for an https:// address and on
/// the request itself for an http:// one, and never the site.</summary>
public class ProxyHeaderTests
{
    // A NO_PROXY in the environment must not take the loopback proxy out.
    private static string[] Through(string proxy, params string[] more) =>
        ["--proxy", proxy, "--proxy-header", "X-Tenant: t1", "--noproxy", "only.this.invalid", "-s", .. more];

    private static (int Code, string Out, string Err) Send(string url, string[] options) => StreamsKit.Run(15, ["send", url, .. options]);

    private static int Tenants(string head) => head.Split("\r\n").Count(line => line == "X-Tenant: t1");

    /// <summary>A proxy that tells what it was asked. It opens a tunnel by answering as the site itself.</summary>
    private sealed class Proxy : IDisposable
    {
        private readonly StreamsKit.Peer _peer;
        public ConcurrentQueue<string> Asked { get; } = new();
        public ConcurrentQueue<string> InTunnel { get; } = new();
        public string Url => _peer.Http();

        public Proxy(Func<string, string> answer, Func<string, string>? site = null) => _peer = new StreamsKit.Peer(async (stream, ct) =>
        {
            string head = await StreamsKit.HeadAsync(stream, ct);
            Asked.Enqueue(head);
            if (site is null || !head.StartsWith("CONNECT ", StringComparison.Ordinal))
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(answer(head)), ct);
                return;
            }
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            using var certificate = StreamsKit.ServerCertificate();
            using var tls = new SslStream(stream);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
            string inside = await StreamsKit.HeadAsync(tls, ct);
            InTunnel.Enqueue(inside);
            await tls.WriteAsync(Encoding.ASCII.GetBytes(site(inside)), ct);
            await tls.FlushAsync(ct);
        });

        public void Dispose() => _peer.Dispose();
    }

    [Fact]
    public void An_http_request_through_the_proxy_carries_it_and_the_recording_does_not()
    {
        using var proxy = new Proxy(_ => RawHttpServer.Response(200, "OK", "through"));
        string har = Path.Combine(Path.GetTempPath(), $"certapi-proxy-header-{Guid.NewGuid():N}.har");
        try
        {
            var r = Send("http://up.test/x", Through(proxy.Url, "--har", har));
            Assert.True(r.Code == 0, r.Err);
            string head = Assert.Single(proxy.Asked);
            Assert.StartsWith("GET http://up.test/x HTTP/1.1\r\n", head);
            Assert.Equal(1, Tenants(head));
            string recorded = File.ReadAllText(har);
            Assert.Contains("http://up.test/x", recorded);
            Assert.DoesNotContain("X-Tenant", recorded);
        }
        finally { File.Delete(har); }
    }

    [Fact]
    public async Task Serve_gives_it_to_the_proxy_and_keeps_it_out_of_its_recording()
    {
        using var proxy = new Proxy(_ => RawHttpServer.Response(200, "OK", "through"));
        string har = Path.Combine(Path.GetTempPath(), $"certapi-proxy-header-{Guid.NewGuid():N}.har");
        try
        {
            await using (var serve = await RunningCommand.StartAsync(port =>
                ["serve", "http://up.test", "--port", $"{port}", "--proxy", proxy.Url, "--proxy-header", "X-Tenant: t1", "--noproxy", "only.this.invalid", "--record", har]))
                Assert.EndsWith("through", (await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close")).Text);
            Assert.Equal(1, Tenants(Assert.Single(proxy.Asked)));
            string recorded = File.ReadAllText(har);
            Assert.Contains("/x\"", recorded);
            Assert.DoesNotContain("X-Tenant", recorded);
        }
        finally { File.Delete(har); }
    }

    [Fact]
    public void The_proxy_can_be_signed_in_to_with_it()
    {
        using var proxy = new Proxy(_ => RawHttpServer.Response(200, "OK", "through"));
        var r = StreamsKit.Run(15, "send", "http://up.test/x", "-s", "--noproxy", "only.this.invalid",
            "--proxy", proxy.Url, "--proxy-header", "Proxy-Authorization: Bearer abc");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("\r\nProxy-Authorization: Bearer abc\r\n", Assert.Single(proxy.Asked));
    }

    [Fact]
    public void A_proxy_that_asks_for_the_user_gets_the_user_and_the_header()
    {
        using var proxy = new Proxy(head => head.Contains("Proxy-Authorization: Basic ", StringComparison.Ordinal)
            ? RawHttpServer.Response(200, "OK", "through")
            : RawHttpServer.Response(407, "Proxy Authentication Required", "", "Proxy-Authenticate: Basic realm=\"p\""));
        var r = Send("http://up.test/x", Through(proxy.Url, "--proxy-user", "u:p", "-f"));
        Assert.True(r.Code == 0, r.Err);
        Assert.All(proxy.Asked, head => Assert.Equal(1, Tenants(head)));
    }

    [Fact]
    public async Task A_redirect_to_a_host_beside_the_proxy_does_not_take_it_along()
    {
        await using var direct = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "direct"));
        using var proxy = new Proxy(_ => RawHttpServer.Response(302, "Found", "", $"Location: {direct.BaseUrl}/y"));
        var r = StreamsKit.Run(15, "send", "http://up.test/x", "-s", "--noproxy", "127.0.0.1",
            "--proxy", proxy.Url, "--proxy-header", "X-Tenant: t1");
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(1, Tenants(Assert.Single(proxy.Asked)));
        Assert.Null(Assert.Single(direct.Requests).Header("X-Tenant"));
    }

    [Fact]
    public void A_redirect_from_http_to_https_has_it_in_the_CONNECT_too()
    {
        using var proxy = new Proxy(_ => RawHttpServer.Response(302, "Found", "", "Location: https://up.test/y"),
            site: _ => RawHttpServer.Response(200, "OK", "inside"));
        var r = Send("http://up.test/x", Through(proxy.Url, "--insecure"));
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(["GET http://up.test/x HTTP/1.1", "CONNECT up.test:443 HTTP/1.1"], proxy.Asked.Select(head => head.Split("\r\n")[0]));
        Assert.All(proxy.Asked, head => Assert.Equal(1, Tenants(head)));
        Assert.Equal(0, Tenants(Assert.Single(proxy.InTunnel)));
    }

    [Fact]
    public void A_redirect_from_https_to_http_has_it_on_the_request_too()
    {
        using var proxy = new Proxy(_ => RawHttpServer.Response(200, "OK", "plain"),
            site: _ => RawHttpServer.Response(302, "Found", "", "Location: http://up.test/y"));
        var r = Send("https://up.test/x", Through(proxy.Url, "--insecure"));
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(["CONNECT up.test:443 HTTP/1.1", "GET http://up.test/y HTTP/1.1"], proxy.Asked.Select(head => head.Split("\r\n")[0]));
        Assert.All(proxy.Asked, head => Assert.Equal(1, Tenants(head)));
        Assert.Equal(0, Tenants(Assert.Single(proxy.InTunnel)));
    }

    [Fact]
    public async Task A_site_on_this_machine_is_asked_through_the_proxy_as_well()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "direct"));
        using var proxy = new Proxy(_ => RawHttpServer.Response(200, "OK", "through"));
        var r = Send(site.BaseUrl + "/x", Through(proxy.Url));
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(1, Tenants(Assert.Single(proxy.Asked)));
        Assert.Empty(site.Requests);
    }
}
