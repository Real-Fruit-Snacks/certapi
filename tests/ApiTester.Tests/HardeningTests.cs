using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Hostile-input and cross-site regressions for the v2.1.2 hardening pass: loopback
/// listeners, secret handling, state saves under contention and bounded parsers.</summary>
public class HardeningTests
{
    // ---- serve --h2-listener: cross-site browser requests are refused like the HttpListener gateway ----

    [Fact]
    public async Task H2_listener_refuses_cross_site_browser_requests_on_both_protocols()
    {
        using var upListener = new HttpListener();
        int upPort = FreePort();
        upListener.Prefixes.Add($"http://127.0.0.1:{upPort}/");
        upListener.Start();
        int forwarded = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var upTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await upListener.GetContextAsync().WaitAsync(cts.Token);
                    Interlocked.Increment(ref forwarded);
                    byte[] ok = "ok"u8.ToArray();
                    ctx.Response.ContentLength64 = ok.Length;
                    await ctx.Response.OutputStream.WriteAsync(ok, cts.Token);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        try
        {
            var routes = new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{upPort}")) });
            using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(10));
            await using var h2 = new Http2GatewayServer(gateway, port: 0, serverCertificate: null);
            h2.Start();
            string host = $"127.0.0.1:{h2.Port}";

            // HTTP/1.1: a simple cross-site form POST, and a no-cors fetch marked cross-site.
            string evilOrigin = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
            Assert.StartsWith("HTTP/1.1 403", evilOrigin, StringComparison.Ordinal);
            string crossSite = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403", crossSite, StringComparison.Ordinal);
            Assert.Equal(0, Volatile.Read(ref forwarded));

            // Programs (no Origin, no Sec-Fetch-*) and pages on this machine still pass.
            string program = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200", program, StringComparison.Ordinal);
            string local = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200", local, StringComparison.Ordinal);

            // HTTP/2 (h2c prior knowledge): the same refusal.
            using var http = new HttpClient();
            using var h2Req = new HttpRequestMessage(HttpMethod.Post, $"{h2.BaseUrl}/mutate")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new StringContent("hi")
            };
            h2Req.Headers.TryAddWithoutValidation("Origin", "https://evil.example");
            using var h2Resp = await http.SendAsync(h2Req);
            Assert.Equal(HttpStatusCode.Forbidden, h2Resp.StatusCode);
            Assert.Equal(2, Volatile.Read(ref forwarded));
        }
        finally
        {
            cts.Cancel();
            upListener.Stop();
            await upTask;
        }
    }

    // ---- Helpers ----

    internal static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    internal static async Task<string> SendRawHttp11Async(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var s = tcp.GetStream();
        await s.WriteAsync(Encoding.ASCII.GetBytes(rawRequest));
        await s.FlushAsync();
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while ((n = await s.ReadAsync(buf, cts.Token)) > 0) ms.Write(buf, 0, n);
        return Encoding.ASCII.GetString(ms.ToArray());
    }
}
