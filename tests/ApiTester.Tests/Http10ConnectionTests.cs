using System.Collections.Concurrent;
using System.Net.Http;
using System.Net.Sockets;
using System.Net;
using System.Text;
using ApiTester.Core;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Whether a connection is used again after an HTTP/1.0 response, which ends it unless the
/// server says keep-alive.</summary>
public class Http10ConnectionTests
{
    /// <summary>A server that leaves every connection open and writes its responses in pieces of the
    /// given size. Which connection each request came on is in <paramref name="connections"/>.</summary>
    private static Peer Server(ConcurrentQueue<int> connections, Func<int, string> response, int piece = int.MaxValue, X509? tls = null)
    {
        int last = 0, requests = 0;
        return new Peer(async (stream, ct) =>
        {
            int connection = Interlocked.Increment(ref last);
            while (true)
            {
                await HeadAsync(stream, ct);
                connections.Enqueue(connection);
                var bytes = Encoding.ASCII.GetBytes(response(Interlocked.Increment(ref requests)));
                for (int at = 0; at < bytes.Length; at += piece)
                {
                    await stream.WriteAsync(bytes.AsMemory(at, Math.Min(piece, bytes.Length - at)), ct);
                    await stream.FlushAsync(ct);
                    if (piece < bytes.Length) await Task.Delay(1, ct);
                }
            }
        }, tls?.Certificate);
    }

    private sealed record X509(System.Security.Cryptography.X509Certificates.X509Certificate2 Certificate);

    private static async Task<List<ApiResponse>> Send(string url, int times, TransportOptions? transport = null)
    {
        using var client = new ApiClient();
        var responses = new List<ApiResponse>();
        for (int i = 0; i < times; i++)
            responses.Add(await client.SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = url }, null,
                transport ?? new TransportOptions { Proxy = ProxyMode.None }));
        return responses;
    }

    private const string Plain = "HTTP/1.0 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\n\r\nok";

    [Theory]
    [InlineData(Plain, new[] { 1, 2, 3 })]
    [InlineData("HTTP/1.0 200 OK\r\nConnection: X-A\r\nX-A: 1\r\nContent-Length: 2\r\n\r\nok", new[] { 1, 2, 3 })]
    [InlineData("HTTP/1.0 200 OK\nX-A: 1\nContent-Length: 2\n\nok", new[] { 1, 2, 3 })]
    [InlineData("HTTP/1.0 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\nConnection: Keep-Alive\r\n\r\nok", new[] { 1, 1, 1 })]
    [InlineData("HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\n\r\nok", new[] { 1, 1, 1 })]
    public async Task A_connection_is_used_again_only_when_the_server_keeps_it(string response, int[] expected)
    {
        foreach (int piece in new[] { int.MaxValue, 3 })
        {
            var connections = new ConcurrentQueue<int>();
            using var server = Server(connections, _ => response, piece);
            foreach (var r in await Send(server.Http(), 3))
            {
                Assert.Equal("ok", Encoding.ASCII.GetString(r.Body));
                Assert.Equal("1", Assert.Single(r.Headers, h => h.Key == "X-A").Value);
                Assert.DoesNotContain(r.Headers, h => h.Value.Equals("close", StringComparison.OrdinalIgnoreCase));
            }
            Assert.Equal(expected, connections);
        }
    }

    [Fact]
    public async Task A_kept_connection_ends_with_the_response_that_does_not_keep_it()
    {
        var connections = new ConcurrentQueue<int>();
        using var server = Server(connections, n => n % 2 == 1 ? Plain.Replace("X-A", "Connection: keep-alive\r\nX-A") : Plain);
        await Send(server.Http(), 4);
        Assert.Equal([1, 1, 2, 2], connections);
    }

    [Fact]
    public async Task So_it_is_with_a_connection_the_handler_opened_through_a_proxy()
    {
        await using var proxy = await LoopbackConnectProxy.StartAsync();
        using var certificate = ServerCertificate();
        var connections = new ConcurrentQueue<int>();
        using var server = Server(connections, _ => Plain, tls: new X509(certificate));
        var responses = await Send($"https://127.0.0.1:{server.Port}/", 3,
            new TransportOptions { Proxy = ProxyMode.Explicit, ProxyUrl = proxy.Url, IgnoreServerCertificateErrors = true });
        Assert.All(responses, r => Assert.Equal("ok", Encoding.ASCII.GetString(r.Body)));
        Assert.Equal([1, 2, 3], connections);
    }

    [Fact]
    public async Task The_gateway_does_the_same()
    {
        var connections = new ConcurrentQueue<int>();
        using var server = Server(connections, _ => Plain);
        using var client = new HttpClient(MtlsGateway.CreateHandler(null, false, new TransportOptions { Proxy = ProxyMode.None }, null));
        for (int i = 0; i < 3; i++) Assert.Equal("ok", await client.GetStringAsync(server.Http()));
        Assert.Equal([1, 2, 3], connections);
    }

    [Theory]
    [InlineData("HTTP/1.0 200 OK\r\nX-A: 1\r\n\r\n")]
    [InlineData("HTTP/1.0 200 OK\r\nX-Long: LONG\r\n\r\n")]
    public async Task A_body_that_ends_with_the_connection_arrives_whole(string head)
    {
        string body = string.Concat(Enumerable.Range(0, 40_000).Select(i => "HTTP/1.0 " + i));
        using var server = new Peer(async (stream, ct) =>
        {
            await HeadAsync(stream, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head.Replace("LONG", new string('x', 20_000)) + body), ct);
            ((NetworkStream)stream).Socket.Shutdown(SocketShutdown.Send);
        });
        Assert.Equal(body, Encoding.ASCII.GetString(Assert.Single(await Send(server.Http(), 1)).Body));
    }

    [Fact]
    public void What_the_server_said_about_its_connection_is_shown_and_nothing_else()
    {
        using var plain = Server([], _ => Plain);
        using var closing = Server([], _ => Plain.Replace("X-A", "Connection: close\r\nX-A"));
        Assert.DoesNotContain("Connection:", Run(5, "send", plain.Http(), "-i", "--no-auto-token").Out);
        Assert.Contains("Connection: close", Run(5, "send", closing.Http(), "-i", "--no-auto-token").Out);
    }
}
