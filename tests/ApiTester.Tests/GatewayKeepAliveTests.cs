using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An HTTP/1.1 client of serve --http2 sends its requests over one connection, and the
/// listener closes that connection whenever anything about an exchange is out of the ordinary.</summary>
public class GatewayKeepAliveTests
{
    private static async Task WithGateway(int maxConnections, Func<Http2GatewayServer, Task> test)
    {
        await using var site = MockServer.Start(0, MockTlsMode.Http);
        using var gateway = new MtlsGateway(new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{site.Port}")) }), null,
            ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(10), new TransportOptions { Proxy = ProxyMode.None });
        await using var front = new Http2GatewayServer(gateway, port: 0, maxConcurrentConnections: maxConnections);
        front.Start();
        await test(front);
    }

    private static async Task<int> ConnectionsFor(Http2GatewayServer front, params HttpMethod[] methods)
    {
        int connections = 0;
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, ct) =>
            {
                Interlocked.Increment(ref connections);
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(context.DnsEndPoint, ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
        }) { Timeout = TimeSpan.FromSeconds(10) };
        foreach (var method in methods)
        {
            using var message = new HttpRequestMessage(method, front.BaseUrl + "/x/" + method);
            if (method == HttpMethod.Post || method == HttpMethod.Put) message.Content = new StringContent(new string('b', 40_000));
            using var answer = await http.SendAsync(message);
            Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
            string body = await answer.Content.ReadAsStringAsync();
            if (method != HttpMethod.Head) Assert.Contains("/x/" + method, body);
        }
        return connections;
    }

    private static readonly HttpMethod[] Six = { HttpMethod.Get, HttpMethod.Post, HttpMethod.Head, HttpMethod.Get, HttpMethod.Put, HttpMethod.Get };

    [Fact]
    public Task Requests_one_after_another_share_a_connection() =>
        WithGateway(256, async front => Assert.Equal(1, await ConnectionsFor(front, Six)));

    [Fact]
    public Task Past_half_of_its_connections_the_listener_closes_each_after_its_response() =>
        WithGateway(2, async front => Assert.Equal(Six.Length, await ConnectionsFor(front, Six)));

    [Theory]
    [InlineData("GET /a HTTP/1.1\r\nHost: {0}\r\nConnection: close\r\n\r\n")]
    [InlineData("GET /a HTTP/1.0\r\nHost: {0}\r\n\r\n")]
    [InlineData("GET /a HTTP/1.1\r\nHost: {0}\r\n\r\nGET /b HTTP/1.1\r\nHost: {0}\r\n\r\n")]                  // sent ahead
    [InlineData("GET /a HTTP/1.1\r\nHost: {0}\r\nX-One: 1\r\n folded: 2\r\n\r\n")]                              // a folded header
    [InlineData("POST /a HTTP/1.1\r\nHost: {0}\r\nContent-Length: 2\r\n\r\nokGET /b HTTP/1.1\r\nHost: {0}\r\n\r\n")]
    [InlineData("POST /a HTTP/1.1\r\nHost: {0}\r\nTransfer-Encoding: identity\r\n\r\n")]
    public Task Anything_unusual_closes_the_connection_after_one_response(string request) => WithGateway(256, async front =>
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, front.Port);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(string.Format(request, $"127.0.0.1:{front.Port}")));
        using var received = new MemoryStream();
        // Ends only because the listener closed the connection.
        try { await client.GetStream().CopyToAsync(received).WaitAsync(TimeSpan.FromSeconds(10)); }
        catch (IOException) { /* closed with the second request unread */ }
        string text = Encoding.UTF8.GetString(received.ToArray());
        Assert.Equal(2, text.Split("HTTP/1.1 ").Length);
        Assert.Contains("Connection: close", text);
    });
}
