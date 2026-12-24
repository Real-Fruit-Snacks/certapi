using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi mock`: a reset that is one, answers that are framed once, and a word about the
/// connections it does not take.</summary>
public class MockAnswersTests
{
    private static string Route(string respond) => $$$"""{"routes":[{"match":{"path":"/x"},"respond":{{{respond}}}}]}""";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Then_reset_resets_the_connection(bool tls)
    {
        using var dir = new Folder();
        var scenario = MockScenario.Parse(Route("""{"status":200,"body":"abc","then":"reset"}"""));
        using var certificate = tls ? StreamsKit.ServerCertificate() : null;
        await using var mock = MockServer.Start(0, tls ? MockTlsMode.Https : MockTlsMode.Http, certificate, scenario: scenario);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, mock.Port);
        Stream stream = client.GetStream();
        if (tls)
        {
            var ssl = new System.Net.Security.SslStream(stream, false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync("localhost");
            stream = ssl;
        }

        await stream.WriteAsync("GET /x HTTP/1.1\r\nHost: x\r\n\r\n"u8.ToArray());
        var failed = await Assert.ThrowsAsync<IOException>(() => stream.ReadAsync(new byte[10]).AsTask().WaitAsync(Wire.Limit));

        Assert.Equal(SocketError.ConnectionReset, Assert.IsType<SocketException>(failed.InnerException).SocketErrorCode);
    }

    [Fact]
    public async Task A_route_s_own_framing_headers_are_left_out_and_named()
    {
        var scenario = MockScenario.Parse(Route("""{"status":200,"headers":{"content-length":99,"Transfer-Encoding":"chunked","X-Kept":"1"},"body":"abc"}"""));
        await using var mock = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);

        var answer = await Wire.SendAsync(mock.Port, "GET /x HTTP/1.1", "Connection: close");

        Assert.Equal(["content-length: 3"], answer.Text.ToLowerInvariant().Split("\r\n").Where(l => l.StartsWith("content-length") || l.StartsWith("transfer-encoding")));
        Assert.Contains("X-Kept: 1", answer.Text);
        Assert.Equal("abc", answer.Body);
        Assert.Collection(scenario.Warnings,
            w => Assert.StartsWith("route 1 has a content-length header (99), which is left out", w),
            w => Assert.StartsWith("route 1 has a Transfer-Encoding header (chunked), which is left out", w));
    }

    [Fact]
    public void A_Content_Length_that_is_right_is_no_reason_for_a_warning()
    {
        var scenario = MockScenario.Parse(Route("""{"status":200,"headers":{"Content-Length":"3"},"body":"abc"}"""));

        Assert.Empty(scenario.Warnings);
        Assert.Empty(scenario.Routes[0].Response.Headers);
    }

    [Theory]
    [InlineData("-q")]
    [InlineData("--fast")]
    public async Task Connections_past_the_limit_are_told_about_once(string quiet)
    {
        await using var mock = await RunningCommand.StartAsync(port => ["mock", "--port", $"{port}", quiet]);
        var open = new List<TcpClient>();
        try
        {
            // One request on each, so that the mock has taken it, and then it stays open.
            for (int i = 0; i < MockServer.MaxConnections; i++)
            {
                var client = new TcpClient();
                open.Add(client);
                await client.ConnectAsync(IPAddress.Loopback, mock.Port);
                await client.GetStream().WriteAsync("GET /ok HTTP/1.1\r\nHost: x\r\n\r\n"u8.ToArray());
                Assert.NotEqual(0, await client.GetStream().ReadAsync(new byte[1024]).AsTask().WaitAsync(Wire.Limit));
            }
            Assert.DoesNotContain("warning", mock.Error);

            for (int i = 0; i < 3; i++)
            {
                using var refused = new TcpClient();
                await refused.ConnectAsync(IPAddress.Loopback, mock.Port);
                try { Assert.Equal(0, await refused.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(Wire.Limit)); }
                catch (IOException) { /* reset: closed as well */ }
            }
            await ServersTests.WaitUntil(() => mock.Error.Contains("warning"));
        }
        finally { foreach (var client in open) client.Dispose(); }

        Assert.Equal(2, mock.Error.Split("warning: 256 connections are open, which is all the mock serves at a time").Length);
    }
}
