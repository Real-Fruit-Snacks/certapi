using System.Net;
using System.Net.Sockets;
using System.Text;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>HTTP/1.1 on `certapi serve --h2-listener`: a caller that waits for leave to send its body gets
/// it, and one that is refused can read why.</summary>
public class Http2ListenerHttp1Tests
{
    private static RawHttpServer Site() => new(request => RawHttpServer.Response(200, "OK", $"got {request.Body.Length}"));

    private static Task<RunningCommand> ServeAsync(RawHttpServer site, params string[] options) =>
        RunningCommand.StartAsync(port => ["serve", site.BaseUrl, "--port", $"{port}", "--no-config", "--no-proxy", "--h2-listener", .. options]);

    private static async Task<TcpClient> ConnectAsync(RunningCommand serve)
    {
        var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, serve.Port);
        return client;
    }

    private static async Task<string> ReadToEndAsync(NetworkStream stream, CancellationToken ct)
    {
        using var all = new System.IO.MemoryStream();
        await stream.CopyToAsync(all, ct);
        return Encoding.ASCII.GetString(all.ToArray());
    }

    [Fact]
    public async Task Leave_to_send_the_body_comes_before_the_body()
    {
        await using var site = Site();
        await using var serve = await ServeAsync(site);
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        using var client = await ConnectAsync(serve);
        var stream = client.GetStream();

        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: 3\r\n\r\n"), limit.Token);
        // Nothing of the body is sent until the gateway says so.
        const string leave = "HTTP/1.1 100 Continue\r\n\r\n";
        var interim = new byte[leave.Length];
        await stream.ReadExactlyAsync(interim, limit.Token);
        Assert.Equal(leave, Encoding.ASCII.GetString(interim));
        await stream.WriteAsync("abc"u8.ToArray(), limit.Token);

        string answer = await ReadToEndAsync(stream, limit.Token);
        Assert.StartsWith("HTTP/1.1 200 ", answer);
        Assert.EndsWith("got 3", answer);
    }

    [Theory]
    [InlineData(401, false, 3_000_000)]
    [InlineData(401, false, 20)]
    [InlineData(413, true, 3_000_000)]
    public async Task A_refusal_can_be_read_after_the_whole_body_was_sent(int status, bool withToken, int size)
    {
        await using var site = Site();
        await using var serve = await ServeAsync(site, "--token", "0123456789abcdef0123", "--max-body", "1m");
        using var limit = new CancellationTokenSource(ServeFixture.Limit);

        for (int i = 0; i < 5; i++)
        {
            using var client = await ConnectAsync(serve);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {size}\r\n" +
                (withToken ? "X-Certapi-Token: 0123456789abcdef0123\r\n" : "") + "\r\n"), limit.Token);
            await stream.WriteAsync(new byte[size], limit.Token);
            Assert.StartsWith($"HTTP/1.1 {status} ", await ReadToEndAsync(stream, limit.Token));
        }
        Assert.Empty(site.Requests);
    }

    [Fact]
    public async Task A_chunked_body_is_refused_in_a_way_the_caller_can_read()
    {
        await using var site = Site();
        await using var serve = await ServeAsync(site);
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        using var client = await ConnectAsync(serve);
        var stream = client.GetStream();

        await stream.WriteAsync("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"u8.ToArray(), limit.Token);
        byte[] chunk = [.. "10000\r\n"u8, .. new byte[0x10000], .. "\r\n"u8];
        for (int i = 0; i < 40; i++) await stream.WriteAsync(chunk, limit.Token);
        await stream.WriteAsync("0\r\n\r\n"u8.ToArray(), limit.Token);

        Assert.StartsWith("HTTP/1.1 501 ", await ReadToEndAsync(stream, limit.Token));
    }

    [Theory]
    [InlineData("Host: 127.0.0.1\r\nHost: other.test")]
    [InlineData("Host: 127.0.0.1\r\nContent-Length: 3\r\nContent-Length: 4")]
    [InlineData("Host: 127.0.0.1\r\nContent-Length: three")]
    public async Task A_malformed_head_is_answered_with_400_and_logged(string head)
    {
        await using var site = Site();
        await using var serve = await ServeAsync(site);
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        using var client = await ConnectAsync(serve);
        var stream = client.GetStream();

        await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST /echo HTTP/1.1\r\n{head}\r\n\r\nabc"), limit.Token);
        client.Client.Shutdown(SocketShutdown.Send);

        Assert.StartsWith("HTTP/1.1 400 ", await ReadToEndAsync(stream, limit.Token));
        await ServersTests.WaitUntil(() => serve.Error.Contains("-> 400"));
        Assert.Empty(site.Requests);
    }
}
