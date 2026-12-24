using System.Net;
using System.Net.Sockets;
using System.Text;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A server that refuses a request before it has read it still gets its answer across: closing
/// with bytes unread would reset the connection, and the answer with it.</summary>
public sealed class EarlyAnswerTests
{
    private static async Task<string> UploadAsync(int port, string head)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        var stream = tcp.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
        // The client goes on sending for a while after the server has made up its mind.
        for (int i = 0; i < 6; i++)
        {
            await Task.Delay(40);
            await stream.WriteAsync(new byte[128 * 1024]);
        }
        await Task.Delay(40);
        var answer = new MemoryStream();
        await stream.CopyToAsync(answer).WaitAsync(TimeSpan.FromSeconds(20));
        return Encoding.UTF8.GetString(answer.ToArray());
    }

    [Fact]
    public async Task The_twin_says_that_a_body_is_too_large()
    {
        await using var twin = new DigitalTwinServer(new DigitalTwinEngine(), 0);
        twin.Start();
        Assert.StartsWith("HTTP/1.1 413 ", await UploadAsync(twin.Port, "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 30000000\r\n\r\n"));
    }

    [Fact]
    public async Task Mcp_says_that_a_body_is_too_large()
    {
        await using var mcp = new McpHttpServer(new McpServer([], "test"), 0, "token");
        mcp.Start();
        Assert.StartsWith("HTTP/1.1 413 ", await UploadAsync(mcp.Port, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 30000000\r\n\r\n"));
    }

    [Fact]
    public async Task Mitm_says_why_it_does_not_pass_a_request_on()
    {
        await using var mitm = new MitmProxy();
        mitm.Start();
        Assert.StartsWith("HTTP/1.1 403 ", await UploadAsync(mitm.Port, $"POST http://127.0.0.1:{mitm.Port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 30000000\r\n\r\n"));
    }
}
