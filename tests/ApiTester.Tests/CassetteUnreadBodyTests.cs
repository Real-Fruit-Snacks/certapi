using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace ApiTester.Tests;

/// <summary>send --cassette and mcp --record-cassette say when they recorded a body certapi could not look
/// through for credentials, as cassette record does.</summary>
public sealed class CassetteUnreadBodyTests
{
    /// <summary>Answers one request with these bytes.</summary>
    private static async Task Answer(TcpListener site, string type, byte[] body)
    {
        using var client = await site.AcceptTcpClientAsync();
        using var stream = client.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII);
        while (await reader.ReadLineAsync() is { Length: > 0 }) { }
        await stream.WriteAsync((byte[])[.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {type}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), .. body]);
    }

    private static byte[] Body(bool binary) => binary ? [0x0A, 0x03, 0xFF, 0xFE, 0x00, 0x81, 0x9C, 0x01] : Encoding.ASCII.GetBytes("hello");

    [Theory]
    [InlineData("application/octet-stream", true)]
    [InlineData("text/plain", false)]
    public async Task Send(string type, bool noted)
    {
        using var site = new TcpListener(IPAddress.Loopback, 0);
        site.Start();
        var answered = Answer(site, type, Body(noted));
        using var folder = new CliFolder();

        var r = folder.Run("send", $"http://{site.LocalEndpoint}/x", "--cassette", folder.File("a.certsnap"), "-q", "--no-config");

        await answered.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(noted, r.Err.Contains("a body that is not text certapi can read", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("application/octet-stream", true)]
    [InlineData("text/plain", false)]
    public async Task Mcp(string type, bool noted)
    {
        using var site = new TcpListener(IPAddress.Loopback, 0);
        site.Start();
        var answered = Answer(site, type, Body(noted));
        using var folder = new CliFolder();
        string call = JsonSerializer.Serialize(new
        { jsonrpc = "2.0", id = 1, method = "tools/call", @params = new { name = "send_request", arguments = new { method = "GET", url = $"http://{site.LocalEndpoint}/x" } } });

        var r = StreamsKit.RunWith(null, 5, call + "\n", "mcp", "--allow", "127.0.0.1", "--record-cassette", folder.File("a.certsnap"), "--no-config");

        await answered.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(noted, r.Err.Contains("a body that is not text certapi can read", StringComparison.Ordinal));
    }
}
