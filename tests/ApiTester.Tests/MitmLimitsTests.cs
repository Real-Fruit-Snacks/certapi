using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What `certapi mitm` says about a recording that reached its limit, and that a tunnel nobody
/// uses does not hold its place.</summary>
public class MitmLimitsTests
{
    /// <summary>Stands in for the Windows proxy setting, which a test leaves alone.</summary>
    private sealed class NoProxySetting : ISystemProxyValues
    {
        public int? Enable { get; set; }
        public string? Server { get; set; }
        public string? Override { get; set; }
        public void Announce() { }
    }

    [Theory]
    [InlineData(3, 3)]
    [InlineData(5, 3)]
    public async Task The_number_of_exported_exchanges_is_what_the_file_holds_and_the_rest_is_told(int sent, int kept)
    {
        using var dir = new Folder();
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        var console = new HeldConsole(marker: null);
        string har = dir.At("session.har");
        await using (var mitm = await RunningCommand.StartAsync(port => ["--port", $"{port}", "--no-auto-cert", "--export-har", har], console,
            (args, output, error, services) => MitmCommand.Run(new Args(args, "mitm"), output, error, services, new NoProxySetting(), dir.At("record.json"), kept)))
        {
            using var http = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy(mitm.Origin) }) { Timeout = Wire.Limit };
            for (int i = 0; i < sent; i++) await http.GetStringAsync($"{site.BaseUrl}/{i}");
        }

        using var written = JsonDocument.Parse(File.ReadAllText(har));
        var urls = written.RootElement.GetProperty("log").GetProperty("entries").EnumerateArray()
            .Select(e => e.GetProperty("request").GetProperty("url").GetString()).ToList();
        Assert.Equal(Enumerable.Range(sent - kept, kept).Select(i => $"{site.BaseUrl}/{i}"), urls);
        string said = console.ToString();
        Assert.Contains($"Exported HAR 1.2 ({kept} exchange(s))", said);
        if (sent == kept) Assert.DoesNotContain("warning", said);
        else Assert.Contains($"warning: mitm keeps the last {kept} exchanges, so the {sent - kept} before them were left out", said);
    }

    [Theory]
    [InlineData("*")]             // intercepted: waits for the first byte of the client
    [InlineData("other.test")]    // passed through: waits for the first byte of either side
    public async Task Tunnels_on_which_nothing_is_sent_give_their_place_back(string intercepted)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        await using var mitm = new MitmProxy(new MitmOptions(InterceptHostPatterns: [intercepted], MaxConcurrentConnections: 2,
            IdleReadTimeout: TimeSpan.FromMilliseconds(300)));
        mitm.Start();
        using var one = await TunnelAsync(mitm.Port, site.Port);
        using var two = await TunnelAsync(mitm.Port, site.Port);

        using var http = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy(mitm.ProxyUrl) }) { Timeout = Wire.Limit };
        Assert.Equal("ok", await http.GetStringAsync(site.BaseUrl + "/x"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_tunnel_that_was_used_may_be_silent_for_as_long_as_it_likes(bool siteSpeaksFirst)
    {
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            if (siteSpeaksFirst) await stream.WriteAsync("!"u8.ToArray(), ct);
            var bytes = new byte[16];
            while (await stream.ReadAsync(bytes, ct) is > 0 and int n) await stream.WriteAsync(bytes.AsMemory(0, n), ct);
        });
        await using var mitm = new MitmProxy(new MitmOptions(InterceptHostPatterns: ["other.test"], IdleReadTimeout: TimeSpan.FromMilliseconds(200)));
        mitm.Start();
        using var tunnel = await TunnelAsync(mitm.Port, site.Port);
        var stream = tunnel.GetStream();
        if (siteSpeaksFirst) Assert.Equal("!", await ReadAsync(stream));
        else
        {
            await stream.WriteAsync("a"u8.ToArray());
            Assert.Equal("a", await ReadAsync(stream));
        }

        await Task.Delay(700);

        await stream.WriteAsync("b"u8.ToArray());
        Assert.Equal("b", await ReadAsync(stream));
    }

    private static async Task<TcpClient> TunnelAsync(int proxy, int site)
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{site} HTTP/1.1\r\n\r\n"));
        const string Established = "HTTP/1.1 200 Connection Established\r\n\r\n";
        var answer = new byte[Established.Length];   // no byte more: the next ones are the site's
        await client.GetStream().ReadExactlyAsync(answer).AsTask().WaitAsync(Wire.Limit);
        Assert.Equal(Established, Encoding.ASCII.GetString(answer));
        return client;
    }

    private static async Task<string> ReadAsync(NetworkStream stream)
    {
        var bytes = new byte[16];
        int n = await stream.ReadAsync(bytes).AsTask().WaitAsync(Wire.Limit);
        return Encoding.ASCII.GetString(bytes, 0, n);
    }
}
