using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Servers that must outlive a client that goes away, and read what real clients send.</summary>
public class ServerDroppedClientTests
{
    /// <summary>Sends a request whose headers need a second read by http.sys, and resets the connection.</summary>
    private static async Task DropAsync(int port)
    {
        // A bare socket: TcpClient shuts the connection down in an orderly way first.
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        client.LingerState = new LingerOption(true, 0);
        await client.ConnectAsync(IPAddress.Loopback, port);
        await client.SendAsync(Encoding.ASCII.GetBytes(
            $"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: a={new string('x', 12_000)}\r\n\r\n"));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task Clients_that_disconnect_early_do_not_end_the_accept_loop()
    {
        int port = 0;
        HttpListener listener = null!;
        for (int attempt = 0; ; attempt++)
        {
            port = Cli.ServeFixture.FreePort();
            listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try { listener.Start(); break; }
            catch (HttpListenerException) when (attempt < 5) { }
        }
        using var stop = new CancellationTokenSource();
        int dropped = 0;
        var loop = Task.Run(async () =>
        {
            while (await ListenerAccept.NextAsync(listener, stop.Token, _ => Interlocked.Increment(ref dropped)) is { } context)
                try { context.Response.Close(); } catch { }
        });

        // Enough that http.sys reports at least one through the accept call.
        for (int i = 0; i < 2000 && Volatile.Read(ref dropped) == 0; i++)
            await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => DropAsync(port)));

        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(20) };
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"http://127.0.0.1:{port}/")).StatusCode);
        Assert.True(dropped > 0, "no dropped connection reached the accept call, so this proved nothing");

        stop.Cancel();
        listener.Stop();
        await loop.WaitAsync(TimeSpan.FromSeconds(20));
        listener.Close();
    }

    [Theory]
    [InlineData("089d5c0b8170dc1004eb3f", "127.0.0.1:20273")]
    [InlineData("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com")]      // RFC 7541, C.4.1
    [InlineData("a8eb10649cbf", "no-cache")]                          // C.4.2
    public void Huffman_coded_header_values_are_read(string hex, string expected) =>
        Assert.Equal(expected, Http2GatewayServer.HpackHuffman.Decode(Convert.FromHexString(hex)));

    [Theory]
    [InlineData(null, false, "1.1")]
    [InlineData("application/grpc", false, "2.0")]
    [InlineData(null, true, "2.0")]
    public async Task An_h2_client_reaches_a_plain_http_site_in_the_version_that_site_can_be_expected_to_speak(
        string? contentType, bool askedForHttp2, string expected)
    {
        // Answers HTTP/1.1, and says whether what came was the HTTP/2 preface instead.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var seen = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            var buffer = new byte[4096];
            int read = await client.GetStream().ReadAsync(buffer);
            bool h2 = Encoding.ASCII.GetString(buffer, 0, read).StartsWith("PRI * HTTP/2.0", StringComparison.Ordinal);
            seen.TrySetResult(h2 ? "2.0" : "1.1");
            if (!h2) await client.GetStream().WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"u8.ToArray());
        });
        var site = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
        using var gateway = new MtlsGateway(new GatewayRoutes(new[] { new GatewayRoute("/", site) }), null,
            ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(10),
            new TransportOptions { Proxy = ProxyMode.None, Version = HttpVersionMode.Http2 }) { PlainHttp2 = askedForHttp2 };
        await using var front = new Http2GatewayServer(gateway, port: 0);
        front.Start();

        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(10) };
        using var message = new HttpRequestMessage(HttpMethod.Post, front.BaseUrl + "/x")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(new byte[] { 0, 0, 0, 0, 0 })
        };
        if (contentType is not null) message.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        var answer = http.SendAsync(message);

        Assert.Equal(expected, await seen.Task.WaitAsync(TimeSpan.FromSeconds(20)));
        if (expected == "1.1") Assert.Equal(HttpStatusCode.OK, (await answer).StatusCode);
        else try { await answer; } catch (HttpRequestException) { } catch (TaskCanceledException) { }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_deflate_body_is_previewed_with_and_without_its_zlib_header(bool zlib)
    {
        const string text = "{\"hello\":\"world\"}";
        using var packed = new MemoryStream();
        using (Stream s = zlib ? new ZLibStream(packed, CompressionMode.Compress, true) : new DeflateStream(packed, CompressionMode.Compress, true))
            s.Write(Encoding.UTF8.GetBytes(text));
        var preview = typeof(MitmProxy).GetMethod("TryDecompressForPreview", BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.Equal(text, Encoding.UTF8.GetString((byte[])preview.Invoke(null, new object?[] { packed.ToArray(), "deflate", 4096 })!));
    }

    // ---- a body that is not what Content-Encoding says ----

    private static async Task<MislabelledSite> StartMislabelledAsync(string encoding)
    {
        await Task.Yield();
        return new MislabelledSite(encoding);
    }

    private sealed class MislabelledSite(string encoding) : IAsyncDisposable
    {
        private readonly RawHttpServer _server = new(_ =>
            $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: {encoding}\r\nX-Kept: yes\r\nContent-Length: 11\r\nConnection: close\r\n\r\nplain words");
        public string Url => _server.BaseUrl + "/";
        public ValueTask DisposeAsync() => _server.DisposeAsync();
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    public async Task A_body_that_does_not_decompress_keeps_the_status_and_says_what_is_wrong(string encoding)
    {
        await using var site = await StartMislabelledAsync(encoding);
        var response = await new ApiClient().SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = site.Url }, null);

        Assert.Equal(200, response.StatusCode);
        Assert.Contains(response.Headers, h => h.Key == "X-Kept");
        Assert.Contains("--no-decompress", response.Error!.Message);
        Assert.Equal(FuzzOutcome.Found, FuzzClassifier.Classify(response));
        Assert.False(response.IsSuccess);
    }

    [Fact]
    public async Task The_raw_probe_engine_measures_a_mislabelled_Brotli_body_as_sent()
    {
        await using var site = await StartMislabelledAsync("br");
        var so = new StringWriter();
        string words = Path.GetTempFileName();
        File.WriteAllText(words, "x\n");
        try
        {
            ApiTester.Cli.CliApp.Run(new[] { "fuzz", site.Url, "--wordlist", words, "--raw-engine", "--no-config" }, so, new StringWriter());
            Assert.Contains("200", so.ToString());
            Assert.DoesNotContain("ERR", so.ToString());
        }
        finally { File.Delete(words); }
    }
}
