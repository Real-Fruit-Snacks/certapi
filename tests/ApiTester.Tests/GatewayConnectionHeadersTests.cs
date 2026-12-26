using System.Net;
using System.Net.Http;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Which headers of a message end at the gateway, and the one a gRPC server needs that does not.</summary>
public class GatewayConnectionHeadersTests
{
    private static MtlsGateway To(int port, HttpVersionMode version = HttpVersionMode.Auto) => new(
        new GatewayRoutes([new GatewayRoute("/", new Uri($"http://127.0.0.1:{port}/"))]), null, false, TimeSpan.FromSeconds(10),
        new TransportOptions { Proxy = ProxyMode.None, Version = version });

    [Fact]
    public async Task What_the_Connection_header_names_goes_no_further_in_either_direction()
    {
        string got = "";
        using var site = new Peer(async (stream, ct) =>
        {
            got = await HeadAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close, X-Answer-Hop\r\nX-Answer-Hop: 1\r\nX-Answer: 2\r\n\r\n"u8.ToArray(), ct);
        });
        using var gateway = To(site.Port);
        var answer = await gateway.ForwardAsync(new GatewayRequest("GET", "/x",
            [new("Connection", "keep-alive, X-Hop"), new("connection", "x-second"), new("X-Hop", "1"), new("X-Second", "1"), new("Proxy-Connection", "keep-alive"), new("TE", "trailers"), new("X-End", "2")], null, null), default);

        Assert.Null(Header(got, "X-Hop"));
        Assert.Null(Header(got, "X-Second"));
        Assert.Null(Header(got, "Proxy-Connection"));
        Assert.Null(Header(got, "TE"));   // for this connection only, over HTTP/1.1
        Assert.Equal("2", Header(got, "X-End"));
        Assert.DoesNotContain(answer.Headers, h => h.Key == "X-Answer-Hop");
        Assert.Contains(answer.Headers, h => h.Key == "X-Answer" && h.Value == "2");
        Assert.Contains(answer.Headers, h => h.Key == "Content-Length");
        answer.Lifetime?.Dispose();
    }

    /// <summary>The headers of the one request an HTTP/2 site gets through the gateway.</summary>
    private static async Task<List<string>> OverHttp2Async(params KeyValuePair<string, string>[] headers)
    {
        var got = new MemoryStream();
        var whole = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var site = new Peer(async (stream, ct) =>
        {
            await stream.WriteAsync(new byte[] { 0, 0, 0, 4, 0, 0, 0, 0, 0 }, ct);
            var buffer = new byte[65536];
            for (int read; (read = await stream.ReadAsync(buffer, ct)) > 0;)
            {
                got.Write(buffer, 0, read);
                if (Http2FrameReader.Read(got.ToArray(), WireDirection.Sent, null, true).Frames.Any(f => f.ToString().Contains(":path"))) whole.TrySetResult();
            }
        });
        using var gateway = To(site.Port, HttpVersionMode.Http2);
        using var stop = new CancellationTokenSource();
        var forwarded = gateway.ForwardAsync(new GatewayRequest("POST", "/svc/M", headers, new MemoryStream(new byte[5]), "application/grpc") { PreferHttp2 = true }, stop.Token);
        await whole.Task.WaitAsync(TimeSpan.FromSeconds(20));
        stop.Cancel();
        try { await forwarded; } catch (Exception ex) when (ex is OperationCanceledException or HttpRequestException or IOException) { }
        return Http2FrameReader.Read(got.ToArray(), WireDirection.Sent, null, true).Frames.Select(f => f.ToString()).Where(f => f.Contains(":path")).ToList();
    }

    [Theory]
    [InlineData("trailers")]
    [InlineData("Trailers")]
    [InlineData("deflate;q=0.5, trailers")]
    public async Task A_gRPC_site_is_told_that_the_caller_takes_trailers(string te)
    {
        string sent = Assert.Single(await OverHttp2Async(new KeyValuePair<string, string>("te", te)));
        Assert.Contains("te: trailers", sent);
        Assert.DoesNotContain("deflate", sent);
    }

    [Fact]
    public async Task Nothing_else_in_TE_is_passed_on_and_nothing_is_made_up()
    {
        Assert.DoesNotContain("te: ", Assert.Single(await OverHttp2Async(new KeyValuePair<string, string>("te", "deflate"))));
        Assert.DoesNotContain("te: ", Assert.Single(await OverHttp2Async()));
    }

    [Fact]
    public void A_rule_for_Proxy_Connection_is_refused_as_the_others_are()
    {
        Assert.Null(HeaderRules.TryCreate([new("Proxy-Connection", "close")], [], [], [], out var problem));
        Assert.Contains("Proxy-Connection", problem);
    }

    /// <summary>A caller that names a header in Connection takes away its own, not the one the gateway adds
    /// afterwards, which may be the key the site asks for.</summary>
    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData("1.1")]
    [InlineData("1.1", "--h2-listener")]
    [InlineData("2.0", "--h2-listener")]
    public async Task What_the_gateway_adds_cannot_be_taken_off(string version, params string[] listener)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var folder = new CliFolder();
        string routes = folder.Write("sites.json", $$"""{ "sites": [ { "name": "api", "url": "{{site.BaseUrl}}", "headers": { "X-Api-Key": "k1" } } ] }""");
        string[] added = listener.Length > 0 ? listener : ["--request-header", "X-Team: people", "--forwarded"];
        await using var serve = await RunningCommand.StartAsync(port => ["serve", "--routes", routes, "--port", $"{port}", "--no-config", "--no-proxy", .. added]);

        if (version == "1.1")
            await Wire.SendAsync(serve.Port, "GET /api/x HTTP/1.1", "Connection: close, X-Api-Key, X-Team, X-Forwarded-For, Via, X-Own", "X-Own: 1", "X-End: 2");
        else
        {
            // Connection has no place in HTTP/2, and a caller that sends it gets no further.
            using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
            http.DefaultRequestHeaders.TryAddWithoutValidation("X-End", "2");
            await http.GetAsync(serve.Origin + "/api/x");
        }

        var got = Assert.Single(site.Requests);
        Assert.Equal("k1", got.Header("X-Api-Key"));
        Assert.Equal("2", got.Header("X-End"));
        Assert.Null(got.Header("X-Own"));
        if (listener.Length > 0) return;
        Assert.Equal("people", got.Header("X-Team"));
        Assert.NotNull(got.Header("X-Forwarded-For"));
        Assert.Contains("certapi", got.Header("Via"));
    }
}
