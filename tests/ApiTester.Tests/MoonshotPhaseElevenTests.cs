using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseElevenTests
{
    private static CliServices CreateServices() => new()
    {
        UserConfigPath = null,
        FileExists = _ => false,
        Environment = _ => null,
        LiveStatePath = Path.Combine(Path.GetTempPath(), $"certapi-p11-missing-{Guid.NewGuid():N}.json")
    };

    [Fact]
    public async Task Mock_default_mode_preserves_json_echo_on_ok_and_ping()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var client = new ApiClient();
        var okResp = await client.SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"{mock.BaseUrl}ok" }, null);
        Assert.Equal(200, okResp.StatusCode);
        string okBody = Encoding.UTF8.GetString(okResp.Body);
        Assert.Contains("\"path\"", okBody);
        Assert.Contains("/ok", okBody);

        var pingResp = await client.SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"{mock.BaseUrl}ping" }, null);
        Assert.Equal(200, pingResp.StatusCode);
        Assert.Contains("/ping", Encoding.UTF8.GetString(pingResp.Body));
    }

    [Fact]
    public async Task Mock_fast_mode_coalesces_pipelined_ok_ping_and_falls_back_on_mixed_pipeline()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, mock.Port);
        tcp.NoDelay = true;
        using var stream = tcp.GetStream();

        // Pipeline: GET /ok, GET /ping, then POST /echo with body + Connection: close on the SAME socket!
        string wire =
            "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n" +
            "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n" +
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(wire));
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        var buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (true)
        {
            int n = await stream.ReadAsync(buf, cts.Token);
            if (n == 0) break;
            ms.Write(buf, 0, n);
        }

        string all = Encoding.UTF8.GetString(ms.ToArray());
        // Verify exact FIFO order: fast "ok", fast "pong", then standard JSON echo containing "hello"!
        int idxOk = all.IndexOf("\r\n\r\nokHTTP/1.1 200 OK", StringComparison.Ordinal);
        int idxPong = all.IndexOf("\r\n\r\npongHTTP/1.1 200 OK", StringComparison.Ordinal);
        int idxEcho = all.IndexOf("\"body\": \"hello\"", StringComparison.Ordinal);
        if (idxEcho < 0) idxEcho = all.IndexOf("\"body\":\"hello\"", StringComparison.Ordinal);
        Assert.True(idxOk >= 0, $"Expected fast ok response in:\n{all}");
        Assert.True(idxPong > idxOk, $"Expected fast pong response after ok in:\n{all}");
        Assert.True(idxEcho > idxPong, $"Expected fallback JSON echo after pong in:\n{all}");
    }

    [Fact]
    public async Task Bench_pipeline_executes_exact_count_against_fast_mock()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["bench", $"{mock.BaseUrl}ok", "-n", "2000", "-c", "4", "--pipeline", "16", "--json"],
            stdout, stderr, services: CreateServices());

        Assert.Equal(ExitCodes.Ok, exit);
        using var doc = JsonDocument.Parse(stdout.ToString());
        Assert.Equal(2000, doc.RootElement.GetProperty("sent").GetInt32());
        Assert.Equal(2000, doc.RootElement.GetProperty("succeeded").GetInt32());
        Assert.Equal(0, doc.RootElement.GetProperty("failed").GetInt32());
        Assert.Equal(2000, doc.RootElement.GetProperty("statusCounts").GetProperty("200").GetInt32());
    }

    [Fact]
    public async Task Bench_pipeline_recovers_cleanly_on_connection_close_server()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http, keepAlive: false);
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["bench", $"{mock.BaseUrl}ok", "-n", "48", "-c", "2", "--pipeline", "8", "--json"],
            stdout, stderr, services: CreateServices());

        Assert.Equal(ExitCodes.Ok, exit);
        using var doc = JsonDocument.Parse(stdout.ToString());
        Assert.Equal(48, doc.RootElement.GetProperty("sent").GetInt32());
        Assert.Equal(48, doc.RootElement.GetProperty("succeeded").GetInt32());
        Assert.Equal(0, doc.RootElement.GetProperty("failed").GetInt32());
        Assert.Equal(48, doc.RootElement.GetProperty("closedByServer").GetInt32());
    }

    [Theory]
    [InlineData("--pipeline", "0")]
    [InlineData("--pipeline", "65")]
    [InlineData("--pipeline", "4", "--http2")]
    [InlineData("--pipeline", "4", "--http3")]
    [InlineData("--pipeline", "4", "--streams", "2")]
    [InlineData("--pipeline", "4", "--pool")]
    [InlineData("--pipeline", "4", "--rate", "10")]
    [InlineData("--pipeline", "4", "--bench-retries")]
    [InlineData("--pipeline", "4", "-X", "POST")]
    [InlineData("--pipeline", "4", "--proxy", "http://127.0.0.1:9", "--no-env-proxy")]
    [InlineData("--pipeline", "1", "--http2")]
    [InlineData("--pipeline", "4", "-H", "Connection: close")]
    [InlineData("--pipeline", "4", "-X", "GET", "-d", "body")]
    public void Bench_pipeline_rejects_incompatible_flags_with_exit_2(params string[] extraFlags)
    {
        var args = new List<string> { "bench", "http://127.0.0.1:9/ok", "-n", "10", "-c", "1" };
        args.AddRange(extraFlags);
        int exit = CliApp.Run(args.ToArray(), new StringWriter(), new StringWriter(), services: CreateServices());
        Assert.Equal(ExitCodes.Usage, exit);
    }

    [Theory]
    [InlineData("--fast", "--no-keep-alive")]
    [InlineData("--fast", "--cors")]
    [InlineData("--fast", "--routes", "routes.json")]
    [InlineData("--fast", "--har", "session.har")]
    public void Mock_fast_rejects_incompatible_flags_with_exit_2(params string[] extraFlags)
    {
        var args = new List<string> { "mock", "--port", "0" };
        args.AddRange(extraFlags);
        int exit = CliApp.Run(args.ToArray(), new StringWriter(), new StringWriter(), services: CreateServices());
        Assert.Equal(ExitCodes.Usage, exit);
    }

    [Fact]
    public async Task RawHttpBenchWorker_reusable_unlinked_cts_enforces_timeout_and_recovers()
    {
        int calls = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient tcp;
                try { tcp = await listener.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                int c = Interlocked.Increment(ref calls);
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    using (var s = tcp.GetStream())
                    {
                        var buf = new byte[1024];
                        int n = await s.ReadAsync(buf, cts.Token);
                        if (n <= 0) return;
                        if (c == 1)
                        {
                            // First connection stalls -> forces timeout on worker's reusable CTS
                            await Task.Delay(TimeSpan.FromSeconds(5), cts.Token);
                        }
                        else
                        {
                            var ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"u8.ToArray();
                            await s.WriteAsync(ok, cts.Token);
                            await s.FlushAsync(cts.Token);
                            // Serve one more request on same keep-alive socket
                            n = await s.ReadAsync(buf, cts.Token);
                            if (n > 0)
                            {
                                await s.WriteAsync(ok, cts.Token);
                                await s.FlushAsync(cts.Token);
                            }
                        }
                    }
                });
            }
        });

        try
        {
            var req = new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{port}/ok",
                Timeout = TimeSpan.FromMilliseconds(250)
            };
            var transport = new TransportOptions { FollowRedirects = false };
            using var worker = new RawHttpBenchWorker(req, null, transport, null, pipelineDepth: 1);

            var r1 = await worker.SendOnceAsync(CancellationToken.None);
            Assert.NotNull(r1);
            Assert.False(r1.Value.Ok);
            Assert.Equal(nameof(ApiErrorKind.Timeout), r1.Value.ErrorKind);

            // Reusable CTS must reset cleanly and succeed on next 2 requests!
            var r2 = await worker.SendOnceAsync(CancellationToken.None);
            Assert.NotNull(r2);
            Assert.True(r2.Value.Ok);
            Assert.Equal(200, r2.Value.Status);

            var r3 = await worker.SendOnceAsync(CancellationToken.None);
            Assert.NotNull(r3);
            Assert.True(r3.Value.Ok);
            Assert.Equal(200, r3.Value.Status);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public async Task RawHttp2BenchWorker_coalesced_frames_and_pooled_cts_succeed_under_multiplexing()
    {
        await using var upstream = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        using var serverCert = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("localhost");
        var routes = new GatewayRoutes(new[]
        {
            new GatewayRoute("/", new Uri(upstream.BaseUrl))
        });
        using var gw = new MtlsGateway(routes, null, ignoreServerCertificateErrors: true, timeout: TimeSpan.FromSeconds(10));
        await using var h2 = new Http2GatewayServer(gw, port: 0, serverCertificate: serverCert);
        h2.Start();

        var req = new ApiRequest
        {
            Method = HttpMethod.Get,
            Url = $"https://127.0.0.1:{h2.Port}/ok",
            Timeout = TimeSpan.FromSeconds(10)
        };
        var transport = new TransportOptions
        {
            Version = HttpVersionMode.Http2,
            FollowRedirects = false,
            IgnoreServerCertificateErrors = true
        };
        var opts = new BenchOptions(
            Count: 200,
            Concurrency: 2,
            UseRawEngine: true,
            StreamsPerConnection: 8);

        var result = await Bench.RunAsync(req, null, transport, opts, null, CancellationToken.None);
        Assert.Equal(200, result.Sent);
        Assert.Equal(200, result.Succeeded);
        Assert.Equal(0, result.Failed);
    }

    [Fact]
    public async Task Mock_fast_rejects_whitespace_header_names_and_bare_lf_preventing_smuggling()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, mock.Port);
        tcp.NoDelay = true;
        using var stream = tcp.GetStream();

        // Smuggling attempt: whitespace before colon in Content-Length; body looks like a second GET /ping!
        string smuggled = "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        string wire =
            $"GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : {smuggled.Length}\r\nConnection: close\r\n\r\n{smuggled}";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(wire));
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        var buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (true)
        {
            int n = await stream.ReadAsync(buf, cts.Token);
            if (n == 0) break;
            ms.Write(buf, 0, n);
        }

        string all = Encoding.UTF8.GetString(ms.ToArray());
        // Must have fallen back to ReadRequestAsync (which consumes the body) and returned ONLY ONE response, never "pong"!
        Assert.DoesNotContain("pong", all);
        Assert.Equal(1, all.Split("HTTP/1.1 200 OK").Length - 1);
    }

    [Fact]
    public async Task Mock_fast_preserves_text_plain_ok_on_connection_close_and_after_keep_alive_fallback()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, mock.Port);
        tcp.NoDelay = true;
        using var stream = tcp.GetStream();

        // Request 1: non-fast POST /echo (keep-alive); Request 2: GET /ok (Connection: close) on the SAME socket!
        string wire =
            "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nping" +
            "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(wire));
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        var buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (true)
        {
            int n = await stream.ReadAsync(buf, cts.Token);
            if (n == 0) break;
            ms.Write(buf, 0, n);
        }

        string all = Encoding.UTF8.GetString(ms.ToArray());
        Assert.Equal(2, all.Split("HTTP/1.1 200 OK").Length - 1);
        Assert.Contains("Content-Type: text/plain", all);
        Assert.EndsWith("\r\n\r\nok", all);
    }

    [Fact]
    public async Task Bench_pipeline_handles_non_multiple_tail_batches_and_reports_pipeline_in_plan()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["bench", $"{mock.BaseUrl}ok", "-n", "50", "-c", "2", "--pipeline", "16"],
            stdout, stderr, services: CreateServices());

        Assert.Equal(ExitCodes.Ok, exit);
        string text = stdout.ToString();
        Assert.Contains("50 sent · 50 succeeded · 0 failed", text);
        Assert.Contains("pipeline 16", text);
    }
}
