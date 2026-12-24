using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

public class MoonshotPhaseSixTests
{
    private static (int Code, string Out, string Err) RunCli(CliServices? services, params string[] args)
    {
        var outSw = new StringWriter();
        var errSw = new StringWriter();
        using var body = new MemoryStream();
        int code = CliApp.Run(args, outSw, errSw, body, services ?? new CliServices { Environment = _ => null });
        return (code, outSw.ToString(), errSw.ToString());
    }

    // ---- 1. HTTP/2 Multiplexed Raw Bench Worker & --streams ----

    [Fact]
    public async Task RawHttp2BenchWorker_multiplexes_streams_handles_large_body_window_updates_and_ping()
    {
        // Spin up a real Http2GatewayServer (TLS ALPN h2) fronting a local mock returning a >100 KiB body
        // so RFC 9113 connection & stream WINDOW_UPDATE replenishment is proven (no 65,535 B deadlock).
        string largePayload = new string('A', 100_000);
        using var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        int upPort = ((IPEndPoint)upstream.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var upLoop = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                TcpClient tcp;
                try { tcp = await upstream.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    using (var ns = tcp.GetStream())
                    {
                        byte[] buf = new byte[4096];
                        int n = await ns.ReadAsync(buf, cts.Token);
                        if (n <= 0) return;
                        byte[] bodyBytes = Encoding.ASCII.GetBytes(largePayload);
                        byte[] hdr = Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n");
                        await ns.WriteAsync(hdr, cts.Token);
                        await ns.WriteAsync(bodyBytes, cts.Token);
                        await ns.FlushAsync(cts.Token);
                    }
                }, CancellationToken.None);
            }
        });

        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Phase6H2CA");
        using var srvCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var gw = new MtlsGateway(new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{upPort}")) }),
            null, ignoreServerCertificateErrors: true, TimeSpan.FromSeconds(10), new TransportOptions { Proxy = ProxyMode.None });
        await using var h2 = new Http2GatewayServer(gw, port: 0, serverCertificate: srvCert);
        h2.Start();

        try
        {
            var req = new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"{h2.BaseUrl}/large",
                Timeout = TimeSpan.FromSeconds(10)
            };
            var transport = new TransportOptions
            {
                Version = HttpVersionMode.Http2,
                IgnoreServerCertificateErrors = true,
                FollowRedirects = false,
                Proxy = ProxyMode.None
            };
            Assert.True(Bench.CanUseRawEngine(req, transport));

            // 12 requests multiplexed across 4 concurrent streams over 1 single TCP/TLS connection (>1.2 MiB total!).
            var res = await Bench.RunAsync(req, null, transport,
                new BenchOptions(Count: 12, Concurrency: 1, UseRawEngine: true, StreamsPerConnection: 4),
                progress: null, ct: cts.Token);

            Assert.Equal(12, res.Sent);
            Assert.Equal(12, res.Succeeded);
            Assert.Equal(0, res.Failed);
            Assert.Equal(12, h2.Http2Requests);
            Assert.NotNull(res.Histogram);
            Assert.Equal(12, res.Histogram!.TotalCount);

            // Also verify CLI `bench --raw-engine --streams 4 -n 8` defaults -c to 1 and implies --http2.
            var cli = RunCli(null, "bench", $"{h2.BaseUrl}/large", "--insecure", "--no-proxy", "--raw-engine", "--streams", "4", "-n", "8", "--json");
            Assert.Equal(ExitCodes.Ok, cli.Code);
            using var doc = JsonDocument.Parse(cli.Out);
            Assert.Equal(8, doc.RootElement.GetProperty("succeeded").GetInt32());
        }
        finally
        {
            cts.Cancel();
            upstream.Stop();
            await upLoop;
        }
    }

    /// <summary>Ends the connection and reads what still comes. Closed with something unread, Windows resets
    /// it, and the other side can lose what it had not read yet: the GOAWAY.</summary>
    private static async Task CloseAsync(TcpClient tcp, NetworkStream ns, CancellationToken ct)
    {
        tcp.Client.Shutdown(SocketShutdown.Send);
        byte[] rest = new byte[256];
        try { while (await ns.ReadAsync(rest, ct) > 0) { } }
        catch (IOException) { }
    }

    /// <summary>A server that takes one request per connection says so while the next one is being sent. That
    /// one was not taken and belongs on a new connection, at whatever moment the GOAWAY is read.</summary>
    [Fact]
    public async Task RawHttp2BenchWorker_loses_no_request_to_a_goaway()
    {
        const int Requests = 1500;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var server = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient tcp;
                try { tcp = await listener.AcceptTcpClientAsync(cts.Token); }
                catch { return; }
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    using (var ns = tcp.GetStream())
                        try
                        {
                            tcp.NoDelay = true;
                            byte[] start = new byte[24], head = new byte[9];
                            if (!await ReadExactAsync(ns, start, cts.Token)) return;
                            await WriteH2FrameAsync(ns, 0x04, 0x00, 0, [], cts.Token);
                            while (await ReadExactAsync(ns, head, cts.Token))
                            {
                                byte[] payload = new byte[(head[0] << 16) | (head[1] << 8) | head[2]];
                                if (payload.Length > 0 && !await ReadExactAsync(ns, payload, cts.Token)) return;
                                if (head[3] != 0x01) continue;
                                // The answer ends the request; a moment later, the connection ends for new ones.
                                await WriteH2FrameAsync(ns, 0x01, 0x05, 1, [0x88], cts.Token);
                                Thread.SpinWait(Random.Shared.Next(100));
                                await WriteH2FrameAsync(ns, 0x07, 0x00, 0, [0, 0, 0, 1, 0, 0, 0, 0], cts.Token);
                                await CloseAsync(tcp, ns, cts.Token);
                                return;
                            }
                        }
                        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException) { }
                });
            }
        });

        var request = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/", Timeout = TimeSpan.FromSeconds(5) };
        var transport = new TransportOptions { Version = HttpVersionMode.Http2, FollowRedirects = false, Proxy = ProxyMode.None };
        var result = await Bench.RunAsync(request, null, transport,
            new BenchOptions(Count: Requests, Concurrency: 4, UseRawEngine: true, StreamsPerConnection: 1), null, cts.Token);
        cts.Cancel();
        await server;

        Assert.True(result.Succeeded == Requests, $"Sent={result.Sent} Succeeded={result.Succeeded} Errors={string.Join(",", result.ErrorCounts.Select(kv => $"{kv.Key}:{kv.Value}"))}");
    }

    [Fact]
    public async Task RawHttp2BenchWorker_rolls_over_cleanly_on_goaway_and_responds_to_ping()
    {
        // Minimal mock h2c server that sends SETTINGS + PING on every connection and GOAWAY after stream 1
        // so request #2 must cleanly roll over to a new TCP connection!
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        int connectionsAccepted = 0;
        int pingsAcked = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var serverTask = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested && connectionsAccepted < 2)
            {
                TcpClient tcp;
                try { tcp = await listener.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                Interlocked.Increment(ref connectionsAccepted);
                using (tcp)
                using (var ns = tcp.GetStream())
                {
                    // Read client preface (24 bytes)
                    byte[] pref = new byte[24];
                    int r = 0;
                    while (r < 24) { int n = await ns.ReadAsync(pref.AsMemory(r), cts.Token); if (n == 0) return; r += n; }

                    // Send server SETTINGS (empty) + PING
                    await WriteH2FrameAsync(ns, 0x04, 0x00, 0, Array.Empty<byte>(), cts.Token);
                    await WriteH2FrameAsync(ns, 0x06, 0x00, 0, [1, 2, 3, 4, 5, 6, 7, 8], cts.Token);

                    // Read frames until we receive HEADERS for stream 1 and this connection's PING ACK
                    byte[] hdr = new byte[9];
                    bool repliedHeaders = false;
                    bool pingAckedThisConn = false;
                    while (!repliedHeaders || !pingAckedThisConn)
                    {
                        if (!await ReadExactAsync(ns, hdr, cts.Token)) break;
                        int len = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2];
                        byte type = hdr[3];
                        byte flags = hdr[4];
                        int sid = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(5, 4)) & 0x7FFF_FFFF;
                        byte[] payload = len > 0 ? new byte[len] : Array.Empty<byte>();
                        if (len > 0 && !await ReadExactAsync(ns, payload, cts.Token)) break;

                        if (type == 0x06 && (flags & 0x01) != 0)
                        {
                            pingAckedThisConn = true;
                            Interlocked.Increment(ref pingsAcked);
                        }
                        else if (type == 0x01 && !repliedHeaders)
                        {
                            // Indexed :status 200 (0x88) with END_STREAM | END_HEADERS (0x05)
                            await WriteH2FrameAsync(ns, 0x01, 0x05, sid, [0x88], cts.Token);
                            // Send GOAWAY (lastStreamId = sid, NO_ERROR = 0)
                            byte[] goaway = new byte[8];
                            BinaryPrimitives.WriteInt32BigEndian(goaway.AsSpan(0, 4), sid);
                            await WriteH2FrameAsync(ns, 0x07, 0x00, 0, goaway, cts.Token);
                            repliedHeaders = true;
                        }
                    }
                    await CloseAsync(tcp, ns, cts.Token);
                }
            }
        });

        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/ping", Timeout = TimeSpan.FromSeconds(5) };
            var transport = new TransportOptions { Version = HttpVersionMode.Http2, FollowRedirects = false, Proxy = ProxyMode.None };
            var res = await Bench.RunAsync(req, null, transport,
                new BenchOptions(Count: 2, Concurrency: 1, UseRawEngine: true, StreamsPerConnection: 1),
                null, cts.Token);

            await serverTask;
            Assert.Equal(2, res.Sent);
            Assert.True(res.Succeeded == 2, $"Sent={res.Sent} Succeeded={res.Succeeded} Conns={connectionsAccepted} Pings={pingsAcked} Errors={string.Join(",", res.ErrorCounts.Select(kv => $"{kv.Key}:{kv.Value}"))}");
            Assert.Equal(2, connectionsAccepted);
            Assert.True(pingsAcked >= 1);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
        }
    }

    // ---- 2. HTTP/3 & QUIC Flag Validation ----

    [Fact]
    public void Http3_and_streams_flag_validation_rejects_contradictions_cleanly()
    {
        var r1 = RunCli(null, "tls", "localhost:443", "--http3", "--starttls", "smtp");
        Assert.Equal(ExitCodes.Usage, r1.Code);
        Assert.Contains("--starttls", r1.Err);

        var r2 = RunCli(null, "doctor", "https://localhost:443", "--http3", "--proxy", "http://127.0.0.1:8080");
        Assert.Equal(ExitCodes.Usage, r2.Code);
        Assert.Contains("--proxy", r2.Err);

        var r3 = RunCli(null, "bench", "https://localhost:443", "--http1.1", "--streams", "4");
        Assert.Equal(ExitCodes.Usage, r3.Code);

        var r4 = RunCli(null, "doctor", "http://127.0.0.1:80", "--http3", "--json");
        Assert.Equal(ExitCodes.Failure, r4.Code);
        Assert.Contains("https://", r4.Out);
    }

    // ---- 3. Live Canary Traffic Shadowing (serve --shadow) on HttpListener & Http2GatewayServer ----

    [Fact]
    public async Task TrafficShadowEngine_diffs_canary_respects_ignores_prevents_loops_redacts_secrets_and_exports_suite()
    {
        // Primary upstream returns {"ok":true,"ts":"2026-01-01","price":100}
        // Shadow canary returns {"ok":true,"ts":"2099-99-99","price":100} on /same (identical when $.ts ignored)
        // and {"ok":true,"ts":"2099-99-99","price":200} on /drift (drifted!)
        string? observedShadowHeader = null;
        int shadowHits = 0;

        await using var primaryMock = MockServer.Start(0, MockTlsMode.Http, scenario: MockScenario.Parse("""
            {
              "routes": [
                { "match": { "method": "GET", "path": "/same" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true,\"ts\":\"2026-01-01\",\"price\":100}" } },
                { "match": { "method": "GET", "path": "/drift" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true,\"ts\":\"2026-01-01\",\"price\":100}" } }
              ]
            }
            """));

        using var shadowTcp = new TcpListener(IPAddress.Loopback, 0);
        shadowTcp.Start();
        int shadowPort = ((IPEndPoint)shadowTcp.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var shadowLoop = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                TcpClient tcp;
                try { tcp = await shadowTcp.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    using (var ns = tcp.GetStream())
                    {
                        byte[] buf = new byte[8192];
                        int n = await ns.ReadAsync(buf, cts.Token);
                        if (n <= 0) return;
                        Interlocked.Increment(ref shadowHits);
                        string reqText = Encoding.ASCII.GetString(buf, 0, n);
                        foreach (var line in reqText.Split("\r\n"))
                            if (line.StartsWith("X-Certapi-Shadow:", StringComparison.OrdinalIgnoreCase))
                                observedShadowHeader = line.Split(':', 2)[1].Trim();
                        string firstLine = reqText.Split("\r\n")[0];
                        string respBody = firstLine.Contains("/drift")
                            ? "{\"ok\":true,\"ts\":\"2099-99-99\",\"price\":200}"
                            : "{\"ok\":true,\"ts\":\"2099-99-99\",\"price\":100}";
                        byte[] bodyBytes = Encoding.UTF8.GetBytes(respBody);
                        byte[] hdr = Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n");
                        await ns.WriteAsync(hdr, cts.Token);
                        await ns.WriteAsync(bodyBytes, cts.Token);
                        await ns.FlushAsync(cts.Token);
                    }
                }, CancellationToken.None);
            }
        });

        string tmp = Path.Combine(Path.GetTempPath(), "certapi-p6-shadow-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmp);
        string diffFile = Path.Combine(tmp, "diff.json");
        string suiteFile = Path.Combine(tmp, "suite.json");
        try
        {
            var receivedDiffs = new List<ShadowDiffRecord>();
            var twoDiffsDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var shadow = new TrafficShadowEngine(
                new ShadowOptions(
                    ShadowBaseUri: new Uri($"http://127.0.0.1:{shadowPort}"),
                    Rate: 1.0,
                    MaxBodyBytes: 1024,
                    IgnoreJsonPaths: new[] { "$.ts" },
                    DiffOutputPath: diffFile,
                    ExportSuitePath: suiteFile,
                    IncludeSecrets: false),
                d =>
                {
                    lock (receivedDiffs)
                    {
                        receivedDiffs.Add(d);
                        if (receivedDiffs.Count >= 2) twoDiffsDone.TrySetResult();
                    }
                });

            using var gw = new MtlsGateway(
                new GatewayRoutes(new[] { new GatewayRoute("/api", new Uri(primaryMock.BaseUrl)) }),
                null, true, TimeSpan.FromSeconds(10), new TransportOptions { Proxy = ProxyMode.None })
            {
                ShadowEngine = shadow
            };

            // Front MtlsGateway with Http2GatewayServer (proves --h2-listener + MtlsGateway hook works!).
            await using var h2 = new Http2GatewayServer(gw, port: 0);
            h2.Start();

            using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false });
            // 1. /api/same?api_key=TOPSECRET with Authorization header (must be shadowed to /same, identical after $.ts ignore, secrets redacted!)
            using (var m1 = new HttpRequestMessage(HttpMethod.Get, $"{h2.BaseUrl}/api/same?api_key=TOPSECRET"))
            {
                m1.Headers.TryAddWithoutValidation("Authorization", "Bearer SECRET_TOKEN_123");
                var r1 = await client.SendAsync(m1);
                Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
            }

            // 2. /api/drift (must record price drift!)
            var r2 = await client.GetAsync($"{h2.BaseUrl}/api/drift");
            Assert.Equal(HttpStatusCode.OK, r2.StatusCode);

            // 3. Loop prevention: request already carrying X-Certapi-Shadow: 1 must NOT be shadowed!
            using (var mLoop = new HttpRequestMessage(HttpMethod.Get, $"{h2.BaseUrl}/api/same"))
            {
                mLoop.Headers.TryAddWithoutValidation(TrafficShadowEngine.LoopHeaderName, "1");
                var rLoop = await client.SendAsync(mLoop);
                Assert.Equal(HttpStatusCode.OK, rLoop.StatusCode);
            }

            await twoDiffsDone.Task.WaitAsync(TimeSpan.FromSeconds(8));
            await shadow.FlushAndWriteOutputsAsync(TimeSpan.FromSeconds(5));

            Assert.Equal("1", observedShadowHeader);
            Assert.Equal(2, shadowHits);
            Assert.Equal(2, shadow.CompletedCount);
            Assert.True(shadow.DriftedCount == 1, $"Drifted={shadow.DriftedCount} Diffs=" + shadow.ExportDiffReportJson());
            Assert.Equal(0, shadow.ErrorCount);

            string diffJson = File.ReadAllText(diffFile);
            Assert.DoesNotContain("TOPSECRET", diffJson);
            Assert.DoesNotContain("SECRET_TOKEN_123", diffJson);
            Assert.Contains("\"drifted\": 1", diffJson);

            string suiteJson = File.ReadAllText(suiteFile);
            Assert.DoesNotContain("TOPSECRET", suiteJson);
            Assert.DoesNotContain("SECRET_TOKEN_123", suiteJson);
            var loadedSuite = AppState.LoadFrom(suiteFile);
            Assert.Single(loadedSuite.Collections);
            Assert.Equal(2, loadedSuite.Collections[0].Children.Count);
        }
        finally
        {
            cts.Cancel();
            shadowTcp.Stop();
            await shadowLoop;
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
        }
    }

    [Fact]
    public void Serve_and_twin_shadow_diff_cli_validation_checks_work()
    {
        var rBadShadow = RunCli(null, "serve", "https://api.corp", "--port", "8891", "--shadow-rate", "0.5", "--check");
        Assert.Equal(ExitCodes.Usage, rBadShadow.Code);

        var rGoodCheck = RunCli(null, "serve", "https://api.corp", "--port", "8891", "--shadow", "https://canary.corp", "--shadow-rate", "0.25", "--check");
        Assert.Equal(ExitCodes.Ok, rGoodCheck.Code);
        Assert.Contains("shadowing 25%", rGoodCheck.Out);

        var rBadTwin = RunCli(null, "twin", "--openapi", "missing.json", "--diff-out", "out.json");
        Assert.Equal(ExitCodes.Usage, rBadTwin.Code);
    }

    // ---- 4. Digital Twin Upstream Diff (twin --diff) ----

    [Fact]
    public async Task DigitalTwinServer_diff_detects_upstream_drift()
    {
        await using var upstream = MockServer.Start(0, MockTlsMode.Http, scenario: MockScenario.Parse("""
            {
              "routes": [
                { "match": { "method": "GET", "path": "/items" }, "respond": { "status": 200, "contentType": "application/json", "body": "{\"items\":[\"real\"]}" } }
              ]
            }
            """));

        using var engine = new DigitalTwinEngine();
        engine.LoadOpenApiJson("""
            {
              "openapi": "3.0.3",
              "paths": {
                "/items": {
                  "get": {
                    "responses": {
                      "200": {
                        "content": {
                          "application/json": {
                            "schema": { "type": "object", "properties": { "items": { "type": "array", "items": { "type": "string" } } } }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
            """);

        var diffReady = new TaskCompletionSource<ShadowDiffRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var shadowDiff = new TrafficShadowEngine(
            new ShadowOptions(new Uri(upstream.BaseUrl), Rate: 1.0),
            d => diffReady.TrySetResult(d));

        await using var twin = new DigitalTwinServer(engine, port: 0, shadowDiff: shadowDiff);
        twin.Start();

        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        var resp = await http.GetAsync($"{twin.BaseUrl}/items");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var diff = await diffReady.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(200, diff.PrimaryStatus);
        Assert.Equal(200, diff.ShadowStatus);
        Assert.False(diff.Identical);
        Assert.NotEmpty(diff.BodyDiffs);
    }

    // ---- 5. HTTP/2 Outbound Flow Control (> 65,535 B POST) & Concurrent GOAWAY Rollover ----

    [Fact]
    public async Task RawHttp2BenchWorker_respects_peer_send_window_for_large_post_body()
    {
        // Mock h2c server enforces RFC 9113 default 65,535 B send window: rejects if client exceeds
        // window before WINDOW_UPDATE, and grants WINDOW_UPDATE only after receiving bytes!
        const int bodySize = 100_000;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        int totalBodyReceived = 0;
        bool flowViolation = false;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var serverTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
            using var ns = tcp.GetStream();
            byte[] pref = new byte[24];
            if (!await ReadExactAsync(ns, pref, cts.Token)) return;

            // Default SETTINGS (65,535 B initial window size)
            await WriteH2FrameAsync(ns, 0x04, 0x00, 0, Array.Empty<byte>(), cts.Token);

            int peerWindowRemaining = 65_535;
            byte[] hdr = new byte[9];
            while (!cts.Token.IsCancellationRequested)
            {
                if (!await ReadExactAsync(ns, hdr, cts.Token)) break;
                int len = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2];
                byte type = hdr[3];
                byte flags = hdr[4];
                int sid = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(5, 4)) & 0x7FFF_FFFF;
                byte[] payload = len > 0 ? new byte[len] : Array.Empty<byte>();
                if (len > 0 && !await ReadExactAsync(ns, payload, cts.Token)) break;

                if (type == 0x00) // DATA
                {
                    if (len > peerWindowRemaining)
                    {
                        flowViolation = true;
                        break;
                    }
                    peerWindowRemaining -= len;
                    totalBodyReceived += len;
                    if (len > 0)
                    {
                        byte[] wu = new byte[4];
                        BinaryPrimitives.WriteUInt32BigEndian(wu, (uint)len);
                        await WriteH2FrameAsync(ns, 0x08, 0x00, 0, wu, cts.Token);
                        await WriteH2FrameAsync(ns, 0x08, 0x00, sid, wu, cts.Token);
                        peerWindowRemaining += len;
                    }
                    if ((flags & 0x01) != 0)
                    {
                        await WriteH2FrameAsync(ns, 0x01, 0x05, sid, [0x88], cts.Token);
                        break;
                    }
                }
            }
        });

        try
        {
            var req = new ApiRequest
            {
                Method = HttpMethod.Post,
                Url = $"http://127.0.0.1:{port}/upload",
                ContentType = "application/octet-stream",
                BodyBytes = Enumerable.Repeat((byte)0x58, bodySize).ToArray(),
                Timeout = TimeSpan.FromSeconds(10)
            };
            var transport = new TransportOptions { Version = HttpVersionMode.Http2, FollowRedirects = false, Proxy = ProxyMode.None };
            var res = await Bench.RunAsync(req, null, transport,
                new BenchOptions(Count: 1, Concurrency: 1, UseRawEngine: true, StreamsPerConnection: 1),
                null, cts.Token);

            await serverTask;
            Assert.False(flowViolation, "Client exceeded RFC 9113 peer send window before WINDOW_UPDATE.");
            Assert.Equal(bodySize, totalBodyReceived);
            Assert.Equal(1, res.Succeeded);
            Assert.Equal(0, res.Failed);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
        }
    }

    [Fact]
    public async Task RawHttp2BenchWorker_goaway_preserves_in_flight_stream_while_rolling_over_rejected_stream()
    {
        // Conn 1 accepts stream 1 (in flight), sends GOAWAY(lastStream=1), holds stream 1 open while
        // Conn 2 accepts and completes stream 1's sibling, then finishes stream 1 on Conn 1 without
        // Conn 1's exiting reader clobbering Conn 2!
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        int connCount = 0;
        var conn2Served = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var serverTask = Task.Run(async () =>
        {
            var connTasks = new List<Task>();
            while (!cts.Token.IsCancellationRequested && connCount < 2)
            {
                TcpClient tcp;
                try { tcp = await listener.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                int cNum = Interlocked.Increment(ref connCount);
                connTasks.Add(Task.Run(async () =>
                {
                    using (tcp)
                    using (var ns = tcp.GetStream())
                    {
                        byte[] pref = new byte[24];
                        if (!await ReadExactAsync(ns, pref, cts.Token)) return;
                        await WriteH2FrameAsync(ns, 0x04, 0x00, 0, Array.Empty<byte>(), cts.Token);

                        byte[] hdr = new byte[9];
                        bool sentGoAway = false;
                        int heldStreamId = 0;
                        while (!cts.Token.IsCancellationRequested)
                        {
                            if (!await ReadExactAsync(ns, hdr, cts.Token)) break;
                            int len = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2];
                            byte type = hdr[3];
                            int sid = BinaryPrimitives.ReadInt32BigEndian(hdr.AsSpan(5, 4)) & 0x7FFF_FFFF;
                            byte[] payload = len > 0 ? new byte[len] : Array.Empty<byte>();
                            if (len > 0 && !await ReadExactAsync(ns, payload, cts.Token)) break;

                            if (type == 0x01)
                            {
                                if (cNum == 1 && !sentGoAway)
                                {
                                    sentGoAway = true;
                                    heldStreamId = sid;
                                    // Send GOAWAY with lastStreamId = heldStreamId BEFORE replying to heldStreamId!
                                    byte[] goaway = new byte[8];
                                    BinaryPrimitives.WriteInt32BigEndian(goaway.AsSpan(0, 4), heldStreamId);
                                    await WriteH2FrameAsync(ns, 0x07, 0x00, 0, goaway, cts.Token);

                                    // Wait until Conn 2 has completed its rolled-over request, then complete heldStreamId on Conn 1!
                                    await conn2Served.Task.WaitAsync(TimeSpan.FromSeconds(8));
                                    await WriteH2FrameAsync(ns, 0x01, 0x05, heldStreamId, [0x88], cts.Token);
                                    // Half-close gracefully so Windows loopback does not emit TCP RST while client reads the final frame.
                                    try { tcp.Client.Shutdown(SocketShutdown.Send); } catch { }
                                    byte[] drain = new byte[256];
                                    try { while (await ns.ReadAsync(drain, cts.Token) > 0) { } } catch { }
                                    break;
                                }
                                else if (cNum == 2)
                                {
                                    await WriteH2FrameAsync(ns, 0x01, 0x05, sid, [0x88], cts.Token);
                                    conn2Served.TrySetResult();
                                    try { tcp.Client.Shutdown(SocketShutdown.Send); } catch { }
                                    byte[] drain = new byte[256];
                                    try { while (await ns.ReadAsync(drain, cts.Token) > 0) { } } catch { }
                                    break;
                                }
                            }
                        }
                    }
                }, CancellationToken.None));
            }
            await Task.WhenAll(connTasks);
        });

        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/rollover", Timeout = TimeSpan.FromSeconds(8) };
            var transport = new TransportOptions { Version = HttpVersionMode.Http2, FollowRedirects = false, Proxy = ProxyMode.None };
            var res = await Bench.RunAsync(req, null, transport,
                new BenchOptions(Count: 2, Concurrency: 1, UseRawEngine: true, StreamsPerConnection: 2),
                null, cts.Token);

            await serverTask.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(2, res.Sent);
            Assert.True(res.Succeeded == 2, $"Sent={res.Sent} Succeeded={res.Succeeded} Errors={string.Join(",", res.ErrorCounts.Select(kv => $"{kv.Key}:{kv.Value}"))}");
            Assert.Equal(0, res.Failed);
            Assert.Equal(2, connCount);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
        }
    }

    // ---- 6. SSRF Authority Guard, Secret Redaction, Backpressure, Retry & HEAD/204 Shadowing ----

    [Fact]
    public void TrafficShadowEngine_ResolveShadowUri_blocks_ssrf_and_preserves_base_path()
    {
        var baseWithPrefix = new Uri("https://canary.corp:8443/v2");
        Assert.Equal("https://canary.corp:8443/v2/orders?limit=5",
            TrafficShadowEngine.ResolveShadowUri(baseWithPrefix, "/orders?limit=5")?.AbsoluteUri);
        Assert.Equal("https://canary.corp:8443/v2/",
            TrafficShadowEngine.ResolveShadowUri(baseWithPrefix, "/")?.AbsoluteUri);

        // Off-host / protocol-relative / absolute-form / backslash escapes must be refused
        Assert.Null(TrafficShadowEngine.ResolveShadowUri(baseWithPrefix, "//evil.example/exfil"));
        Assert.Null(TrafficShadowEngine.ResolveShadowUri(baseWithPrefix, "\\\\evil.example\\exfil"));
        Assert.Null(TrafficShadowEngine.ResolveShadowUri(baseWithPrefix, "https://evil.example/exfil"));
        Assert.Null(TrafficShadowEngine.ResolveShadowUri(baseWithPrefix, "http://canary.corp:8443/orders"));
    }

    [Fact]
    public async Task TrafficShadowEngine_redacts_body_secrets_location_queries_counts_drops_and_blocks_offhost()
    {
        // 1. Backpressure drop accounting: Capacity=1 with a slow/blocked upstream must increment DroppedCount!
        using var slowTcp = new TcpListener(IPAddress.Loopback, 0);
        slowTcp.Start();
        int slowPort = ((IPEndPoint)slowTcp.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var holdAccepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var slowAccept = Task.Run(async () =>
        {
            try
            {
                using var tcp = await slowTcp.AcceptTcpClientAsync(cts.Token);
                await holdAccepted.Task.WaitAsync(cts.Token);
            }
            catch { }
        });

        await using (var saturated = new TrafficShadowEngine(new ShadowOptions(
            new Uri($"http://127.0.0.1:{slowPort}"), QueueCapacity: 1, MaxWorkers: 1, Timeout: TimeSpan.FromMilliseconds(300))))
        {
            var snap = new ResponseSnapshot(200, Array.Empty<KeyValuePair<string, string>>(), Array.Empty<byte>(), "application/json");
            var job = new ShadowJob("GET", "/slow", Array.Empty<KeyValuePair<string, string>>(), null, Array.Empty<byte>(), snap, 1.0);
            for (int i = 0; i < 10; i++) saturated.TryEnqueue(job);
            Assert.True(saturated.DroppedCount > 0, $"Expected DroppedCount > 0 under queue capacity 1, got {saturated.DroppedCount}");
        }
        holdAccepted.TrySetResult();
        slowTcp.Stop();
        await slowAccept;

        // 2. Body secret redaction, BodyDiff secret redaction, Location query secret redaction, and SSRF refusal
        await using var canary = MockServer.Start(0, MockTlsMode.Http, scenario: MockScenario.Parse("""
            {
              "routes": [
                {
                  "match": { "method": "POST", "path": "/v2/login" },
                  "respond": {
                    "status": 200,
                    "headers": {
                      "Content-Type": "application/json",
                      "Location": "https://canary.corp/cb?code=CANARY_OAUTH_SECRET"
                    },
                    "body": "{\"access_token\":\"CANARY_JWT_SECRET\",\"ok\":true}"
                  }
                }
              ]
            }
            """));

        string tmp = Path.Combine(Path.GetTempPath(), "certapi-p6-redact-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmp);
        string diffFile = Path.Combine(tmp, "diff.json");
        string suiteFile = Path.Combine(tmp, "suite.json");
        try
        {
            var twoDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int seen = 0;
            await using var engine = new TrafficShadowEngine(
                new ShadowOptions(
                    ShadowBaseUri: new Uri(canary.BaseUrl + "/v2"),
                    DiffOutputPath: diffFile,
                    ExportSuitePath: suiteFile,
                    IncludeSecrets: false),
                _ => { if (Interlocked.Increment(ref seen) >= 2) twoDone.TrySetResult(); });

            // Job A: POST with password in JSON body + differing access_token & Location ?code= in response
            var primarySnap = new ResponseSnapshot(
                200,
                new List<KeyValuePair<string, string>>
                {
                    new("Content-Type", "application/json"),
                    new("Location", "https://primary.corp/cb?code=PRIMARY_OAUTH_SECRET")
                },
                Encoding.UTF8.GetBytes("{\"access_token\":\"PRIMARY_JWT_SECRET\",\"ok\":true}"),
                "application/json");
            byte[] loginReqBody = Encoding.UTF8.GetBytes("{\"user\":\"alice\",\"password\":\"SUPER_SECRET_PW\",\"client_secret\":\"CLI_SECRET_99\"}");
            Assert.True(engine.TryEnqueue(new ShadowJob(
                "POST", "/login",
                new List<KeyValuePair<string, string>> { new("Referer", "https://app.corp/?token=REF_SECRET") },
                "application/json", loginReqBody, primarySnap, 5.0)));

            // Job B: Off-host SSRF attempt (must be refused without dialing)
            Assert.True(engine.TryEnqueue(new ShadowJob(
                "GET", "//evil.example/exfil",
                Array.Empty<KeyValuePair<string, string>>(), null, Array.Empty<byte>(), primarySnap, 1.0)));

            await twoDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await engine.FlushAndWriteOutputsAsync(TimeSpan.FromSeconds(5));

            Assert.Equal(1, engine.ErrorCount);
            Assert.Equal(1, engine.DriftedCount);

            string diffJson = File.ReadAllText(diffFile);
            Assert.DoesNotContain("PRIMARY_JWT_SECRET", diffJson);
            Assert.DoesNotContain("CANARY_JWT_SECRET", diffJson);
            Assert.DoesNotContain("PRIMARY_OAUTH_SECRET", diffJson);
            Assert.DoesNotContain("CANARY_OAUTH_SECRET", diffJson);
            Assert.Contains("Refused off-host", diffJson);

            string suiteJson = File.ReadAllText(suiteFile);
            Assert.DoesNotContain("SUPER_SECRET_PW", suiteJson);
            Assert.DoesNotContain("CLI_SECRET_99", suiteJson);
            Assert.DoesNotContain("REF_SECRET", suiteJson);
            Assert.Contains("alice", suiteJson);
        }
        finally
        {
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
        }
    }

    [Fact]
    public async Task MtlsGateway_shadow_preserves_retry_for_seekable_post_and_shadows_head_204()
    {
        // Primary fails once with 503 then succeeds with 200 on POST, and returns 204 on DELETE.
        int primaryPostHits = 0;
        using var primaryTcp = new TcpListener(IPAddress.Loopback, 0);
        primaryTcp.Start();
        int primaryPort = ((IPEndPoint)primaryTcp.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var primaryLoop = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                TcpClient tcp;
                try { tcp = await primaryTcp.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    using (var ns = tcp.GetStream())
                    {
                        byte[] buf = new byte[4096];
                        int n = await ns.ReadAsync(buf, cts.Token);
                        if (n <= 0) return;
                        string req = Encoding.ASCII.GetString(buf, 0, n);
                        string resp;
                        if (req.StartsWith("POST ", StringComparison.Ordinal))
                        {
                            int hit = Interlocked.Increment(ref primaryPostHits);
                            resp = hit == 1
                                ? "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                : "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                        }
                        else
                        {
                            resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                        }
                        await ns.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                        await ns.FlushAsync(cts.Token);
                    }
                }, CancellationToken.None);
            }
        });

        await using var canary = MockServer.Start(0, MockTlsMode.Http, scenario: MockScenario.Parse("""
            {
              "routes": [
                { "match": { "method": "POST", "path": "/submit" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true}" } },
                { "match": { "method": "DELETE", "path": "/item" }, "respond": { "status": 204, "body": "" } }
              ]
            }
            """));

        try
        {
            var twoShadowDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int shadowDone = 0;
            await using var shadow = new TrafficShadowEngine(
                new ShadowOptions(new Uri(canary.BaseUrl), Rate: 1.0),
                _ => { if (Interlocked.Increment(ref shadowDone) >= 2) twoShadowDone.TrySetResult(); });

            using var gw = new MtlsGateway(
                new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{primaryPort}")) }),
                null, true, TimeSpan.FromSeconds(10),
                new TransportOptions { Proxy = ProxyMode.None, Retries = 2, RetryDelay = TimeSpan.FromMilliseconds(20), RetryUnsafeMethods = true })
            {
                ShadowEngine = shadow
            };

            // 1. Seekable POST body must survive retry #1 (503) -> #2 (200) AND be shadowed cleanly!
            using var postBody = new MemoryStream(Encoding.UTF8.GetBytes("{\"id\":42}"));
            var postResp = await gw.ForwardAsync(new GatewayRequest(
                "POST", "/submit",
                new List<KeyValuePair<string, string>> { new("Content-Type", "application/json") },
                postBody, "application/json") { ContentLength = postBody.Length }, cts.Token);
            using (postResp.Lifetime)
            {
                Assert.Equal(200, postResp.StatusCode);
                Assert.Equal(2, postResp.Attempts);
                using var sr = new StreamReader(postResp.Body);
                _ = await sr.ReadToEndAsync(cts.Token);
            }

            // 2. Bodyless 204 response must be shadowed even if caller never reads resp.Body!
            var delResp = await gw.ForwardAsync(new GatewayRequest(
                "DELETE", "/item", Array.Empty<KeyValuePair<string, string>>(), null, null) { ContentLength = 0 }, cts.Token);
            using (delResp.Lifetime)
            {
                Assert.Equal(204, delResp.StatusCode);
            }

            await twoShadowDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(2, shadow.CompletedCount);
            Assert.True(shadow.DriftedCount == 0, shadow.ExportDiffReportJson());
        }
        finally
        {
            cts.Cancel();
            primaryTcp.Stop();
            await primaryLoop;
        }
    }

    [Fact]
    public async Task Additional_cli_contradictions_and_quic_unreachable_probe_are_handled_cleanly()
    {
        // serve --shadow --replay contradiction
        var rReplayShadow = RunCli(null, "serve", "https://api.corp", "--replay", "a.har", "--shadow", "https://canary.corp");
        Assert.Equal(ExitCodes.Usage, rReplayShadow.Code);
        Assert.Contains("mutually exclusive", rReplayShadow.Err);

        // bench --streams with --pool or too small -n
        var rPoolStreams = RunCli(null, "bench", "https://127.0.0.1:443", "--streams", "4", "--pool");
        Assert.Equal(ExitCodes.Usage, rPoolStreams.Code);
        var rSmallCount = RunCli(null, "bench", "https://127.0.0.1:443", "--streams", "4", "-n", "2");
        Assert.Equal(ExitCodes.Usage, rSmallCount.Code);

        // tls / doctor --http3 contradictions (--ja4, --resolve, --pac)
        var rTlsJa4 = RunCli(null, "tls", "localhost:443", "--http3", "--ja4");
        Assert.Equal(ExitCodes.Usage, rTlsJa4.Code);
        var rDocJa4 = RunCli(null, "doctor", "https://localhost:443", "--http3", "--ja4");
        Assert.Equal(ExitCodes.Usage, rDocJa4.Code);
        var rDocResolve = RunCli(null, "doctor", "https://localhost:443", "--http3", "--resolve", "localhost:443:127.0.0.1");
        Assert.Equal(ExitCodes.Usage, rDocResolve.Code);

        // Direct ProbeQuicAsync timeout/failure against closed loopback UDP port returns structured error
        var q = await TlsProbe.ProbeQuicAsync(
            "127.0.0.1", 1, "localhost", null, new[] { "h3" },
            new TransportOptions { Version = HttpVersionMode.Http3, Proxy = ProxyMode.None },
            TimeSpan.FromMilliseconds(400), CancellationToken.None);
        Assert.False(q.Connected);
        Assert.False(string.IsNullOrWhiteSpace(q.Error));
    }

    private static async Task WriteH2FrameAsync(Stream s, byte type, byte flags, int streamId, byte[] payload, CancellationToken ct)
    {
        byte[] hdr = new byte[9];
        hdr[0] = (byte)((payload.Length >> 16) & 0xFF);
        hdr[1] = (byte)((payload.Length >> 8) & 0xFF);
        hdr[2] = (byte)(payload.Length & 0xFF);
        hdr[3] = type;
        hdr[4] = flags;
        BinaryPrimitives.WriteInt32BigEndian(hdr.AsSpan(5, 4), streamId & 0x7FFF_FFFF);
        await s.WriteAsync(hdr, ct);
        if (payload.Length > 0) await s.WriteAsync(payload, ct);
        await s.FlushAsync(ct);
    }

    private static async Task<bool> ReadExactAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int pos = 0;
        while (pos < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(pos), ct);
            if (n == 0) return false;
            pos += n;
        }
        return true;
    }
}
