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
