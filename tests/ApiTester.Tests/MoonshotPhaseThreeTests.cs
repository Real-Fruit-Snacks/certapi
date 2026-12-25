using System.Formats.Asn1;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Tui;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>End-to-end and unit tests for Phase 3 power tools: HTTP/2 + gRPC trailer-preserving
/// gateway, local PKI lab (Root/Intermediate/Leaf/CRL/OCSP/ACME/EST), security auditor + SARIF
/// 2.1.0, VT100 TUI workbench, continuous posture guard + Prometheus metrics, and stateful
/// OpenAPI/HAR digital twin.</summary>
public class MoonshotPhaseThreeTests
{
    private static (int Code, string Out, string Err, string Body) RunCli(CliServices? services, params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        using var body = new MemoryStream();
        int code = CliApp.Run(args, stdout, stderr, body, services);
        return (code, stdout.ToString(), stderr.ToString(), Encoding.UTF8.GetString(body.ToArray()));
    }

    // ---- #9: HTTP/2 + gRPC-Capable Gateway ----

    [Fact]
    public async Task Http2GatewayServer_forwards_h2_tls_with_mtls_and_preserves_http11_and_token()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("H2GwCA");
        using var upstreamCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var clientCert = SelfSignedCertificateFactory.CreateSignedCertificate("H2GwClient", ca, false, true);
        using var gwCert = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("localhost", new[] { "localhost" }, new[] { IPAddress.Loopback });
        await using var upstream = await LoopbackMtlsServer.StartAsync(upstreamCert, clientCert.Thumbprint!);

        var routes = new GatewayRoutes(new[] { new GatewayRoute("/api", new Uri(upstream.BaseUrl)) });
        using var gateway = new MtlsGateway(routes, clientCert, ignoreServerCertificateErrors: true, timeout: TimeSpan.FromSeconds(15));
        await using var h2Server = new Http2GatewayServer(gateway, port: 0, serverCertificate: gwCert, requiredToken: "secret-gateway-token-123");
        h2Server.Start();

        using var handler = new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true }
        };
        using var http = new HttpClient(handler);

        // 1. HTTP/2 over TLS without token -> 401
        using var unauthReq = new HttpRequestMessage(HttpMethod.Get, $"{h2Server.BaseUrl}/api/hello")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        using var unauthResp = await http.SendAsync(unauthReq);
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

        // 2. HTTP/2 over TLS with token -> 200 through mTLS upstream
        using var okReq = new HttpRequestMessage(HttpMethod.Get, $"{h2Server.BaseUrl}/api/hello")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        okReq.Headers.Add("X-Certapi-Token", "secret-gateway-token-123");
        using var okResp = await http.SendAsync(okReq);
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        Assert.Equal(HttpVersion.Version20, okResp.Version);
        Assert.True(h2Server.Http2Requests >= 1);

        // 3. HTTP/1.1 fallback on the same TLS port also succeeds.
        using var h11Req = new HttpRequestMessage(HttpMethod.Get, $"{h2Server.BaseUrl}/api/h11")
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        h11Req.Headers.Add("X-Certapi-Token", "secret-gateway-token-123");
        using var h11Resp = await http.SendAsync(h11Req);
        Assert.Equal(HttpStatusCode.OK, h11Resp.StatusCode);
    }

    [Fact]
    public async Task Http2GatewayServer_preserves_grpc_trailers_over_h2c()
    {
        // Minimal local h2c upstream that replies with HEADERS + DATA + trailing HEADERS (grpc-status/grpc-message).
        using var upstreamListener = new TcpListener(IPAddress.Loopback, 0);
        upstreamListener.Start();
        int upPort = ((IPEndPoint)upstreamListener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var upTask = Task.Run(async () =>
        {
            try
            {
                using var tcp = await upstreamListener.AcceptTcpClientAsync(cts.Token);
                using var s = tcp.GetStream();
                byte[] preface = new byte[24];
                await ReadFullAsync(s, preface, cts.Token);

                // Send empty server SETTINGS
                await WriteH2FrameAsync(s, 0x04, 0x00, 0, Array.Empty<byte>(), cts.Token);

                byte[] hdr = new byte[9];
                int reqStreamId = 0;
                while (!cts.IsCancellationRequested)
                {
                    if (!await ReadFullAsync(s, hdr, cts.Token)) break;
                    int len = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2];
                    byte type = hdr[3];
                    byte flags = hdr[4];
                    int sid = ((hdr[5] & 0x7F) << 24) | (hdr[6] << 16) | (hdr[7] << 8) | hdr[8];
                    byte[] payload = len == 0 ? Array.Empty<byte>() : new byte[len];
                    if (len > 0 && !await ReadFullAsync(s, payload, cts.Token)) break;

                    if (type == 0x04 && (flags & 0x01) == 0)
                        await WriteH2FrameAsync(s, 0x04, 0x01, 0, Array.Empty<byte>(), cts.Token);
                    else if (type == 0x01)
                    {
                        reqStreamId = sid;
                        if ((flags & 0x01) != 0) break;
                    }
                    else if (type == 0x00 && (flags & 0x01) != 0)
                    {
                        reqStreamId = sid;
                        break;
                    }
                }

                if (reqStreamId > 0)
                {
                    byte[] respHdrs = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
                    {
                        new(":status", "200"),
                        new("content-type", "application/grpc")
                    });
                    byte[] grpcFrame = new byte[] { 0, 0, 0, 0, 2, (byte)'o', (byte)'k' };
                    byte[] trailers = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
                    {
                        new("grpc-status", "0"),
                        new("grpc-message", "all-good")
                    });
                    await WriteH2FrameAsync(s, 0x01, 0x04, reqStreamId, respHdrs, cts.Token);
                    await WriteH2FrameAsync(s, 0x00, 0x00, reqStreamId, grpcFrame, cts.Token);
                    await WriteH2FrameAsync(s, 0x01, 0x05, reqStreamId, trailers, cts.Token);
                    await Task.Delay(300, cts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        try
        {
            var routes = new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{upPort}")) });
            var tr = new TransportOptions { Version = HttpVersionMode.Http2 };
            using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(15), transport: tr);
            await using var h2Server = new Http2GatewayServer(gateway, port: 0, serverCertificate: null);
            h2Server.Start();

            using var http = new HttpClient();
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{h2Server.BaseUrl}/demo.Echo/Ping")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ByteArrayContent(new byte[] { 0, 0, 0, 0, 1, 0x2A })
            };
            req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/grpc");

            using var resp = await http.SendAsync(req);
            byte[] respBytes = await resp.Content.ReadAsByteArrayAsync();
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Equal(7, respBytes.Length);
            Assert.True(resp.TrailingHeaders.TryGetValues("grpc-status", out var statusVals));
            Assert.Equal("0", statusVals.Single());
            Assert.True(resp.TrailingHeaders.TryGetValues("grpc-message", out var msgVals));
            Assert.Equal("all-good", msgVals.Single());
            Assert.Equal(1, h2Server.GrpcRequests);
        }
        finally
        {
            cts.Cancel();
            upstreamListener.Stop();
            await upTask;
        }
    }

    // ---- #10: Local Enterprise PKI Lab ----

    [Fact]
    public async Task LocalPki_init_issue_crl_ocsp_revoke_and_http_lab_work_end_to_end()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-pki-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var rInit = RunCli(null, "pki", "init", "--dir", dir, "--url", "http://127.0.0.1:8890", "--json");
            Assert.Equal(ExitCodes.Ok, rInit.Code);
            Assert.True(File.Exists(Path.Combine(dir, "root.pem")));
            Assert.True(File.Exists(Path.Combine(dir, "intermediate.pfx")));
            Assert.True(File.Exists(Path.Combine(dir, "crl.pem")));

            var rIssue = RunCli(null, "pki", "issue", "--dir", dir, "--cn", "api.local", "--san", "localhost,api.local", "--ip", "127.0.0.1", "--client-auth", "--json");
            Assert.Equal(ExitCodes.Ok, rIssue.Code);
            using var issuedDoc = JsonDocument.Parse(rIssue.Out);
            string serial = issuedDoc.RootElement.GetProperty("serialHex").GetString()!;
            string pemPath = issuedDoc.RootElement.GetProperty("pemPath").GetString()!;
            Assert.True(File.Exists(pemPath));

            await using var pkiServer = new LocalPkiServer(dir, port: 0);
            pkiServer.Start();
            using var http = new HttpClient();

            // Check CA, CRL, ACME directory, nonce, EST cacerts, health.
            Assert.Contains("BEGIN CERTIFICATE", await http.GetStringAsync($"{pkiServer.BaseUrl}/ca.pem"));
            Assert.Contains("BEGIN X509 CRL", await http.GetStringAsync($"{pkiServer.BaseUrl}/crl.pem"));
            Assert.Contains("newNonce", await http.GetStringAsync($"{pkiServer.BaseUrl}/directory"));
            using var nonceResp = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"{pkiServer.BaseUrl}/acme/new-nonce"));
            Assert.True(nonceResp.Headers.Contains("Replay-Nonce"));
            Assert.Contains("no-store", nonceResp.Headers.CacheControl?.ToString() ?? "", StringComparison.OrdinalIgnoreCase);
            using var estResp = await http.GetAsync($"{pkiServer.BaseUrl}/.well-known/est/cacerts");
            Assert.Equal(HttpStatusCode.OK, estResp.StatusCode);
            Assert.Contains("pkcs7-mime", estResp.Content.Headers.ContentType?.MediaType ?? "", StringComparison.OrdinalIgnoreCase);
            string estB64 = (await estResp.Content.ReadAsStringAsync()).Trim();
            Assert.DoesNotContain("BEGIN CERTIFICATE", estB64);
            Assert.True(Convert.FromBase64String(estB64).Length > 64);

            // OCSP check before revocation -> good ([0] tag in SingleResponse)
            using var leafCert = X509CertificateLoader.LoadCertificateFromFile(pemPath);
            using var intCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "intermediate.pem"));
            byte[] ocspReq = LocalPki.BuildOcspRequest(leafCert, intCert);

            using var goodHttp = await http.PostAsync($"{pkiServer.BaseUrl}/ocsp", new ByteArrayContent(ocspReq));
            Assert.Equal(HttpStatusCode.OK, goodHttp.StatusCode);
            Assert.Equal(0, ReadOcspCertStatusTag(await goodHttp.Content.ReadAsByteArrayAsync())); // 0 = good

            // One answer for each certificate that is asked about, in the order of the request.
            byte[] both = OcspRequestAbout(LocalPki.BuildOcspRequest(intCert, intCert), ocspReq);
            using var bothHttp = await http.PostAsync($"{pkiServer.BaseUrl}/ocsp", new ByteArrayContent(both));
            Assert.Equal([2, 0], ReadOcspCertStatusTags(await bothHttp.Content.ReadAsByteArrayAsync())); // 2 = unknown

            // Revoke via CLI -> OCSP immediately switches to revoked ([1] tag) & CRL includes serial
            var rRevoke = RunCli(null, "pki", "revoke", serial, "--dir", dir, "--reason", "key-compromise", "--json");
            Assert.Equal(ExitCodes.Ok, rRevoke.Code);

            using var revHttp = await http.PostAsync($"{pkiServer.BaseUrl}/ocsp", new ByteArrayContent(ocspReq));
            Assert.Equal(HttpStatusCode.OK, revHttp.StatusCode);
            Assert.Equal(1, ReadOcspCertStatusTag(await revHttp.Content.ReadAsByteArrayAsync())); // 1 = revoked

            var rList = RunCli(null, "pki", "list", "--dir", dir);
            Assert.Equal(ExitCodes.Ok, rList.Code);
            Assert.Contains("REVOKED", rList.Out);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    // ---- #11: Security Auditor + SARIF 2.1.0 ----

    [Fact]
    public async Task SecurityAudit_detects_cors_jwt_bola_trace_and_writes_sarif_210()
    {
        using var listener = new HttpListener();
        int port = FreePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serveTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await listener.GetContextAsync().WaitAsync(cts.Token);
                    if (ctx.Request.Headers["Origin"] is { } origin)
                    {
                        ctx.Response.Headers["Access-Control-Allow-Origin"] = origin;
                        ctx.Response.Headers["Access-Control-Allow-Credentials"] = "true";
                    }
                    byte[] body = Encoding.UTF8.GetBytes("{\"account\":\"secret-owner-data\"}");
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = body.Length;
                    await ctx.Response.OutputStream.WriteAsync(body, cts.Token);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        string sarifPath = Path.Combine(Path.GetTempPath(), "certapi-audit-" + Guid.NewGuid().ToString("N")[..8] + ".sarif");
        try
        {
            string fakeJwtA = Convert.ToBase64String("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"u8).TrimEnd('=') + "." +
                              Convert.ToBase64String("{\"sub\":\"alice\"}"u8).TrimEnd('=') + ".sigA";
            string fakeJwtB = Convert.ToBase64String("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"u8).TrimEnd('=') + "." +
                              Convert.ToBase64String("{\"sub\":\"bob\"}"u8).TrimEnd('=') + ".sigB";

            var services = new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json") };
            var res = RunCli(services, "audit", $"http://127.0.0.1:{port}/account",
                "--origin", "https://evil.example",
                "--token", fakeJwtA,
                "--probe-jwt",
                "--swap-token", fakeJwtB,
                "--sarif", sarifPath,
                "--fail-on", "high",
                "--json");

            Assert.Equal(ExitCodes.Failure, res.Code);
            using var reportDoc = JsonDocument.Parse(res.Out);
            var ruleIds = reportDoc.RootElement.GetProperty("findings").EnumerateArray()
                .Select(f => f.GetProperty("ruleId").GetString()).ToHashSet();
            Assert.Contains("CERTAPI-TLS-001", ruleIds);
            Assert.Contains("CERTAPI-HTTP-001", ruleIds);
            Assert.Contains("CERTAPI-CORS-002", ruleIds);
            Assert.Contains("CERTAPI-JWT-002", ruleIds);
            Assert.Contains("CERTAPI-JWT-004", ruleIds);
            Assert.Contains("CERTAPI-AUTHZ-001", ruleIds);

            Assert.True(File.Exists(sarifPath));
            using var sarifDoc = JsonDocument.Parse(await File.ReadAllTextAsync(sarifPath));
            Assert.Equal("2.1.0", sarifDoc.RootElement.GetProperty("version").GetString());
            Assert.True(sarifDoc.RootElement.GetProperty("runs")[0].GetProperty("results").GetArrayLength() >= 6);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serveTask;
            if (File.Exists(sarifPath)) File.Delete(sarifPath);
        }
    }

    // ---- #12: Terminal Workbench (TUI) ----

    [Fact]
    public void TuiBuffer_and_workbench_diff_render_pick_switch_tabs_and_cli_once_snapshot()
    {
        var buf = new TuiBuffer(90, 24);
        var wb = new TuiWorkbench { Url = "https://api.example.com/v1/health" };
        wb.PickerItems.Add(("cert", "CN=Prod Client", "AABBCCDD"));
        wb.PickerItems.Add(("req", "Get Orders", "https://api.example.com/v1/orders"));

        wb.Render(buf);
        string firstAnsi = buf.FlushDiff();
        Assert.Contains("CERTAPI TUI WORKBENCH", firstAnsi);
        string secondAnsi = buf.FlushDiff(); // unchanged frame emits only Reset
        Assert.True(secondAnsi.Length < 16);

        // Open Ctrl+K picker, filter "Orders", press Enter -> loads URL.
        Assert.False(wb.HandleKey(new ConsoleKeyInfo('\0', ConsoleKey.K, false, false, true), out _));
        Assert.True(wb.PickerOpen);
        foreach (char c in "Orders")
            wb.HandleKey(new ConsoleKeyInfo(c, ConsoleKey.A, false, false, false), out _);
        wb.HandleKey(new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false), out _);
        Assert.False(wb.PickerOpen);
        Assert.Equal("https://api.example.com/v1/orders", wb.Url);

        // Attach response, switch tabs, and verify plain rendering.
        wb.SetResponse(new ApiResponse
        {
            StatusCode = 200,
            ReasonPhrase = "OK",
            Body = Encoding.UTF8.GetBytes("{\"items\":[1,2,3]}"),
            ContentType = "application/json",
            Headers = new[] { new KeyValuePair<string, string>("X-Trace", "abc") }
        });
        wb.HandleKey(new ConsoleKeyInfo('3', ConsoleKey.D3, false, false, false), out _);
        wb.Render(buf);
        Assert.Contains("X-Trace: abc", buf.RenderPlainText());

        // CLI `tui --once` renders cleanly without TTY.
        var services = new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json") };
        var cli = RunCli(services, "tui", "https://api.example.com/ping", "--once");
        Assert.Equal(ExitCodes.Ok, cli.Code);
        Assert.Contains("CERTAPI TUI WORKBENCH", cli.Out);
        Assert.Contains("https://api.example.com/ping", cli.Out);
    }

    // ---- #13: Posture Guard + Prometheus Metrics + Webhook ----

    [Fact]
    public async Task PostureGuard_probes_targets_serves_prometheus_metrics_and_fires_webhook_on_failure()
    {
        await using var okMock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        int webhookHits = 0;
        await using var webhookMock = MockServer.Start(port: 0, tls: MockTlsMode.Http, onRequest: _ => Interlocked.Increment(ref webhookHits));

        var targets = new List<GuardTargetConfig>
        {
            new() { Name = "ok-api", Url = okMock.BaseUrl + "/health", ExpectedStatus = 200, MaxLatencyMs = 5000 },
            new() { Name = "down-api", Url = "http://127.0.0.1:1/unreachable", ExpectedStatus = 200, MaxLatencyMs = 5000 }
        };

        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, targets, webhookUrl: webhookMock.BaseUrl + "/alert");
        guard.StartMetricsServer(port: 0);

        var summary = await guard.ProbeOnceAsync();
        Assert.False(summary.AllHealthy);
        Assert.True(summary.Targets[0].Healthy);
        Assert.False(summary.Targets[1].Healthy);
        Assert.Equal(1, webhookHits);

        using var http = new HttpClient();
        string prom = await http.GetStringAsync($"http://127.0.0.1:{guard.MetricsPort}/metrics");
        Assert.Contains("certapi_guard_up{target=\"ok-api\"", prom);
        Assert.Contains("quantile=\"0.99\"", prom);

        using var healthResp = await http.GetAsync($"http://127.0.0.1:{guard.MetricsPort}/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, healthResp.StatusCode);

        // CLI `guard --once --prometheus` against healthy mock returns 0.
        var services = new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json") };
        var cli = RunCli(services, "guard", okMock.BaseUrl + "/health", "--once", "--prometheus");
        Assert.Equal(ExitCodes.Ok, cli.Code);
        Assert.Contains("certapi_guard_up", cli.Out);
    }

    // ---- #14: Stateful Offline Digital Twin ----

    [Fact]
    public async Task DigitalTwin_supports_stateful_crud_schema_synthesis_har_replay_and_chaos()
    {
        const string openApi = """
        {
          "openapi": "3.0.3",
          "components": {
            "schemas": {
              "Profile": {
                "type": "object",
                "properties": {
                  "id": { "type": "string", "format": "uuid" },
                  "email": { "type": "string", "format": "email" },
                  "age": { "type": "integer" }
                }
              }
            }
          },
          "paths": {
            "/orders": {
              "get": { "responses": { "200": { "description": "ok" } } },
              "post": { "responses": { "201": { "description": "created" } } }
            },
            "/orders/{id}": {
              "get": { "responses": { "200": { "description": "ok" } } },
              "patch": { "responses": { "200": { "description": "ok" } } },
              "delete": { "responses": { "204": { "description": "deleted" } } }
            },
            "/me": {
              "get": {
                "responses": {
                  "200": {
                    "description": "ok",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Profile" } } }
                  }
                }
              }
            }
          }
        }
        """;

        const string har = """
        {
          "log": {
            "entries": [
              {
                "time": 5,
                "request": { "method": "GET", "url": "https://prod.corp/legacy/status" },
                "response": { "status": 200, "content": { "mimeType": "application/json", "text": "{\"source\":\"har\"}" } }
              }
            ]
          }
        }
        """;

        using var engine = new DigitalTwinEngine();
        engine.LoadOpenApiJson(openApi);
        engine.LoadHarJson(har);
        await using var server = new DigitalTwinServer(engine, port: 0);
        server.Start();

        using var http = new HttpClient();

        // 1. Stateful CRUD on /orders + /orders/{id}
        var postResp = await http.PostAsync($"{server.BaseUrl}/orders",
            new StringContent("{\"item\":\"widget\",\"qty\":3}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Created, postResp.StatusCode);
        using var created = JsonDocument.Parse(await postResp.Content.ReadAsStringAsync());
        string id = created.RootElement.GetProperty("id").GetRawText();

        string listJson = await http.GetStringAsync($"{server.BaseUrl}/orders");
        Assert.Contains("widget", listJson);

        var patchResp = await http.PatchAsync($"{server.BaseUrl}/orders/{id}",
            new StringContent("{\"qty\":7}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, patchResp.StatusCode);
        string patched = await patchResp.Content.ReadAsStringAsync();
        Assert.Contains("\"qty\":7", patched);
        Assert.Contains("widget", patched);

        var delResp = await http.DeleteAsync($"{server.BaseUrl}/orders/{id}");
        Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);
        var afterDel = await http.GetAsync($"{server.BaseUrl}/orders/{id}");
        Assert.Equal(HttpStatusCode.NotFound, afterDel.StatusCode);

        // 2. Schema-aware synthesis via $ref
        string meJson = await http.GetStringAsync($"{server.BaseUrl}/me");
        Assert.Contains("user@example.com", meJson);
        Assert.Contains("42", meJson);

        // 3. HAR replay
        string harJson = await http.GetStringAsync($"{server.BaseUrl}/legacy/status");
        Assert.Contains("\"source\":\"har\"", harJson);

        // 4. Deterministic chaos fault injection
        using var chaosEngine = new DigitalTwinEngine(new TwinOptions(ChaosRate: 1.0, ChaosStatus: 503, Seed: 7));
        chaosEngine.LoadOpenApiJson(openApi);
        var fault = chaosEngine.Handle("GET", "/me", ReadOnlySpan<byte>.Empty);
        Assert.Equal(503, fault.StatusCode);

        // 5. CLI `twin --check`
        string specFile = Path.Combine(Path.GetTempPath(), "certapi-twin-" + Guid.NewGuid().ToString("N")[..8] + ".json");
        await File.WriteAllTextAsync(specFile, openApi);
        try
        {
            var cli = RunCli(null, "twin", "--openapi", specFile, "--check");
            Assert.Equal(ExitCodes.Ok, cli.Code);
            Assert.Contains("stateful collection(s)", cli.Out);
        }
        finally { File.Delete(specFile); }
    }

    // ---- Phase 3 Hardening & Adversarial Regression Tests ----

    [Fact]
    public async Task Http2GatewayServer_handles_large_body_flow_control_large_headers_and_rejects_rebinding_and_bad_h11()
    {
        // Upstream HTTP/1.1 server returning a 200 KiB body (exceeds default 65535 H2 flow window)
        // and >18 KiB of response headers (exceeds 16384 MAX_FRAME_SIZE -> triggers CONTINUATION).
        using var upListener = new HttpListener();
        int upPort = FreePort();
        upListener.Prefixes.Add($"http://127.0.0.1:{upPort}/");
        upListener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        byte[] bigBody = new byte[200 * 1024];
        for (int i = 0; i < bigBody.Length; i++) bigBody[i] = (byte)('A' + (i % 26));

        var upTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await upListener.GetContextAsync().WaitAsync(cts.Token);
                    if (ctx.Request.RawUrl == "/big-headers")
                    {
                        for (int h = 0; h < 20; h++)
                            ctx.Response.Headers.Add($"X-Pad-{h:D2}", new string('z', 1024));
                        byte[] small = "hdrs-ok"u8.ToArray();
                        ctx.Response.ContentLength64 = small.Length;
                        await ctx.Response.OutputStream.WriteAsync(small, cts.Token);
                    }
                    else
                    {
                        ctx.Response.ContentLength64 = bigBody.Length;
                        await ctx.Response.OutputStream.WriteAsync(bigBody, cts.Token);
                    }
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        try
        {
            var routes = new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{upPort}")) });
            using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(15));
            await using var h2Server = new Http2GatewayServer(gateway, port: 0, serverCertificate: null);
            h2Server.Start();

            using var http = new HttpClient();

            // 1. 200 KiB body over h2c exercises RFC 9113 outbound flow control + WINDOW_UPDATE.
            using var bigReq = new HttpRequestMessage(HttpMethod.Get, $"{h2Server.BaseUrl}/big-body")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact
            };
            using var bigResp = await http.SendAsync(bigReq);
            Assert.Equal(HttpStatusCode.OK, bigResp.StatusCode);
            byte[] got = await bigResp.Content.ReadAsByteArrayAsync();
            Assert.Equal(bigBody, got);

            // 2. >18 KiB response headers exercises HEADERS + CONTINUATION framing.
            using var hdrReq = new HttpRequestMessage(HttpMethod.Get, $"{h2Server.BaseUrl}/big-headers")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact
            };
            using var hdrResp = await http.SendAsync(hdrReq);
            Assert.Equal(HttpStatusCode.OK, hdrResp.StatusCode);
            Assert.Equal("hdrs-ok", await hdrResp.Content.ReadAsStringAsync());
            Assert.Equal(1024, hdrResp.Headers.GetValues("X-Pad-19").Single().Length);

            // 3. DNS rebinding Host headers over HTTP/1.1 -> 421 Misdirected Request; duplicate Host -> 400.
            string rebindResp = await SendRawHttp11Async(h2Server.Port, "GET /big-headers HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 421", rebindResp, StringComparison.Ordinal);

            string ipv6SpoofResp = await SendRawHttp11Async(h2Server.Port, "GET /big-headers HTTP/1.1\r\nHost: [::1].attacker.example\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 421", ipv6SpoofResp, StringComparison.Ordinal);

            string dupHostResp = await SendRawHttp11Async(h2Server.Port, $"GET /big-headers HTTP/1.1\r\nHost: 127.0.0.1:{h2Server.Port}\r\nHost: attacker.example\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 400", dupHostResp, StringComparison.Ordinal);

            // 4. Negative Content-Length -> 400; chunked request body -> 501.
            string negLenResp = await SendRawHttp11Async(h2Server.Port, $"POST /big-headers HTTP/1.1\r\nHost: 127.0.0.1:{h2Server.Port}\r\nContent-Length: -5\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 400", negLenResp, StringComparison.Ordinal);

            string chunkedResp = await SendRawHttp11Async(h2Server.Port, $"POST /big-headers HTTP/1.1\r\nHost: 127.0.0.1:{h2Server.Port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 501", chunkedResp, StringComparison.Ordinal);

            // 5. Raw H2 adversarial frames:
            //    (a) HPACK table size update > 4096 -> GOAWAY COMPRESSION_ERROR (9).
            uint goawayErr = await SendH2AndReadGoAwayErrorAsync(h2Server.Port, async (s, token) =>
            {
                // Dynamic table size update to 4097 (prefix 001 + 31, followed by 4097 - 31 = 4066 -> 0xE2 0x1F)
                byte[] badHpack = new byte[] { 0x3F, 0xE2, 0x1F };
                await WriteH2FrameAsync(s, 0x01, 0x05, 1, badHpack, token);
            });
            Assert.Equal(9u, goawayErr);

            //    (b) Stray CONTINUATION when no header block is open -> GOAWAY PROTOCOL_ERROR (1).
            uint strayContErr = await SendH2AndReadGoAwayErrorAsync(h2Server.Port, async (s, token) =>
            {
                byte[] hdrs = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
                {
                    new(":method", "POST"),
                    new(":path", "/big-headers"),
                    new(":scheme", "http"),
                    new(":authority", $"127.0.0.1:{h2Server.Port}")
                });
                await WriteH2FrameAsync(s, 0x01, 0x04, 1, hdrs, token); // END_HEADERS set -> stream open for DATA
                await WriteH2FrameAsync(s, 0x09, 0x04, 1, Array.Empty<byte>(), token); // unexpected CONTINUATION
            });
            Assert.Equal(1u, strayContErr);

            //    (c) Oversized DATA with peer INITIAL_WINDOW_SIZE=0 must NOT deadlock the frame reader!
            await using var tinyLimitServer = new Http2GatewayServer(gateway, port: 0, serverCertificate: null, maxRequestBodyBytes: 8);
            tinyLimitServer.Start();
            bool got413AndPingAck = false;
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(IPAddress.Loopback, tinyLimitServer.Port);
                using var s = tcp.GetStream();
                using var pCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await s.WriteAsync("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray(), pCts.Token);
                // Peer SETTINGS INITIAL_WINDOW_SIZE = 0
                byte[] zeroWin = new byte[] { 0x00, 0x04, 0x00, 0x00, 0x00, 0x00 };
                await WriteH2FrameAsync(s, 0x04, 0x00, 0, zeroWin, pCts.Token);
                byte[] postHdrs = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
                {
                    new(":method", "POST"),
                    new(":path", "/big-headers"),
                    new(":scheme", "http"),
                    new(":authority", $"127.0.0.1:{tinyLimitServer.Port}")
                });
                await WriteH2FrameAsync(s, 0x01, 0x04, 1, postHdrs, pCts.Token);
                await WriteH2FrameAsync(s, 0x00, 0x00, 1, new byte[16], pCts.Token); // exceeds maxRequestBodyBytes=8
                byte[] pingData = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
                await WriteH2FrameAsync(s, 0x06, 0x00, 0, pingData, pCts.Token);

                bool sawHeaders = false, sawPingAck = false;
                byte[] fhdr = new byte[9];
                while ((!sawHeaders || !sawPingAck) && await ReadFullAsync(s, fhdr, pCts.Token))
                {
                    int flen = (fhdr[0] << 16) | (fhdr[1] << 8) | fhdr[2];
                    byte ftype = fhdr[3];
                    byte fflags = fhdr[4];
                    int fsid = ((fhdr[5] & 0x7F) << 24) | (fhdr[6] << 16) | (fhdr[7] << 8) | fhdr[8];
                    byte[] fpay = flen == 0 ? Array.Empty<byte>() : new byte[flen];
                    if (flen > 0 && !await ReadFullAsync(s, fpay, pCts.Token)) break;
                    if (ftype == 0x01 && fsid == 1) sawHeaders = true;
                    if (ftype == 0x06 && (fflags & 0x01) != 0) sawPingAck = true;
                }
                got413AndPingAck = sawHeaders && sawPingAck;
            }
            Assert.True(got413AndPingAck, "413 under INITIAL_WINDOW_SIZE=0 must not block the H2 reader loop.");

            // 6. ServeCommand rejects incompatible flags with --h2-listener AND --record-include-secrets without --record.
            var badServe = RunCli(null, "serve", "https://example.com", "--h2-listener", "--replay", "fake.json");
            Assert.Equal(ExitCodes.Usage, badServe.Code);
            var badRecordSecrets = RunCli(null, "serve", "https://example.com", "--record-include-secrets");
            Assert.Equal(ExitCodes.Usage, badRecordSecrets.Code);
        }
        finally
        {
            cts.Cancel();
            upListener.Stop();
            await upTask;
        }
    }

    [Fact]
    public async Task Http2GatewayServer_survives_slow_upstream_beyond_idle_timeout_then_reaps_silent_connection()
    {
        using var upListener = new HttpListener();
        int upPort = FreePort();
        upListener.Prefixes.Add($"http://127.0.0.1:{upPort}/");
        upListener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var upTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await upListener.GetContextAsync().WaitAsync(cts.Token);
                    await Task.Delay(500, cts.Token); // exceeds server's 200ms idleReadTimeout
                    byte[] body = "slow-ok"u8.ToArray();
                    ctx.Response.ContentLength64 = body.Length;
                    await ctx.Response.OutputStream.WriteAsync(body, cts.Token);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        try
        {
            var routes = new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{upPort}")) });
            using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(10));
            await using var h2Server = new Http2GatewayServer(gateway, port: 0, serverCertificate: null,
                idleReadTimeout: TimeSpan.FromMilliseconds(200));
            h2Server.Start();

            // Send one H2 GET over a raw socket, wait for the 500ms upstream response (must NOT
            // time out at 200ms!), then stay silent and verify the server closes the idle socket.
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, h2Server.Port);
            using var s = tcp.GetStream();
            await s.WriteAsync("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray(), cts.Token);
            await WriteH2FrameAsync(s, 0x04, 0x00, 0, Array.Empty<byte>(), cts.Token);
            byte[] reqHdrs = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
            {
                new(":method", "GET"),
                new(":path", "/slow"),
                new(":scheme", "http"),
                new(":authority", $"127.0.0.1:{h2Server.Port}")
            });
            await WriteH2FrameAsync(s, 0x01, 0x05, 1, reqHdrs, cts.Token); // END_HEADERS | END_STREAM

            bool sawData = false;
            bool sawEofAfterIdle = false;
            byte[] fhdr = new byte[9];
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.Elapsed < TimeSpan.FromSeconds(5))
            {
                if (!await ReadFullAsync(s, fhdr, cts.Token))
                {
                    sawEofAfterIdle = true;
                    break;
                }
                int flen = (fhdr[0] << 16) | (fhdr[1] << 8) | fhdr[2];
                byte ftype = fhdr[3];
                byte[] fpay = flen == 0 ? Array.Empty<byte>() : new byte[flen];
                if (flen > 0 && !await ReadFullAsync(s, fpay, cts.Token))
                {
                    sawEofAfterIdle = true;
                    break;
                }
                if (ftype == 0x00 && Encoding.ASCII.GetString(fpay).Contains("slow-ok"))
                    sawData = true;
            }
            Assert.True(sawData, "In-flight stream must survive upstream latency beyond idleReadTimeout.");
            Assert.True(sawEofAfterIdle, "Silent post-request connection must be reaped after idleReadTimeout.");
        }
        finally
        {
            cts.Cancel();
            upListener.Stop();
            await upTask;
        }
    }

    [Fact]
    public async Task LocalPki_enforces_force_escaped_dn_encrypted_key_online_chain_revocation_and_acme_validation()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-pki2-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            // --client-auth is boolean on pki issue, so --help after it must show help (exit 0).
            var helpRes = RunCli(null, "pki", "issue", "--client-auth", "--help");
            Assert.Equal(ExitCodes.Ok, helpRes.Code);
            Assert.Contains("certapi pki", helpRes.Out);

            // Bind LocalPkiServer to a free port after init so CDP/AIA URLs match the live listener.
            int pkiPort = FreePort();
            string baseUrl = $"http://127.0.0.1:{pkiPort}";
            var init1 = RunCli(null, "pki", "init", "--dir", dir, "--url", baseUrl);
            Assert.Equal(ExitCodes.Ok, init1.Code);

            // Second init without --force refuses to overwrite.
            var initNoForce = RunCli(null, "pki", "init", "--dir", dir, "--url", baseUrl);
            Assert.Equal(ExitCodes.Data, initNoForce.Code);

            // Second init with --force succeeds.
            var initForce = RunCli(null, "pki", "init", "--dir", dir, "--url", baseUrl, "--force");
            Assert.Equal(ExitCodes.Ok, initForce.Code);

            // CN with comma must be escaped by X500DistinguishedNameBuilder (no separate O= RDN injection),
            // and --password must emit PKCS#8 encrypted private key PEM.
            var issueRes = RunCli(null, "pki", "issue", "--dir", dir,
                "--cn", "api.local, O=InjectedOrg",
                "--san", "localhost",
                "--password", "test-pass-123",
                "--json");
            Assert.Equal(ExitCodes.Ok, issueRes.Code);
            using var issued = JsonDocument.Parse(issueRes.Out);
            string pemPath = issued.RootElement.GetProperty("pemPath").GetString()!;
            string keyPath = issued.RootElement.GetProperty("keyPath").GetString()!;

            string keyText = await File.ReadAllTextAsync(keyPath);
            Assert.Contains("BEGIN ENCRYPTED PRIVATE KEY", keyText);

            using var rootCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "root.pem"));
            using var intCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "intermediate.pem"));
            using var leafCert = X509CertificateLoader.LoadCertificateFromFile(pemPath);
            Assert.DoesNotContain("O=InjectedOrg", leafCert.Subject.Replace("api.local, O=InjectedOrg", "", StringComparison.Ordinal));
            Assert.Equal("api.local, O=InjectedOrg", leafCert.GetNameInfo(X509NameType.SimpleName, false));

            // Issue a second leaf and revoke it before Windows Cryptnet caches /crl.der, then verify
            // real Windows X509Chain online revocation (Root CRL + Intermediate CRL + OCSP) accepts
            // the active leaf and rejects the revoked leaf with X509ChainStatusFlags.Revoked.
            var revIssueRes = RunCli(null, "pki", "issue", "--dir", dir, "--cn", "revoked.local", "--san", "localhost", "--json");
            Assert.Equal(ExitCodes.Ok, revIssueRes.Code);
            using var revIssuedDoc = JsonDocument.Parse(revIssueRes.Out);
            string revSerial = revIssuedDoc.RootElement.GetProperty("serialHex").GetString()!;
            string revPemPath = revIssuedDoc.RootElement.GetProperty("pemPath").GetString()!;
            Assert.Equal(ExitCodes.Ok, RunCli(null, "pki", "revoke", revSerial, "--dir", dir, "--reason", "key-compromise").Code);
            using var revokedLeafCert = X509CertificateLoader.LoadCertificateFromFile(revPemPath);

            // Start LocalPkiServer and verify real X509Chain online revocation (both root-crl.der & crl.der / OCSP).
            await using var pkiServer = new LocalPkiServer(dir, port: pkiPort);
            pkiServer.Start();
            using var http = new HttpClient();

            // ACME new-account/new-order return 201 and malformed GET /ocsp returns 400.
            using var accResp = await http.PostAsync($"{pkiServer.BaseUrl}/acme/new-account", new StringContent("{}", Encoding.UTF8, "application/jose+json"));
            Assert.Equal(HttpStatusCode.Created, accResp.StatusCode);
            using var ordResp = await http.PostAsync($"{pkiServer.BaseUrl}/acme/new-order", new StringContent("{}", Encoding.UTF8, "application/jose+json"));
            Assert.Equal(HttpStatusCode.Created, ordResp.StatusCode);
            using var badOcsp = await http.GetAsync($"{pkiServer.BaseUrl}/ocsp/!!!invalid!!!");
            Assert.Equal(HttpStatusCode.BadRequest, badOcsp.StatusCode);

            using (var chain = new X509Chain())
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(rootCert);
                chain.ChainPolicy.ExtraStore.Add(intCert);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                Assert.True(chain.Build(leafCert), string.Join("; ", chain.ChainStatus.Select(s => $"{s.Status}:{s.StatusInformation}")));
            }

            using (var revChain = new X509Chain())
            {
                revChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                revChain.ChainPolicy.CustomTrustStore.Add(rootCert);
                revChain.ChainPolicy.ExtraStore.Add(intCert);
                revChain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                revChain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
                revChain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                Assert.False(revChain.Build(revokedLeafCert));
                Assert.Contains(revChain.ChainStatus, s => s.Status == X509ChainStatusFlags.Revoked);
            }
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task SecurityAudit_validates_flags_redacts_sarif_handles_float_exp_and_static_cors_allowlist()
    {
        // CLI validation checks: invalid --fail-on numeric string and unmatched --cert must return ExitCodes.Usage.
        Assert.Equal(ExitCodes.Usage, RunCli(null, "audit", "http://127.0.0.1:1/x", "--fail-on", "9").Code);
        Assert.Equal(ExitCodes.Usage, RunCli(null, "audit", "http://127.0.0.1:1/x", "--cert", "0000000000000000000000000000000000000000").Code);

        // Server that allowlists ONLY https://trusted.example (must NOT trigger CERTAPI-CORS-002 reflection false positive).
        using var listener = new HttpListener();
        int port = FreePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serveTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await listener.GetContextAsync().WaitAsync(cts.Token);
                    if (string.Equals(ctx.Request.Headers["Origin"], "https://trusted.example", StringComparison.OrdinalIgnoreCase))
                    {
                        ctx.Response.Headers["Access-Control-Allow-Origin"] = "https://trusted.example";
                        ctx.Response.Headers["Access-Control-Allow-Credentials"] = "true";
                    }
                    byte[] body = "{\"ok\":true}"u8.ToArray();
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = body.Length;
                    await ctx.Response.OutputStream.WriteAsync(body, cts.Token);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        try
        {
            // Expired float exp (1700000000.25) must still trigger CERTAPI-JWT-003.
            string floatExpJwt = Convert.ToBase64String("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"u8).TrimEnd('=') + "." +
                                 Convert.ToBase64String("{\"sub\":\"alice\",\"exp\":1700000000.25}"u8).TrimEnd('=') + ".sig";

            using var client = new ApiClient();
            var report = await SecurityAudit.RunAsync(
                client,
                new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/me?api_key=SUPERSECRET" },
                null,
                new TransportOptions(),
                new SecurityAuditOptions(Origin: "https://trusted.example", BearerToken: floatExpJwt, ProbeLegacyTls: false));

            Assert.DoesNotContain(report.Findings, f => f.RuleId == "CERTAPI-CORS-002");
            Assert.Contains(report.Findings, f => f.RuleId == "CERTAPI-JWT-003");

            string sarif = SarifWriter.Write(report);
            Assert.DoesNotContain("SUPERSECRET", sarif);
            Assert.DoesNotContain("api_key", sarif);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serveTask;
        }
    }

    [Fact]
    public void TuiWorkbench_scrolls_long_picker_and_restores_full_saved_request_metadata()
    {
        var buf = new TuiBuffer(90, 24);
        var wb = new TuiWorkbench();
        for (int i = 0; i < 15; i++)
        {
            string label = $"Item-{i:D2}";
            wb.PickerItems.Add(("req", label, $"https://api.example.com/v1/item/{i}"));
            wb.SavedRequests[label] = new RequestModel
            {
                Method = "POST",
                BaseUrl = "https://api.example.com",
                Path = $"/v1/item/{i}",
                Body = $"{{\"n\":{i}}}",
                ContentType = "application/json",
                Headers = { new HeaderRow { Name = "X-Api-Key", Value = "v1", Enabled = true } }
            };
        }

        // Open picker and move down to Item-14 (beyond the visible 10-row window).
        wb.HandleKey(new ConsoleKeyInfo('\0', ConsoleKey.K, false, false, true), out _);
        for (int i = 0; i < 14; i++)
            wb.HandleKey(new ConsoleKeyInfo('\0', ConsoleKey.DownArrow, false, false, false), out _);
        wb.Render(buf);
        string plain = buf.RenderPlainText();
        Assert.True(wb.PickerScrollOffset > 0);
        Assert.Contains("Item-14", plain);

        // Selecting Item-14 restores POST method, headers, body, and content-type.
        wb.HandleKey(new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false), out _);
        Assert.Equal("POST", wb.Method);
        Assert.Equal("https://api.example.com/v1/item/14", wb.Url);
        Assert.Equal("{\"n\":14}", wb.RequestBody);
        Assert.Equal("application/json", wb.RequestContentType);
        Assert.Single(wb.RequestHeaders);
        Assert.Equal("X-Api-Key", wb.RequestHeaders[0].Key);

        // Surrogate pair write must not split surrogates or corrupt cells.
        buf.Write(0, 0, "Hi \U0001F680 ok", TuiBuffer.FgText);
        Assert.Contains("Hi", buf.RenderPlainText());
    }

    [Fact]
    public async Task PostureGuard_emits_valid_prometheus_004_grouping_lf_only_redacts_query_and_rejects_nan()
    {
        Assert.Equal(ExitCodes.Usage, RunCli(null, "guard", "http://127.0.0.1:1/x", "--slo-ms", "NaN").Code);

        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        var targets = new List<GuardTargetConfig>
        {
            new() { Name = "svc-a", Url = mock.BaseUrl + "/a?token=SECRET1", ExpectedStatus = 200, MaxLatencyMs = 5000 },
            new() { Name = "svc-b", Url = mock.BaseUrl + "/b?token=SECRET2", ExpectedStatus = 200, MaxLatencyMs = 5000 }
        };
        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, targets);
        await guard.ProbeOnceAsync();

        string prom = guard.FormatPrometheusMetrics();
        Assert.DoesNotContain("\r", prom);
        Assert.DoesNotContain("SECRET1", prom);
        Assert.DoesNotContain("SECRET2", prom);

        int upA = prom.IndexOf("certapi_guard_up{target=\"svc-a\"", StringComparison.Ordinal);
        int upB = prom.IndexOf("certapi_guard_up{target=\"svc-b\"", StringComparison.Ordinal);
        int latHelp = prom.IndexOf("# HELP certapi_guard_latency_ms", StringComparison.Ordinal);
        Assert.True(upA >= 0 && upB > upA && latHelp > upB, "Prometheus families must be grouped contiguously.");
        Assert.Contains("certapi_guard_latency_ms_sum{", prom);
        Assert.Contains("certapi_guard_latency_ms_count{", prom);
    }

    [Fact]
    public void DigitalTwin_handles_openapi31_nullable_static_precedence_non_crud_post_har_priority_and_nan()
    {
        Assert.Equal(ExitCodes.Usage, RunCli(null, "twin", "--chaos-rate", "NaN").Code);

        const string spec = """
        {
          "openapi": "3.1.0",
          "paths": {
            "/orders": {
              "get": { "responses": { "200": { "description": "list" } } },
              "post": { "responses": { "201": { "description": "create" } } }
            },
            "/orders/{id}": {
              "get": { "responses": { "200": { "description": "get" } } }
            },
            "/orders/summary": {
              "get": {
                "responses": {
                  "200": {
                    "description": "summary",
                    "content": { "application/json": { "schema": { "type": "object", "properties": { "note": { "type": ["string", "null"] } } } } }
                  }
                }
              }
            },
            "/auth/login": {
              "post": {
                "responses": {
                  "200": {
                    "description": "ok",
                    "content": { "application/json": { "schema": { "type": "object", "properties": { "token": { "type": "string" } } } } }
                  }
                }
              }
            }
          }
        }
        """;

        const string har = """
        {
          "log": {
            "entries": [
              {
                "request": { "method": "GET", "url": "https://prod.corp/orders/999" },
                "response": { "status": 200, "content": { "mimeType": "application/json", "text": "{\"id\":\"999\",\"from\":\"har\"}" } }
              }
            ]
          }
        }
        """;

        using var engine = new DigitalTwinEngine();
        engine.LoadOpenApiJson(spec);
        engine.LoadHarJson(har);

        // Static /orders/summary beats /orders/{id} and OpenAPI 3.1 ["string", "null"] synthesizes a string.
        var summary = engine.Handle("GET", "/orders/summary", ReadOnlySpan<byte>.Empty);
        Assert.Equal(200, summary.StatusCode);
        Assert.Contains("\"note\":\"sample\"", Encoding.UTF8.GetString(summary.Body));

        // Standalone POST /auth/login (no /auth/login/{id}) is NOT hijacked as a CRUD collection.
        var login = engine.Handle("POST", "/auth/login", "{\"u\":\"a\"}"u8);
        Assert.Equal(200, login.StatusCode);
        Assert.Contains("\"token\"", Encoding.UTF8.GetString(login.Body));

        // Exact HAR match /orders/999 beats empty /orders CRUD collection 404.
        var harOrder = engine.Handle("GET", "/orders/999", ReadOnlySpan<byte>.Empty);
        Assert.Equal(200, harOrder.StatusCode);
        Assert.Contains("\"from\":\"har\"", Encoding.UTF8.GetString(harOrder.Body));
    }

    // ---- Helpers ----

    private static async Task<string> SendRawHttp11Async(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var s = tcp.GetStream();
        byte[] bytes = Encoding.ASCII.GetBytes(rawRequest);
        await s.WriteAsync(bytes);
        await s.FlushAsync();
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while ((n = await s.ReadAsync(buf, cts.Token)) > 0) ms.Write(buf, 0, n);
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    private static async Task<uint> SendH2AndReadGoAwayErrorAsync(int port, Func<Stream, CancellationToken, Task> sendFrames)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var s = tcp.GetStream();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await s.WriteAsync("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray(), cts.Token);
        await WriteH2FrameAsync(s, 0x04, 0x00, 0, Array.Empty<byte>(), cts.Token);
        await sendFrames(s, cts.Token);

        byte[] hdr = new byte[9];
        while (await ReadFullAsync(s, hdr, cts.Token))
        {
            int len = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2];
            byte type = hdr[3];
            byte[] payload = len == 0 ? Array.Empty<byte>() : new byte[len];
            if (len > 0 && !await ReadFullAsync(s, payload, cts.Token)) break;
            if (type == 0x07 && payload.Length >= 8) // GOAWAY
                return (uint)((payload[4] << 24) | (payload[5] << 16) | (payload[6] << 8) | payload[7]);
        }
        return uint.MaxValue;
    }

    /// <summary>One request about the certificates of several.</summary>
    private static byte[] OcspRequestAbout(params byte[][] requests)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        using (w.PushSequence())
        using (w.PushSequence())
            foreach (byte[] request in requests)
                w.WriteEncodedValue(new AsnReader(request, AsnEncodingRules.DER).ReadSequence().ReadSequence().ReadSequence().ReadEncodedValue().Span);
        return w.Encode();
    }

    private static int ReadOcspCertStatusTag(byte[] der) => Assert.Single(ReadOcspCertStatusTags(der));

    /// <summary>0 = good, 1 = revoked, 2 = unknown, for each certificate that was asked about.</summary>
    private static List<int> ReadOcspCertStatusTags(byte[] der)
    {
        var r = new AsnReader(der, AsnEncodingRules.DER);
        var ocsp = r.ReadSequence();
        Assert.Equal(new byte[] { 0 }, ocsp.ReadEnumeratedBytes().ToArray()); // successful
        var rbWrap = ocsp.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
        var rb = rbWrap.ReadSequence();
        _ = rb.ReadObjectIdentifier();
        byte[] basicBytes = rb.ReadOctetString();
        var br = new AsnReader(basicBytes, AsnEncodingRules.DER).ReadSequence();
        var tbs = br.ReadSequence();
        tbs.ReadEncodedValue(); // responderID
        tbs.ReadGeneralizedTime(); // producedAt
        var responses = tbs.ReadSequence();
        var tags = new List<int>();
        while (responses.HasData)
        {
            var single = responses.ReadSequence();
            single.ReadSequence(); // certID
            tags.Add(single.PeekTag().TagValue);
        }
        return tags;
    }

    private static int FreePort() => Cli.ServeFixture.FreePort();

    private static async Task<bool> ReadFullAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int read = 0;
        while (read < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(read, buf.Length - read), ct);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    private static async Task WriteH2FrameAsync(Stream s, byte type, byte flags, int streamId, byte[] payload, CancellationToken ct)
    {
        byte[] hdr = new byte[9];
        hdr[0] = (byte)(payload.Length >> 16);
        hdr[1] = (byte)(payload.Length >> 8);
        hdr[2] = (byte)payload.Length;
        hdr[3] = type;
        hdr[4] = flags;
        hdr[5] = (byte)((streamId >> 24) & 0x7F);
        hdr[6] = (byte)(streamId >> 16);
        hdr[7] = (byte)(streamId >> 8);
        hdr[8] = (byte)streamId;
        await s.WriteAsync(hdr, ct);
        if (payload.Length > 0) await s.WriteAsync(payload, ct);
        await s.FlushAsync(ct);
    }
}
