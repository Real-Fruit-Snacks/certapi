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
            Assert.Contains("BEGIN CERTIFICATE", await http.GetStringAsync($"{pkiServer.BaseUrl}/.well-known/est/cacerts"));

            // OCSP check before revocation -> good ([0] tag in SingleResponse)
            using var leafCert = X509CertificateLoader.LoadCertificateFromFile(pemPath);
            using var intCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "intermediate.pem"));
            byte[] ocspReq = LocalPki.BuildOcspRequest(leafCert, intCert);

            using var goodHttp = await http.PostAsync($"{pkiServer.BaseUrl}/ocsp", new ByteArrayContent(ocspReq));
            Assert.Equal(HttpStatusCode.OK, goodHttp.StatusCode);
            Assert.Equal(0, ReadOcspCertStatusTag(await goodHttp.Content.ReadAsByteArrayAsync())); // 0 = good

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
        string id = created.RootElement.GetProperty("id").GetString()!;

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

    // ---- Helpers ----

    private static int ReadOcspCertStatusTag(byte[] der)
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
        var single = responses.ReadSequence();
        single.ReadSequence(); // certID
        return single.PeekTag().TagValue; // 0 = good, 1 = revoked, 2 = unknown
    }

    private static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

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
