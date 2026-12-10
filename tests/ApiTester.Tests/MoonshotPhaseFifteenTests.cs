using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

public sealed class MoonshotPhaseFifteenTests
{
    private static CliServices CreateServices(ApiClient? client = null, string? workingDir = null) => new()
    {
        Client = client ?? new ApiClient(),
        WorkingDirectory = workingDir ?? Path.GetTempPath(),
        UserConfigPath = null,
        LiveStatePath = Path.Combine(Path.GetTempPath(), "certapi-p15-" + Guid.NewGuid().ToString("N") + ".json"),
        ListCertificates = _ => [],
        FindCertificate = _ => null,
        IsGuiRunning = () => false
    };

    [Theory]
    [InlineData("{ viewer { id } }", null, "query", true)]
    [InlineData("query GetUser { user { id } }", null, "query", true)]
    [InlineData("# mutation comment\nquery { field(arg: \"mutation { drop }\") }", null, "query", true)]
    [InlineData("fragment F on User { id }\nquery Q { user { ...F } }", null, "query", true)]
    [InlineData("query ($id: ID!) { user(id: $id) { id } }", null, "query", true)]
    [InlineData("query Q($filter: Filter = { a: 1 }, $limit: Int = 10) { users { id } }", null, "query", true)]
    [InlineData("query Q @cached(opts: { ttl: 60 }, fast: true) { ok }", null, "query", true)]
    [InlineData("mutation M($x: In = {}) { deleteAll }", null, "mutation", false)]
    [InlineData("mutation CreateUser { createUser { id } }", null, "mutation", false)]
    [InlineData("subscription OnMsg { msg { id } }", null, "subscription", false)]
    [InlineData("query A { a } mutation B { b }", null, "mutation", false)]
    [InlineData("query A { a } mutation B { b }", "A", "query", true)]
    [InlineData("query A { a } mutation B { b }", "B", "mutation", false)]
    [InlineData("query A { a } mutation B { b }", "Missing", "unknown", false)]
    [InlineData("query Op { a } mutation Op { del }", "Op", "unknown", false)]
    [InlineData("{ viewer { id ", null, "unknown", false)]
    [InlineData(") { viewer }", null, "unknown", false)]
    [InlineData("query { x(a: \"unclosed) }", null, "unknown", false)]
    [InlineData("   # only comment", null, "unknown", false)]
    [InlineData("type Query { ok: Boolean }", null, "unknown", false)]
    public void Graphql_operation_classification_handles_all_cases_fail_closed(
        string document, string? opName, string expectedKind, bool expectedReadOnly)
    {
        Assert.Equal(expectedKind, GraphQL.ClassifyOperation(document, opName));
        Assert.Equal(expectedReadOnly, GraphQL.IsReadOnlyQuery(document, opName));
    }

    [Fact]
    public async Task Safe_mode_blocks_mutating_send_and_allows_get_and_readonly_graphql()
    {
        int hits = 0;
        await using var mock = MockServer.Start(0, MockTlsMode.Http, onRequest: _ => Interlocked.Increment(ref hits));
        using var client = new ApiClient();

        // Blocked: POST without GraphQL
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "send", $"{mock.BaseUrl}items", "-X", "POST", "-d", "{\"x\":1}"],
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
            Assert.Contains("Safe mode", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, Volatile.Read(ref hits));
        }

        // Blocked: GraphQL mutation
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "send", $"{mock.BaseUrl}graphql", "--graphql", "mutation { deleteAll }"],
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
            Assert.Contains("mutation", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, Volatile.Read(ref hits));
        }

        // Blocked: curl DELETE
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "curl", "-X", "DELETE", $"{mock.BaseUrl}items/1"],
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
            Assert.Equal(0, Volatile.Read(ref hits));
        }

        // Allowed: GET
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "send", $"{mock.BaseUrl}ok"],
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Ok, exit);
            Assert.Equal(1, Volatile.Read(ref hits));
        }

        // Allowed: GraphQL read-only query POST
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "send", $"{mock.BaseUrl}graphql", "--graphql", "query { __typename }"],
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Ok, exit);
            Assert.Equal(2, Volatile.Read(ref hits));
        }
    }

    [Fact]
    public async Task Safe_mode_blocks_batch_fuzz_bench_run_audit_grpc_ws_mqtt_signalr_mitm_and_serve()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var client = new ApiClient();

        // batch POST blocked
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "batch", "-", "--ndjson"],
                new StringReader($"{{\"method\":\"POST\",\"url\":\"{mock.BaseUrl}ok\"}}\n"),
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
            Assert.Contains("Safe mode", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
        }

        // fuzz POST blocked
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "fuzz", mock.BaseUrl, "-X", "POST", "-w", "-"],
                new StringReader("health\n"),
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // bench POST blocked
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "bench", $"{mock.BaseUrl}ok", "-X", "POST", "-n", "1"],
                stdout, stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // run saved POST blocked
        {
            string wsFile = Path.Combine(Path.GetTempPath(), "certapi-p15-ws-" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                var st = new AppState();
                st.Collections.Add(new CollectionNode
                {
                    Name = "api",
                    IsFolder = true,
                    Children =
                    {
                        new CollectionNode
                        {
                            Name = "Create",
                            IsFolder = false,
                            Request = new RequestModel { Method = "POST", BaseUrl = mock.BaseUrl, Path = "create" }
                        }
                    }
                });
                st.SaveTo(wsFile);

                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["--safe-mode", "run", "--all", "--workspace", wsFile, "--no-record"],
                    stdout, stderr, services: CreateServices(client));
                Assert.Equal(ExitCodes.Usage, exit);
            }
            finally { try { File.Delete(wsFile); } catch { } }
        }

        // audit active flags blocked
        foreach (string[] auditArgs in new[]
        {
            new[] { "--safe-mode", "audit", $"{mock.BaseUrl}ok", "--probe-jwt", "--token", "a.b.c" },
            new[] { "--safe-mode", "audit", $"{mock.BaseUrl}ok", "--swap-token", "tok2" },
            new[] { "--safe-mode", "audit", $"{mock.BaseUrl}ok", "-X", "POST" },
        })
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(auditArgs, new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // grpc call blocked
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "grpc", "call", mock.BaseUrl, "pkg.Svc/Do"],
                TextReader.Null, new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // ws outbound message & piped stdin blocked
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "ws", $"ws://127.0.0.1:{mock.Port}/ws", "-m", "hello"],
                TextReader.Null, new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "ws", $"ws://127.0.0.1:{mock.Port}/ws"],
                new StringReader("outbound-line\n"), new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // mqtt publish blocked
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "mqtt", "mqtt://127.0.0.1:1883", "--publish", "t/1", "-m", "hi"],
                TextReader.Null, new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // signalr invoke blocked
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "signalr", $"{mock.BaseUrl}hub", "--invoke", "DoWork()"],
                TextReader.Null, new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // mitm --system-proxy blocked
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "mitm", "--system-proxy", "--check"],
                new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }

        // serve --tls and --tls-untrust blocked
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "serve", mock.BaseUrl, "--tls", "--check"],
                new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }
        {
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["--safe-mode", "serve", "--tls-untrust"],
                new StringWriter(), stderr, services: CreateServices(client));
            Assert.Equal(ExitCodes.Usage, exit);
        }
    }

    [Fact]
    public async Task Top_level_config_safeMode_cannot_be_disabled_by_profile_or_missing_defaultProfile()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "certapi-p15-cfg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string cfgPath = Path.Combine(tempDir, "certapi.config.json");
            // Top-level safeMode: true, NO defaultProfile, and a profile explicitly writing safeMode: false.
            File.WriteAllText(cfgPath, """
                {
                  "safeMode": true,
                  "profiles": {
                    "dev": { "safeMode": false }
                  }
                }
                """);

            await using var mock = MockServer.Start(0, MockTlsMode.Http);
            using var client = new ApiClient();

            // Even without --profile (so services.Profile is null), top-level safeMode blocks POST.
            {
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["--config", cfgPath, "send", $"{mock.BaseUrl}x", "-X", "POST", "-d", "{}"],
                    new StringWriter(), stderr, services: CreateServices(client, tempDir));
                Assert.Equal(ExitCodes.Usage, exit);
                Assert.Contains("Safe mode", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
            }

            // Even with --profile dev (which tries to set safeMode: false), top-level safeMode still holds.
            {
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["--config", cfgPath, "--profile", "dev", "send", $"{mock.BaseUrl}x", "-X", "POST", "-d", "{}"],
                    new StringWriter(), stderr, services: CreateServices(client, tempDir));
                Assert.Equal(ExitCodes.Usage, exit);
            }

            // `config show` reports safeMode true even when no defaultProfile is defined.
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["--config", cfgPath, "config", "show"],
                    stdout, stderr, services: CreateServices(client, tempDir));
                Assert.Equal(ExitCodes.Ok, exit);
                Assert.Contains("safeMode", stdout.ToString());
                Assert.Contains("true", stdout.ToString());
            }

            // Multi-call dispatch recognizes --safe-mode as a leading global flag.
            string[] resolved = CliApp.ResolveMultiCallArgs("certapi-audit.exe", ["--safe-mode", "https://example.com"]);
            Assert.Equal(["--safe-mode", "audit", "https://example.com"], resolved);
        }
        finally { try { Directory.Delete(tempDir, true); } catch { } }
    }

    [Fact]
    public async Task LocalUiServer_safe_mode_blocks_mutating_api_endpoints()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        string tempDir = Path.Combine(Path.GetTempPath(), "certapi-p15-ui-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(tempDir, "state.json"),
                BaseDirectory = tempDir,
                ListCertificates = _ => [],
                FindCertificate = _ => null,
                SafeMode = true
            });

            var handler = new HttpClientHandler { UseCookies = true, CookieContainer = new CookieContainer() };
            using var http = new HttpClient(handler) { BaseAddress = new Uri(server.BaseUrl) };

            using var authResp = await http.PostAsync("/api/auth/session",
                new StringContent($"{{\"token\":\"{server.BootstrapToken}\"}}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);
            using var authDoc = JsonDocument.Parse(await authResp.Content.ReadAsStringAsync());
            string csrf = authDoc.RootElement.GetProperty("csrfToken").GetString()!;

            // POST /api/send with GET -> 200 OK
            using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/send"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                req.Content = new StringContent($"{{\"method\":\"GET\",\"url\":\"{mock.BaseUrl}ok\"}}", Encoding.UTF8, "application/json");
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            }

            // POST /api/send with POST -> 403 Forbidden
            using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/send"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                req.Content = new StringContent($"{{\"method\":\"POST\",\"url\":\"{mock.BaseUrl}ok\"}}", Encoding.UTF8, "application/json");
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }

            // DELETE /api/workspace/history -> 403 Forbidden
            using (var req = new HttpRequestMessage(HttpMethod.Delete, "/api/workspace/history"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }

            // POST /api/pki/init -> 403 Forbidden
            using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/pki/init"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                req.Content = new StringContent("{\"directory\":\"./pki\"}", Encoding.UTF8, "application/json");
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }

            // POST /api/pki/issue & /api/pki/revoke -> 403 Forbidden
            using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/pki/issue"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                req.Content = new StringContent("{\"directory\":\"./pki\",\"commonName\":\"svc\"}", Encoding.UTF8, "application/json");
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }
            using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/pki/revoke"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                req.Content = new StringContent("{\"directory\":\"./pki\",\"serialHex\":\"01\"}", Encoding.UTF8, "application/json");
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }

            // POST /api/audit with probePq -> 403 Forbidden
            using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/audit"))
            {
                req.Headers.Add("X-Certapi-Token", csrf);
                req.Content = new StringContent($"{{\"url\":\"{mock.BaseUrl}ok\",\"probePq\":true}}", Encoding.UTF8, "application/json");
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            }
        }
        finally { try { Directory.Delete(tempDir, true); } catch { } }
    }

    [Fact]
    public async Task Safe_mode_blocks_graphql_mutation_even_on_get_and_blocks_all_secondary_mutating_commands()
    {
        var seenMethods = new System.Collections.Concurrent.ConcurrentBag<string>();
        await using var mock = MockServer.Start(0, MockTlsMode.Http, onRequest: r => seenMethods.Add(r.Method));
        using var client = new ApiClient();
        string tempDir = Path.Combine(Path.GetTempPath(), "certapi-p15-ext-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            // GraphQL mutation forced via -X GET must STILL be blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "send", $"{mock.BaseUrl}graphql", "-X", "GET", "--graphql", "mutation { dropAll }"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // trust add/remove blocked, trust list allowed
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "trust", "add", "api.test", "--thumbprint", "AABB"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "trust", "remove", "api.test"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));
            Assert.Equal(ExitCodes.Ok, CliApp.Run(
                ["--safe-mode", "trust", "list"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // pki init/issue/revoke/serve blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "pki", "init", "--dir", Path.Combine(tempDir, "pki")],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // tui -X DELETE blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "tui", $"{mock.BaseUrl}x", "-X", "DELETE", "--once"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // guard --webhook and POST target blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "guard", $"{mock.BaseUrl}ok", "--webhook", $"{mock.BaseUrl}hook", "--once"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // twin --diff blocked
            string oaPath = Path.Combine(tempDir, "oa.json");
            File.WriteAllText(oaPath, """{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/items":{"post":{"responses":{"200":{"description":"ok"}}}}}}""");
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "twin", "--openapi", oaPath, "--diff", mock.BaseUrl, "--check"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // cors --from-openapi --actual with POST operation blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "cors", "--from-openapi", oaPath, "--base-url", mock.BaseUrl, "--origin", "https://app.test", "--actual"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // token blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "token", "--token-url", $"{mock.BaseUrl}oauth/token", "--client-id", "c", "--client-secret", "s"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // update without --check blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "update"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // signalr --stream and HTTP negotiate blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "signalr", $"ws://127.0.0.1:{mock.Port}/hub", "--stream", "Watch()"],
                TextReader.Null, new StringWriter(), new StringWriter(), services: CreateServices(client)));
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "signalr", $"{mock.BaseUrl}hub"],
                TextReader.Null, new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // serve --h2-listener, --allow-upgrade, --shadow blocked
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "serve", mock.BaseUrl, "--h2-listener", "--check"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "serve", mock.BaseUrl, "--allow-upgrade", "--check"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "serve", mock.BaseUrl, "--shadow", mock.BaseUrl, "--check"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // mitm live proxy blocked (while --check allowed)
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "mitm", "--port", "0"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));

            // MtlsGateway.SafeMode blocks POST with 403 and allows GET
            using var gw = new MtlsGateway(new GatewayRoutes([new GatewayRoute("/", new Uri(mock.BaseUrl))]), null, true, TimeSpan.FromSeconds(5)) { SafeMode = true };
            var postGwResp = await gw.ForwardAsync(new GatewayRequest("POST", "/ok", [], null, null), CancellationToken.None);
            using (postGwResp.Lifetime)
            {
                Assert.Equal(403, postGwResp.StatusCode);
            }
            var getGwResp = await gw.ForwardAsync(new GatewayRequest("GET", "/ok", [], null, null), CancellationToken.None);
            using (getGwResp.Lifetime)
            {
                Assert.Equal(200, getGwResp.StatusCode);
            }

            // audit in safe mode must NOT send HTTP TRACE
            seenMethods.Clear();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(
                ["--safe-mode", "audit", $"{mock.BaseUrl}ok"],
                new StringWriter(), new StringWriter(), services: CreateServices(client)));
            Assert.DoesNotContain("TRACE", seenMethods, StringComparer.OrdinalIgnoreCase);

            // ReleaseUpdater detects WinGet portable/links paths
            Assert.True(ReleaseUpdater.IsWingetInstall(@"C:\Users\me\AppData\Local\Microsoft\WinGet\Packages\Real-Fruit-Snacks.certapi_abc\certapi.exe"));
            Assert.True(ReleaseUpdater.IsWingetInstall(@"C:\Users\me\AppData\Local\Microsoft\WinGet\Links\certapi.exe"));
            Assert.False(ReleaseUpdater.IsWingetInstall(@"C:\tools\certapi\certapi.exe"));
        }
        finally { try { Directory.Delete(tempDir, true); } catch { } }
    }

    [Fact]
    public async Task Mcp_safe_mode_blocks_mutating_tools_and_allows_reads()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var client = new ApiClient();

        string rpc = string.Join("\n",
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""",
            $$$$"""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_request","arguments":{"method":"POST","url":"{{{{mock.BaseUrl}}}}ok"}}}""",
            $$$$"""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_request","arguments":{"method":"GET","url":"{{{{mock.BaseUrl}}}}ok"}}}""",
            $$$$"""{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"grpc_call","arguments":{"address":"{{{{mock.BaseUrl}}}}","method":"S/M"}}}""",
            $$$$"""{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ws_exchange","arguments":{"url":"ws://127.0.0.1:{{{{mock.Port}}}}/ws","messages":["hi"]}}}"""
        ) + "\n";

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["--safe-mode", "mcp", "--allow", "127.0.0.1"],
            new StringReader(rpc), stdout, stderr, services: CreateServices(client));

        Assert.Equal(ExitCodes.Ok, exit);
        var responses = stdout.ToString()
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => JsonDocument.Parse(line))
            .ToList();

        try
        {
            var r2 = responses.Single(d => d.RootElement.GetProperty("id").GetInt32() == 2).RootElement.GetProperty("result");
            Assert.True(r2.GetProperty("isError").GetBoolean());
            Assert.Contains("Safe mode", r2.ToString(), StringComparison.OrdinalIgnoreCase);

            var r3 = responses.Single(d => d.RootElement.GetProperty("id").GetInt32() == 3).RootElement.GetProperty("result");
            Assert.False(r3.TryGetProperty("isError", out var isErr3) && isErr3.GetBoolean());

            var r4 = responses.Single(d => d.RootElement.GetProperty("id").GetInt32() == 4).RootElement.GetProperty("result");
            Assert.True(r4.GetProperty("isError").GetBoolean());

            var r5 = responses.Single(d => d.RootElement.GetProperty("id").GetInt32() == 5).RootElement.GetProperty("result");
            Assert.True(r5.GetProperty("isError").GetBoolean());
        }
        finally
        {
            foreach (var d in responses) d.Dispose();
        }
    }
}
