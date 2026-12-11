using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

public sealed class McpMoonshotTests
{
    private static CliServices TestServices(string? workspacePath = null) => new()
    {
        ListCertificates = _ => Array.Empty<CertificateInfo>(),
        FindCertificate = _ => null,
        LiveStatePath = workspacePath ?? Path.Combine(Path.GetTempPath(), $"certapi-mcp-test-{Guid.NewGuid():N}.json"),
        UserConfigPath = null,
        Environment = _ => null
    };

    private static McpServer CreateServer(
        HostAllowlist? allow = null,
        McpDlpPolicy? dlp = null,
        McpBudgetOptions? budget = null,
        McpAuditLog? auditLog = null,
        string? recordCassettePath = null,
        string? workspace = null,
        CliServices? services = null,
        McpNotifier? notifier = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        var svc = services ?? TestServices();
        var n = notifier ?? new McpNotifier();
        var built = McpCommand.BuildFull(
            cert: null,
            allow: allow ?? new HostAllowlist(new[] { "127.0.0.1", "localhost" }),
            insecure: true,
            timeout: 15,
            includeLocalMachine: false,
            workspace: workspace,
            noAutoToken: true,
            services: svc,
            stderr: TextWriter.Null,
            overrides: new TransportOverrides(),
            protoset: null,
            notifier: n,
            maxBody: McpCommand.DefaultMaxBody,
            dlpPolicy: dlp,
            budgetOptions: budget,
            auditLog: auditLog,
            recordCassettePath: recordCassettePath,
            utcNow: utcNow);

        return new McpServer(
            built.Tools,
            "3.0.0",
            built.Resources,
            n,
            outputTransform: dlp is { HasRedaction: true } ? dlp.RedactOutput : null,
            resourceTemplates: built.ResourceTemplates,
            prompts: built.Prompts,
            completionProvider: built.CompletionProvider);
    }

    [Fact]
    public void EmbeddedWiki_lists_chapters_resolves_slugs_and_searches_offline()
    {
        var chapters = EmbeddedWiki.ListChapters();
        Assert.NotEmpty(chapters);
        Assert.Contains(chapters, c => c.Slug == "20-MCP-Server");
        Assert.Contains(chapters, c => c.Slug == "21-CLI-Reference");

        Assert.True(EmbeddedWiki.TryGetChapter("20-MCP-Server", out var info, out string md));
        Assert.Equal("20-MCP-Server", info.Slug);
        Assert.Contains("certapi mcp", md, StringComparison.OrdinalIgnoreCase);

        // Numeric shorthand and index alias
        Assert.True(EmbeddedWiki.TryGetChapter("20", out var byNum, out _));
        Assert.Equal("20-MCP-Server", byNum.Slug);
        Assert.True(EmbeddedWiki.TryGetChapter("index", out var idx, out _));
        Assert.Equal("00-Table-of-Contents", idx.Slug);

        // Reject traversal / invalid slugs
        Assert.False(EmbeddedWiki.TryGetChapter("../README", out _, out _));
        Assert.False(EmbeddedWiki.TryGetChapter("20/../../etc", out _, out _));

        var hits = EmbeddedWiki.Search("doctor --ja4", limit: 5);
        Assert.NotEmpty(hits);
        Assert.All(hits, h => Assert.StartsWith("certapi://wiki/", h.Uri, StringComparison.Ordinal));
    }

    [Fact]
    public void Prompts_resource_templates_and_completions_work_across_both_protocol_eras()
    {
        var server = CreateServer();

        // Handshake-era initialize advertises prompts, resources, completions, tools, logging
        var init = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}""")!)!;
        var caps = init["result"]!["capabilities"]!.AsObject();
        Assert.NotNull(caps["prompts"]);
        Assert.NotNull(caps["resources"]);
        Assert.NotNull(caps["completions"]);

        // prompts/list & prompts/get
        var plist = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"prompts/list"}""")!)!;
        var prompts = plist["result"]!["prompts"]!.AsArray();
        Assert.True(prompts.Count >= 6);
        Assert.Contains(prompts, p => p!["name"]!.GetValue<string>() == "triage_mtls_failure");

        var pget = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"triage_mtls_failure","arguments":{"url":"https://api.corp/health"}}}""")!)!;
        string promptText = pget["result"]!["messages"]![0]!["content"]!["text"]!.GetValue<string>();
        Assert.Contains("https://api.corp/health", promptText);
        Assert.Contains("certapi://session/policy", promptText);

        // Missing required arg returns JSON-RPC InvalidParams (-32602)
        var pmiss = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"triage_mtls_failure","arguments":{}}}""")!)!;
        Assert.Equal(-32602, pmiss["error"]!["code"]!.GetValue<int>());

        // resources/templates/list and reading certapi://wiki/20-MCP-Server
        var tlist = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}""")!)!;
        var templates = tlist["result"]!["resourceTemplates"]!.AsArray();
        Assert.Contains(templates, t => t!["uriTemplate"]!.GetValue<string>() == "certapi://wiki/{slug}");

        var wikiRead = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"certapi://wiki/20-MCP-Server"}}""")!)!;
        Assert.Equal("text/markdown", wikiRead["result"]!["contents"]![0]!["mimeType"]!.GetValue<string>());
        Assert.Contains("certapi mcp", wikiRead["result"]!["contents"]![0]!["text"]!.GetValue<string>());

        // completion/complete on wiki slug and prompt language (also tested under 2026-07-28 modern era)
        var comp = JsonNode.Parse(server.HandleLine("""
            {"jsonrpc":"2.0","id":7,"method":"completion/complete","params":{
              "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},
              "ref":{"type":"ref/resource","uri":"certapi://wiki/{slug}"},
              "argument":{"name":"slug","value":"20"}}}
            """)!)!;
        Assert.Equal("complete", comp["result"]!["resultType"]!.GetValue<string>());
        var values = comp["result"]!["completion"]!["values"]!.AsArray().Select(v => v!.GetValue<string>()).ToList();
        Assert.Contains("20-MCP-Server", values);

        var langComp = JsonNode.Parse(server.HandleLine("""
            {"jsonrpc":"2.0","id":8,"method":"completion/complete","params":{
              "ref":{"type":"ref/prompt","name":"generate_typed_client"},
              "argument":{"name":"language","value":"ty"}}}
            """)!)!;
        Assert.Equal("typescript", langComp["result"]!["completion"]!["values"]![0]!.GetValue<string>());
    }

    [Fact]
    public void Sandbox_resources_and_wiki_search_expose_live_policy_and_stats()
    {
        var dlp = McpDlpPolicy.Create(new McpDlpOptions { ReadOnly = true, RedactPii = true, DenyPaths = ["/admin/**"] });
        var budget = new McpBudgetOptions { MaxCalls = 5, DryRun = true };
        var server = CreateServer(dlp: dlp, budget: budget);

        var policyResp = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"certapi://session/policy"}}""")!)!;
        var policy = JsonNode.Parse(policyResp["result"]!["contents"]![0]!["text"]!.GetValue<string>())!;
        Assert.True(policy["readOnly"]!.GetValue<bool>());
        Assert.True(policy["dryRun"]!.GetValue<bool>());
        Assert.Equal(5, policy["budget"]!["maxCalls"]!.GetValue<int>());

        var searchResp = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"certapi doctor","limit":3}}}""")!)!;
        Assert.False(searchResp["result"]!["isError"]!.GetValue<bool>());
        Assert.NotEmpty(searchResp["result"]!["structuredContent"]!["results"]!.AsArray());

        var statsResp = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"certapi://session/stats"}}""")!)!;
        var stats = JsonNode.Parse(statsResp["result"]!["contents"]![0]!["text"]!.GetValue<string>())!;
        Assert.Equal(1, stats["totalCalls"]!.GetValue<int>());
        Assert.Equal(4, stats["remainingCalls"]!.GetValue<int>());

        var healthResp = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"certapi://certs/health"}}""")!)!;
        var healthJson = healthResp["result"]!["contents"]![0]!["text"]!.GetValue<string>();
        Assert.Contains("checkedUtc", healthJson, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Circuit_breakers_enforce_max_calls_rate_limit_and_byte_budget()
    {
        var clock = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var server = CreateServer(
            budget: new McpBudgetOptions { MaxCalls = 3, RateLimitPerMinute = 2 },
            utcNow: () => clock);

        // Call 1 & 2 succeed
        var r1 = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"mtls","limit":1}}}""")!)!;
        var r2 = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"mtls","limit":1}}}""")!)!;
        Assert.False(r1["result"]!["isError"]!.GetValue<bool>());
        Assert.False(r2["result"]!["isError"]!.GetValue<bool>());

        // Call 3 within same minute hits --rate-limit 2
        var r3 = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"mtls","limit":1}}}""")!)!;
        Assert.True(r3["result"]!["isError"]!.GetValue<bool>());
        Assert.Contains("--rate-limit", r3["result"]!["content"]![0]!["text"]!.GetValue<string>());

        // Advance clock by 61 seconds -> call 3 succeeds (now at maxCalls=3)
        clock = clock.AddSeconds(61);
        var r4 = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"mtls","limit":1}}}""")!)!;
        Assert.False(r4["result"]!["isError"]!.GetValue<bool>());

        // Call 4 hits --max-calls 3, while session_summary stays accessible
        var r5 = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"mtls","limit":1}}}""")!)!;
        Assert.True(r5["result"]!["isError"]!.GetValue<bool>());
        Assert.Contains("--max-calls", r5["result"]!["content"]![0]!["text"]!.GetValue<string>());

        var summary = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"session_summary","arguments":{}}}""")!)!;
        Assert.False(summary["result"]!["isError"]!.GetValue<bool>());
        Assert.Equal(2, summary["result"]!["structuredContent"]!["blockedCalls"]!.GetValue<int>());

        // Byte budget cap
        var budgetServer = CreateServer(budget: new McpBudgetOptions { BudgetBytes = 64 });
        var b1 = JsonNode.Parse(budgetServer.HandleLine("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"doctor","limit":3}}}""")!)!;
        Assert.False(b1["result"]!["isError"]!.GetValue<bool>());
        var b2 = JsonNode.Parse(budgetServer.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"doctor","limit":1}}}""")!)!;
        Assert.True(b2["result"]!["isError"]!.GetValue<bool>());
        Assert.Contains("--budget-bytes", b2["result"]!["content"]![0]!["text"]!.GetValue<string>());
    }

    [Fact]
    public void DryRun_validates_policies_and_redacts_secrets_without_opening_sockets()
    {
        var dlp = McpDlpPolicy.Create(new McpDlpOptions { ReadOnly = true, DenyPaths = ["/admin/**"] });
        var server = CreateServer(
            allow: new HostAllowlist(new[] { "api.corp" }),
            dlp: dlp,
            budget: new McpBudgetOptions { DryRun = true });

        // Allowed GET returns dryRun preview with secret header redacted, zero network call to bogus host
        var ok = JsonNode.Parse(server.HandleLine("""
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
              "name":"send_request",
              "arguments":{"url":"https://api.corp/v1/orders?api_key=SUPERSECRET","headers":{"Authorization":"Bearer TOPSECRET","X-Trace":"abc"}}}}
            """)!)!;
        Assert.False(ok["result"]!["isError"]!.GetValue<bool>());
        string text = ok["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert.Contains("\"dryRun\":true", text);
        Assert.DoesNotContain("TOPSECRET", text);
        Assert.DoesNotContain("SUPERSECRET", text);

        // Policy blocks STILL apply under --dry-run
        var deniedHost = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_request","arguments":{"url":"https://evil.invalid/v1"}}}""")!)!;
        Assert.True(deniedHost["result"]!["isError"]!.GetValue<bool>());

        var deniedPath = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_request","arguments":{"url":"https://api.corp/admin/reset"}}}""")!)!;
        Assert.True(deniedPath["result"]!["isError"]!.GetValue<bool>());

        var deniedMethod = JsonNode.Parse(server.HandleLine("""{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_request","arguments":{"method":"DELETE","url":"https://api.corp/v1/orders/1"}}}""")!)!;
        Assert.True(deniedMethod["result"]!["isError"]!.GetValue<bool>());
    }

    [Fact]
    public void AuditLog_hash_chains_entries_omits_raw_secrets_and_detects_tampering()
    {
        string logPath = Path.Combine(Path.GetTempPath(), $"certapi-mcp-audit-{Guid.NewGuid():N}.jsonl");
        try
        {
            var audit = McpAuditLog.Open(logPath);
            var server = CreateServer(
                allow: new HostAllowlist(new[] { "api.corp" }),
                budget: new McpBudgetOptions { DryRun = true },
                auditLog: audit);

            _ = server.HandleLine("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_request","arguments":{"url":"https://api.corp/v1/x","headers":{"Authorization":"Bearer MY_ULTRA_SECRET_999"}}}}""");
            _ = server.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"audit","limit":2}}}""");

            string rawLog = File.ReadAllText(logPath);
            Assert.DoesNotContain("MY_ULTRA_SECRET_999", rawLog);

            // Offline CLI --verify-audit succeeds
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int code = CliApp.Run(["mcp", "--verify-audit", logPath], TextReader.Null, stdout, stderr, services: TestServices());
            Assert.Equal(ExitCodes.Ok, code);
            Assert.Contains("verified 2 audit entry", stdout.ToString());

            // Tamper line 1 and confirm detection + fail-closed reopen
            string[] lines = File.ReadAllLines(logPath);
            lines[0] = lines[0].Replace("\"send_request\"", "\"tampered_tool\"", StringComparison.Ordinal);
            File.WriteAllLines(logPath, lines);

            var out2 = new StringWriter();
            var err2 = new StringWriter();
            int code2 = CliApp.Run(["mcp", "--verify-audit", logPath], TextReader.Null, out2, err2, services: TestServices());
            Assert.Equal(ExitCodes.Failure, code2);
            Assert.Contains("line 1", err2.ToString());
            Assert.Throws<InvalidDataException>(() => McpAuditLog.Open(logPath));
        }
        finally
        {
            if (File.Exists(logPath)) File.Delete(logPath);
        }
    }

    [Fact]
    public async Task Live_loopback_security_audit_progress_and_cassette_recording_work()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        string cassettePath = Path.Combine(Path.GetTempPath(), $"certapi-mcp-rec-{Guid.NewGuid():N}.certsnap");
        try
        {
            var notifier = new McpNotifier();
            var server = CreateServer(
                allow: new HostAllowlist(new[] { "127.0.0.1" }),
                recordCassettePath: cassettePath,
                notifier: notifier);

            // send_request records redacted cassette
            var send = JsonNode.Parse(server.HandleLine(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{" +
                "\"name\":\"send_request\"," +
                "\"arguments\":{\"url\":\"" + mock.BaseUrl + "/hello?token=SECRET_Q\",\"headers\":{\"Authorization\":\"Bearer SECRET_HDR\"}}}}")!)!;
            Assert.False(send["result"]!["isError"]!.GetValue<bool>());
            Assert.True(File.Exists(cassettePath));

            var doc = CassetteArchive.Load(cassettePath);
            Assert.Single(doc.Entries);
            Assert.False(doc.SecretsIncluded);
            string serialized = CassetteArchive.SerializeJson(doc);
            Assert.DoesNotContain("SECRET_HDR", serialized);
            Assert.DoesNotContain("SECRET_Q", serialized);

            // security_audit with _meta.progressToken emits real notifications/progress
            var (notes, respLine) = server.ServeSingleLine(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{" +
                "\"_meta\":{\"progressToken\":\"audit-prog-1\"}," +
                "\"name\":\"security_audit\"," +
                "\"arguments\":{\"url\":\"" + mock.BaseUrl + "/hello\",\"skipLegacyTlsProbe\":true}}}",
                CancellationToken.None);
            Assert.NotNull(respLine);
            Assert.Contains(notes, n => n.Contains("\"notifications/progress\"", StringComparison.Ordinal) && n.Contains("\"audit-prog-1\"", StringComparison.Ordinal));
            var auditResp = JsonNode.Parse(respLine!)!;
            Assert.False(auditResp["result"]!["isError"]!.GetValue<bool>());

            // Under --read-only, security_audit probePq=true is refused
            var roServer = CreateServer(
                allow: new HostAllowlist(new[] { "127.0.0.1" }),
                dlp: McpDlpPolicy.Create(new McpDlpOptions { ReadOnly = true }));
            var roBlocked = JsonNode.Parse(roServer.HandleLine(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{" +
                "\"name\":\"security_audit\"," +
                "\"arguments\":{\"url\":\"" + mock.BaseUrl + "/hello\",\"probePq\":true}}}")!)!;
            Assert.True(roBlocked["result"]!["isError"]!.GetValue<bool>());
            Assert.Contains("--read-only", roBlocked["result"]!["content"]![0]!["text"]!.GetValue<string>());
        }
        finally
        {
            if (File.Exists(cassettePath)) File.Delete(cassettePath);
        }
    }

    [Fact]
    public async Task Streamable_HTTP_transport_enforces_auth_host_origin_and_SSE()
    {
        var server = CreateServer();
        string token = "test-bearer-token-9f8e7d6c";
        await using var httpServer = new McpHttpServer(server, port: 0, bearerToken: token);
        httpServer.Start();

        using var client = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{httpServer.Port}") };

        // Health endpoint
        var health = await client.GetAsync("/mcp/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Contains("streamable-http", await health.Content.ReadAsStringAsync());

        // Missing auth -> 401
        using var noAuthReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""", Encoding.UTF8, "application/json")
        };
        var unauth = await client.SendAsync(noAuthReq);
        Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

        // Cross-site Origin -> 403
        using var badOriginReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""", Encoding.UTF8, "application/json")
        };
        badOriginReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        badOriginReq.Headers.Add("Origin", "https://evil.example");
        var badOrigin = await client.SendAsync(badOriginReq);
        Assert.Equal(HttpStatusCode.Forbidden, badOrigin.StatusCode);

        // Non-loopback Host header (DNS rebinding) -> 403 via raw TCP
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, httpServer.Port);
            using var s = tcp.GetStream();
            byte[] rawReq = Encoding.ASCII.GetBytes(
                "POST /mcp HTTP/1.1\r\nHost: rebind.attacker.example\r\nAuthorization: Bearer " + token +
                "\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            await s.WriteAsync(rawReq);
            using var reader = new StreamReader(s, Encoding.ASCII);
            string? statusLine = await reader.ReadLineAsync();
            Assert.NotNull(statusLine);
            Assert.Contains("403", statusLine);
        }

        // Valid JSON POST /mcp -> 200 with Mcp-Session-Id
        using var okReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""", Encoding.UTF8, "application/json")
        };
        okReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var okResp = await client.SendAsync(okReq);
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        Assert.True(okResp.Headers.TryGetValues("Mcp-Session-Id", out var sids));
        Assert.Equal(httpServer.SessionId, sids!.Single());
        Assert.Contains("security_audit", await okResp.Content.ReadAsStringAsync());

        // SSE response when Accept: text/event-stream is sent
        using var sseReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"mtls","limit":1}}}""", Encoding.UTF8, "application/json")
        };
        sseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        sseReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        var sseResp = await client.SendAsync(sseReq);
        Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);
        Assert.Equal("text/event-stream", sseResp.Content.Headers.ContentType?.MediaType);
        Assert.Contains("event: message\ndata: ", await sseResp.Content.ReadAsStringAsync());

        // Notification -> 202 Accepted
        using var notifReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","method":"notifications/initialized"}""", Encoding.UTF8, "application/json")
        };
        notifReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var notifResp = await client.SendAsync(notifReq);
        Assert.Equal(HttpStatusCode.Accepted, notifResp.StatusCode);
    }

    [Fact]
    public void PrintConfig_supports_codex_windsurf_zed_antigravity_http_and_preset_self_check()
    {
        string codex = McpHostConfig.Render("codex", ["--allow", "api.corp", "--preset", "safe"], @"C:\tools\certapi.exe", @"C:\work");
        Assert.Contains("[mcp_servers.certapi]", codex);
        Assert.Contains("command = \"C:\\\\tools\\\\certapi.exe\"", codex);
        Assert.Contains("\"--preset\"", codex);

        string codexHttp = McpHostConfig.Render("codex", ["--http", "8833", "--allow", "api.corp"], @"C:\tools\certapi.exe", @"C:\work");
        Assert.Contains("url = \"http://127.0.0.1:8833/mcp\"", codexHttp);
        Assert.Contains("bearer_token_env_var = \"CERTAPI_MCP_TOKEN\"", codexHttp);

        string zed = McpHostConfig.Render("zed", ["--allow", "api.corp", "--audit-log", "logs/mcp.jsonl"], @"C:\tools\certapi.exe", @"C:\work");
        Assert.Contains("\"context_servers\"", zed);
        Assert.Contains("mcp.jsonl", zed);

        string windsurf = McpHostConfig.Render("windsurf", ["--http", "8833", "--allow", "api.corp"], @"C:\tools\certapi.exe", @"C:\work");
        Assert.Contains("http://127.0.0.1:8833/mcp", windsurf);
        Assert.Contains("${CERTAPI_MCP_TOKEN}", windsurf);

        string antigravity = McpHostConfig.Render("antigravity", ["--allow", "api.corp"], @"C:\tools\certapi.exe", @"C:\work");
        Assert.Contains("\"mcpServers\"", antigravity);

        // --http-token is refused in --print-config
        Assert.Throws<CliUsageException>(() =>
            McpHostConfig.Render("claude", ["--http", "8833", "--http-token", "secret"], @"C:\tools\certapi.exe", @"C:\work"));

        // CLI --preset safe --self-check
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(["mcp", "--preset", "safe", "--allow", "api.corp", "--self-check"], TextReader.Null, stdout, stderr, services: TestServices());
        Assert.Equal(ExitCodes.Ok, exit);
        string report = stdout.ToString();
        Assert.Contains("[ok] policy: readOnly=True redactPii=True", report);
        Assert.Contains("maxCalls=100", report);
        Assert.Contains("[ok] rpc-tools:", report);
        Assert.Contains("[ok] rpc-prompts:", report);
        Assert.Contains("[ok] rpc-wiki-search:", report);
    }
}
