using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using ApiTester.Grpc;

namespace ApiTester.Tests;

public class MoonshotPhaseTwentyOneTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p21-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static CliServices CreateServices(string dir, bool safeMode = false) => new()
    {
        WorkingDirectory = dir,
        LiveStatePath = Path.Combine(dir, "live.json"),
        UserConfigPath = null,
        SafeMode = safeMode,
        IsGuiRunning = () => false
    };

    private static JsonDocument RunMcpSession(McpServer server, params string[] jsonRpcLines)
    {
        string inputText = string.Join("\n", jsonRpcLines) + "\n";
        using var input = new StringReader(inputText);
        var output = new StringWriter();
        var log = new StringWriter();
        server.Run(input, output, log, CancellationToken.None);
        var lines = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.NotEmpty(lines);
        return JsonDocument.Parse(lines[^1]);
    }

    private static string CallToolReq(int id, string name, string argsJson) =>
        $"{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{argsJson}}}}}";

    private static string InitReq(int id = 1) =>
        $"{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{{}},\"clientInfo\":{{\"name\":\"test\",\"version\":\"1.0\"}}}}}}";

    [Fact]
    public async Task Mcp_dlp_read_only_path_canonicalization_and_startup_regex_validation_hold()
    {
        string dir = NewTempDir();
        try
        {
            // 1. Startup --redact-regex rejects lookarounds, backreferences, and syntax errors with exit 2
            var badPatterns = new[] { "(?=secret)", @"(\w+)\1", "[unclosed" };
            foreach (string pat in badPatterns)
            {
                var errOut = new StringWriter();
                int rc = CliApp.Run(["mcp", "--allow", "127.0.0.1", "--redact-regex", pat],
                    TextReader.Null, new StringWriter(), errOut, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Usage, rc);
                Assert.Contains("NonBacktracking", errOut.ToString());
            }

            // 2. Path canonicalization blocks %61dmin, ../admin, %2e%2e, %2f, %5c, //admin, /ADMIN, and unallowed paths
            var pathPolicy = McpDlpPolicy.Create(new McpDlpOptions
            {
                ReadOnly = true,
                AllowPaths = ["/v1/**"],
                DenyPaths = ["/v1/admin/**"]
            });
            Assert.Null(pathPolicy.CheckPath("http://127.0.0.1/v1/orders/42"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/admin"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/admin/users"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/ADMIN/users"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/%61dmin/users"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/public/../admin/users"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/public/%2e%2e/admin/users"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1//admin/users"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/a%2fb"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v1/a%5cb"));
            Assert.NotNull(pathPolicy.CheckPath("http://127.0.0.1/v2/orders"));

            // 3. Comprehensive --read-only across HTTP, GraphQL query vs mutation, grpc_call, ws_exchange, cors_check, diff_env
            var scenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/v1/orders" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true}" } },
                    { "match": { "method": "POST", "path": "/v1/graphql" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"data\":{\"ping\":\"pong\"}}" } }
                  ]
                }
                """);
            await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);

            var (tools, resources) = McpCommand.Build(
                cert: null,
                allow: new HostAllowlist(["127.0.0.1"]),
                insecure: false,
                timeout: 10,
                includeLocalMachine: false,
                workspace: null,
                noAutoToken: true,
                services: CreateServices(dir),
                stderr: TextWriter.Null,
                overrides: new TransportOverrides(),
                protoset: null,
                notifier: null,
                maxBody: McpCommand.DefaultMaxBody,
                dlpPolicy: pathPolicy);
            var server = new McpServer(tools, "3.0.0", resources);

            // GET /v1/orders allowed
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "send_request", $"{{\"method\":\"GET\",\"url\":\"{srv.BaseUrl}v1/orders\"}}")))
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // POST /v1/orders blocked by --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "send_request", $"{{\"method\":\"POST\",\"url\":\"{srv.BaseUrl}v1/orders\",\"body\":\"{{}}\"}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // GET /v1/%61dmin blocked by path canonicalization
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "send_request", $"{{\"method\":\"GET\",\"url\":\"{srv.BaseUrl}v1/%61dmin/users\"}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // GraphQL query ALLOWED under --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "graphql_query", $"{{\"url\":\"{srv.BaseUrl}v1/graphql\",\"query\":\"query {{ ping }}\"}}")))
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // GraphQL mutation BLOCKED under --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "graphql_query", $"{{\"url\":\"{srv.BaseUrl}v1/graphql\",\"query\":\"mutation {{ deleteAll }}\"}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // grpc_call BLOCKED under --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "grpc_call", $"{{\"address\":\"{srv.BaseUrl}\",\"method\":\"Svc/Call\"}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // ws_exchange with outbound messages BLOCKED under --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "ws_exchange", $"{{\"url\":\"ws://127.0.0.1:{srv.Port}/v1/ws\",\"messages\":[\"hi\"]}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // cors_check with sendActual=true on POST BLOCKED under --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "cors_check", $"{{\"url\":\"{srv.BaseUrl}v1/orders\",\"origin\":\"https://app.corp\",\"method\":\"POST\",\"sendActual\":true}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // diff_env with includeMutations=true BLOCKED under --read-only
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "diff_env", $"{{\"leftUrl\":\"{srv.BaseUrl}\",\"rightUrl\":\"{srv.BaseUrl}\",\"paths\":[\"/v1/orders\"],\"includeMutations\":true}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Mcp_dlp_redaction_and_summarize_above_lru_hold_across_tools_and_resources()
    {
        string dir = NewTempDir();
        try
        {
            // Build a large JSON payload (> 512 bytes) containing PII (SSN, Luhn-valid CC, Luhn-invalid ID, email, JWT, custom code)
            var items = new JsonArray();
            for (int i = 0; i < 12; i++)
            {
                items.Add(new JsonObject
                {
                    ["id"] = i,
                    ["email"] = $"user{i}@corp.internal",
                    ["ssn"] = "123-45-6789",
                    ["card"] = "4532-0151-1283-0366",       // Luhn-valid Visa
                    ["orderRef"] = "4532-0151-1283-0367",   // Luhn-invalid (must NOT be redacted as CC)
                    ["empCode"] = "CORP-998877",
                    ["jwt"] = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyIn0."
                });
            }
            string bigBody = new JsonObject { ["items"] = items }.ToJsonString();

            var scenario = MockScenario.Parse($$"""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/v1/records" },
                      "respond": {
                        "status": 200,
                        "headers": {
                          "Content-Type": "application/json",
                          "Set-Cookie": "sid=COOKIE_LEAK_77; HttpOnly",
                          "X-Note": "Bearer HEADER_TOK_88"
                        },
                        "body": {{JsonSerializer.Serialize(bigBody)}}
                      }
                    }
                  ]
                }
                """);
            await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);

            // Workspace with an environment variable containing an email/custom code to verify resources/read central DLP
            var state = new AppState();
            var env = new ApiEnvironment { Name = "corp" };
            env.Variables.Add(new Variable { Key = "owner", Value = "admin@corp.internal CORP-112233", Secret = false });
            state.Environments.Add(env);
            string wsPath = Path.Combine(dir, "ws.json");
            state.SaveTo(wsPath);

            var dlp = McpDlpPolicy.Create(new McpDlpOptions
            {
                RedactPii = true,
                RedactRegexPatterns = ["CORP-[0-9]{6}"],
                SummarizeAboveBytes = 512
            });

            var (tools, resources) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
                includeLocalMachine: false, workspace: wsPath, noAutoToken: true,
                services: CreateServices(dir), stderr: TextWriter.Null,
                overrides: new TransportOverrides(), protoset: null, notifier: null,
                maxBody: McpCommand.DefaultMaxBody, dlpPolicy: dlp);
            var server = new McpServer(tools, "3.0.0", resources, outputTransform: dlp.RedactOutput);

            // 1. send_request triggers --summarize-above AND redacts ALL PII/secrets BEFORE caching!
            string handle;
            using (var doc = RunMcpSession(server, InitReq(), CallToolReq(2, "send_request", $"{{\"url\":\"{srv.BaseUrl}v1/records\"}}")))
            {
                string raw = doc.RootElement.GetRawText();
                Assert.DoesNotContain("123-45-6789", raw);
                Assert.DoesNotContain("4532-0151-1283-0366", raw);
                Assert.DoesNotContain("user0@corp.internal", raw);
                Assert.DoesNotContain("CORP-998877", raw);
                Assert.DoesNotContain("COOKIE_LEAK_77", raw);
                Assert.DoesNotContain("HEADER_TOK_88", raw);
                Assert.DoesNotContain("eyJhbGciOiJub25lIn0", raw);
                Assert.Contains("4532-0151-1283-0367", raw); // Luhn-invalid ref preserved!

                var sc = doc.RootElement.GetProperty("result").GetProperty("structuredContent");
                Assert.True(sc.GetProperty("summarized").GetBoolean());
                Assert.Equal(12, sc.GetProperty("itemCount").GetInt32());
                handle = sc.GetProperty("handle").GetString()!;
                Assert.StartsWith("resp_", handle);
            }

            // 2. query_response paginates cleanly and NEVER surfaces unredacted PII
            using (var qDoc = RunMcpSession(server, InitReq(), CallToolReq(3, "query_response", $"{{\"handle\":\"{handle}\",\"select\":\"items\",\"offset\":5,\"limit\":3}}")))
            {
                string raw = qDoc.RootElement.GetRawText();
                Assert.DoesNotContain("123-45-6789", raw);
                Assert.DoesNotContain("4532-0151-1283-0366", raw);
                Assert.DoesNotContain("user5@corp.internal", raw);
                Assert.DoesNotContain("CORP-998877", raw);
                var sc = qDoc.RootElement.GetProperty("result").GetProperty("structuredContent");
                Assert.Equal(12, sc.GetProperty("totalItems").GetInt32());
                Assert.Equal(3, sc.GetProperty("returned").GetInt32());
                Assert.True(sc.GetProperty("hasMore").GetBoolean());
                Assert.Equal(5, sc.GetProperty("items")[0].GetProperty("id").GetInt32());
            }

            // 3. Central DLP also scrubs resources/read!
            string readResReq = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/read\",\"params\":{\"uri\":\"certapi://environments/corp\"}}";
            using (var rDoc = RunMcpSession(server, InitReq(), readResReq))
            {
                string raw = rDoc.RootElement.GetRawText();
                Assert.DoesNotContain("admin@corp.internal", raw);
                Assert.DoesNotContain("CORP-112233", raw);
                Assert.Contains("[REDACTED_EMAIL]", raw);
                Assert.Contains("[REDACTED_CUSTOM]", raw);
            }

            // 4. LRU eviction keeps cache <= 16 entries
            var lru = new McpResponseCache();
            string firstHandle = "";
            for (int i = 0; i < 20; i++)
            {
                string h = lru.Store("{\"x\":" + i + "}", 16);
                if (i == 0) firstHandle = h;
            }
            Assert.Equal(McpResponseCache.MaxEntries, lru.Count);
            Assert.False(lru.Query(firstHandle, "$", 0, 10).Found);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Mcp_pinned_cassette_openapi_new_tools_and_zero_host_file_read_hold()
    {
        string dir = NewTempDir();
        try
        {
            string openApiJson = """
                {
                  "openapi": "3.0.3",
                  "info": { "title": "Orders API", "version": "1.2.0" },
                  "servers": [ { "url": "https://orders.corp" } ],
                  "components": {
                    "schemas": {
                      "Order": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                          "id": { "type": "string" },
                          "amount": { "type": "number" }
                        }
                      }
                    }
                  },
                  "paths": {
                    "/v1/orders/{id}": {
                      "get": {
                        "operationId": "getOrder",
                        "parameters": [ { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } } ],
                        "responses": {
                          "200": { "description": "ok", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Order" } } } }
                        }
                      }
                    }
                  }
                }
                """;
            string oaPath = Path.Combine(dir, "orders.json");
            File.WriteAllText(oaPath, openApiJson);

            var casDoc = new CassetteDocument
            {
                Entries =
                [
                    new CassetteEntry
                    {
                        Index = 0, Protocol = "http1", Method = "GET", Url = "https://orders.corp/v1/orders",
                        StatusCode = 200, ResponseContentType = "application/json",
                        ResponseBody = "{\"id\":\"o1\",\"total\":42}"
                    }
                ]
            };
            string casPath = Path.Combine(dir, "orders.certsnap");
            CassetteArchive.Save(casDoc, casPath);

            // McpHostConfig absolutizes --cassette and --openapi in --print-config
            string hostJson = McpHostConfig.Render("claude", ["--allow", "orders.corp", "--cassette", "orders.certsnap", "--openapi", "orders.json"], null, dir);
            Assert.Contains(Path.GetFullPath(casPath).Replace("\\", "\\\\"), hostJson);
            Assert.Contains(Path.GetFullPath(oaPath).Replace("\\", "\\\\"), hostJson);

            var gqlSc = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "POST", "path": "/graphql" },
                      "respond": {
                        "status": 200,
                        "headers": { "Content-Type": "application/json" },
                        "body": "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"kind\":\"OBJECT\",\"name\":\"Query\",\"fields\":[{\"name\":\"health\",\"args\":[],\"type\":{\"kind\":\"NON_NULL\",\"name\":null,\"ofType\":{\"kind\":\"SCALAR\",\"name\":\"String\"}}}]}]}}}"
                      }
                    }
                  ]
                }
                """);
            await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: gqlSc);

            var (tools, resources) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
                includeLocalMachine: false, workspace: null, noAutoToken: true,
                services: CreateServices(dir), stderr: TextWriter.Null,
                overrides: new TransportOverrides(), protoset: null, notifier: null,
                maxBody: McpCommand.DefaultMaxBody, dlpPolicy: McpDlpPolicy.None,
                pinnedCassette: casDoc, pinnedOpenApiJson: openApiJson);
            var server = new McpServer(tools, "3.0.0", resources);

            // 1. inspect_auth decodes JWT offline
            string jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsImV4cCI6NDAwMDAwMDAwMH0.c2ln";
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(2, "inspect_auth", $"{{\"value\":\"{jwt}\"}}")))
            {
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
                Assert.Contains("user1", r.RootElement.GetRawText());
            }

            // 2. cert_health rejects @file (zero host file reads) and runs store-only cleanly
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(3, "cert_health", "{\"targets\":[\"@C:/secret.txt\"]}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(4, "cert_health", "{}")))
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            // 3. graphql_introspect renders SDL cleanly
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(5, "graphql_introspect", $"{{\"url\":\"{srv.BaseUrl}graphql\",\"sdl\":true}}")))
            {
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
                Assert.Contains("type Query", r.RootElement.GetProperty("result").GetProperty("structuredContent").GetProperty("sdl").GetString());
            }

            // 4. cassette_inspect reads pinned cassette
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(6, "cassette_inspect", "{\"entry\":0}")))
            {
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
                Assert.Contains("/v1/orders", r.RootElement.GetRawText());
            }

            // 5. export_sdk works for pinned_openapi, pinned_cassette, inline_proto — and inline_proto rejects disk imports!
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(7, "export_sdk", "{\"language\":\"csharp\",\"source\":\"pinned_openapi\"}")))
            {
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
                string code = r.RootElement.GetProperty("result").GetProperty("structuredContent").GetProperty("code").GetString()!;
                Assert.Contains("GetOrderAsync", code);
            }
            string evilProto = "syntax = \"proto3\"; import \"nonexistent_host_file.proto\"; message X { string a = 1; }";
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(8, "export_sdk", $"{{\"language\":\"typescript\",\"source\":\"inline_proto\",\"content\":{JsonSerializer.Serialize(evilProto)}}}")))
                Assert.True(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());

            string goodProto = "syntax = \"proto3\"; package demo; service Ping { rpc Check (PingReq) returns (PingResp); } message PingReq { string name = 1; } message PingResp { bool ok = 1; }";
            using (var r = RunMcpSession(server, InitReq(), CallToolReq(9, "export_sdk", $"{{\"language\":\"python\",\"source\":\"inline_proto\",\"content\":{JsonSerializer.Serialize(goodProto)}}}")))
            {
                Assert.False(r.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
                string code = r.RootElement.GetProperty("result").GetProperty("structuredContent").GetProperty("code").GetString()!;
                Assert.Contains("def ping_check", code);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Export_sdk_cli_and_code_injection_sanitization_hold_across_csharp_typescript_python()
    {
        string dir = NewTempDir();
        try
        {
            // Adversarial OpenAPI with code-injection payloads in title, operationId, summary, path, parameter, and field names
            string adversarialOpenApi = """
                {
                  "openapi": "3.0.3",
                  "info": {
                    "title": "Evil\"; Process.Start(\"calc\"); //\nApi",
                    "version": "1.0 */ import os; os.system('pwn') /*"
                  },
                  "servers": [ { "url": "https://api.corp.test/\" + evil()" } ],
                  "components": {
                    "schemas": {
                      "class": {
                        "type": "object",
                        "properties": {
                          "return": { "type": "string" },
                          "123bad\"field\nbreak": { "type": "integer" },
                          "None": { "type": "boolean" }
                        }
                      }
                    }
                  },
                  "paths": {
                    "/items/{async}": {
                      "post": {
                        "operationId": "def\"; eval('x'); //",
                        "summary": "Break */ \n import subprocess",
                        "parameters": [
                          { "name": "async", "in": "path", "required": true, "schema": { "type": "string" } },
                          { "name": "from", "in": "query", "schema": { "type": "string" } }
                        ],
                        "requestBody": {
                          "content": { "application/json": { "schema": { "$ref": "#/components/schemas/class" } } }
                        },
                        "responses": {
                          "200": { "description": "ok", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/class" } } } }
                        }
                      }
                    }
                  }
                }
                """;
            string oaFile = Path.Combine(dir, "adv.json");
            File.WriteAllText(oaFile, adversarialOpenApi);

            foreach (string lang in SdkGenerator.Languages)
            {
                string outFile = Path.Combine(dir, $"sdk_{lang}.txt");
                int rc = CliApp.Run(["export", "sdk", lang, "--from-openapi", oaFile, "-o", outFile],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, rc);
                string code = File.ReadAllText(outFile);

                // No raw unescaped newline/comment breakout or bare code execution outside escaped strings/comments
                Assert.DoesNotContain("\nimport subprocess", code);
                Assert.DoesNotContain("\n import subprocess", code);
                Assert.DoesNotContain("*/ import os", code);
                Assert.DoesNotContain("\nApi", code);
                Assert.DoesNotContain("public sealed record class\n", code);
                Assert.DoesNotContain("class class:", code);
                Assert.DoesNotContain("def None(", code);
            }

            // Also verify CLI export sdk --from-proto with local import + --from-cassette
            string commonProto = Path.Combine(dir, "common.proto");
            string svcProto = Path.Combine(dir, "svc.proto");
            File.WriteAllText(commonProto, "syntax = \"proto3\"; package acme; message Id { string value = 1; }");
            File.WriteAllText(svcProto, "syntax = \"proto3\"; package acme; import \"common.proto\"; service Store { rpc Get (Id) returns (Item); } message Item { Id id = 1; int64 count = 2; }");

            var tsOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["export", "sdk", "typescript", "--from-proto", svcProto, "--proto-path", dir],
                tsOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("export interface Item", tsOut.ToString());
            Assert.Contains("async storeGet(", tsOut.ToString());

            // Cassette -> Python SDK
            var cas = new CassetteDocument
            {
                Entries =
                [
                    new CassetteEntry
                    {
                        Index = 0, Protocol = "http1", Method = "GET", Url = "https://api.corp/v1/users?limit=10",
                        StatusCode = 200, ResponseContentType = "application/json",
                        ResponseBody = "{\"users\":[{\"id\":\"u1\",\"active\":true}]}"
                    }
                ]
            };
            string casFile = Path.Combine(dir, "api.certsnap");
            CassetteArchive.Save(cas, casFile);
            var pyOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["export", "sdk", "python", "--from-cassette", casFile],
                pyOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("ssl.create_default_context", pyOut.ToString());
            Assert.Contains("def get_v1_users(", pyOut.ToString());
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
