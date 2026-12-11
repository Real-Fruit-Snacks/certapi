using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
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

    [Fact]
    public async Task Mcp_sse_read_blocks_same_origin_redirect_to_denied_path()
    {
        var scenario = MockScenario.Parse(JsonSerializer.Serialize(new
        {
            routes = new object[]
            {
                new { match = new { method = "GET", path = "/v1/stream" }, respond = new { status = 302, headers = new Dictionary<string, string> { ["Location"] = "/admin/secret-stream" }, body = "" } },
                new { match = new { method = "GET", path = "/v1/dot-redir" }, respond = new { status = 302, headers = new Dictionary<string, string> { ["Location"] = "/v1/a/../events" }, body = "" } },
                new { match = new { method = "GET", path = "/v1/rel-dot" }, respond = new { status = 302, headers = new Dictionary<string, string> { ["Location"] = "a/../events" }, body = "" } },
                new { match = new { method = "GET", path = "/v1/events" }, respond = new { status = 200, headers = new Dictionary<string, string> { ["Content-Type"] = "text/event-stream" }, body = "data: ALLOWED_EVENT\n\n" } },
                new { match = new { method = "GET", path = "/admin/secret-stream" }, respond = new { status = 200, headers = new Dictionary<string, string> { ["Content-Type"] = "text/event-stream" }, body = "data: ADMIN_ROUTE_LEAK\n\n" } }
            }
        }));
        await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);
        // Also test scheme-relative same-origin redirect `Location: //127.0.0.1:<port>/v1/events`
        using var schemeRelListener = new TcpListener(IPAddress.Loopback, 0);
        schemeRelListener.Start();
        int srPort = ((IPEndPoint)schemeRelListener.LocalEndpoint).Port;
        using var srCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var srTask = Task.Run(async () =>
        {
            for (int i = 0; i < 2 && !srCts.IsCancellationRequested; i++)
            {
                TcpClient c;
                try { c = await schemeRelListener.AcceptTcpClientAsync(srCts.Token); } catch { break; }
                using (c)
                using (var s = c.GetStream())
                {
                    byte[] buf = new byte[2048];
                    int n = await s.ReadAsync(buf, srCts.Token);
                    string reqHead = Encoding.ASCII.GetString(buf, 0, n);
                    string resp = reqHead.StartsWith("GET /v1/start ", StringComparison.Ordinal)
                        ? $"HTTP/1.1 302 Found\r\nLocation: //127.0.0.1:{srPort}/v1/events\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        : "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 21\r\nConnection: close\r\n\r\ndata: SCHEME_REL_OK\n\n";
                    await s.WriteAsync(Encoding.ASCII.GetBytes(resp), srCts.Token);
                }
            }
        });

        string dir = NewTempDir();
        try
        {
            var dlp = McpDlpPolicy.Create(new McpDlpOptions
            {
                AllowPaths = ["/v1/**"],
                DenyPaths = ["/admin/**"]
            });
            var (tools, resources) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
                includeLocalMachine: false, workspace: null, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: null, dlpPolicy: dlp);
            var server = new McpServer(tools, "3.0.0", resources, null,
                outputTransform: dlp.HasRedaction ? dlp.RedactOutput : null);

            // 1. Redirect to denied /admin/secret-stream blocked
            string req = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0", id = 1, method = "tools/call",
                @params = new { name = "sse_read", arguments = new { url = srv.BaseUrl + "v1/stream", maxEvents = 1, seconds = 2 } }
            });
            string raw = server.HandleLine(req)!;
            using (var doc = JsonDocument.Parse(raw))
                Assert.True(doc.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
            Assert.DoesNotContain("ADMIN_ROUTE_LEAK", raw);

            // 2. Dot-segment redirect Location: /v1/a/../events blocked by rawTarget check BEFORE normalization
            string dotReq = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0", id = 2, method = "tools/call",
                @params = new { name = "sse_read", arguments = new { url = srv.BaseUrl + "v1/dot-redir", maxEvents = 1, seconds = 2 } }
            });
            string dotRaw = server.HandleLine(dotReq)!;
            using (var doc = JsonDocument.Parse(dotRaw))
                Assert.True(doc.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
            Assert.Contains("dot-segment", dotRaw);
            Assert.DoesNotContain("ALLOWED_EVENT", dotRaw);

            // 2b. Path-relative dot-segment redirect Location: a/../events blocked pre-normalization
            string relDotReq = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0", id = 22, method = "tools/call",
                @params = new { name = "sse_read", arguments = new { url = srv.BaseUrl + "v1/rel-dot", maxEvents = 1, seconds = 2 } }
            });
            string relDotRaw = server.HandleLine(relDotReq)!;
            using (var doc = JsonDocument.Parse(relDotRaw))
                Assert.True(doc.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
            Assert.Contains("dot-segment", relDotRaw);
            Assert.DoesNotContain("ALLOWED_EVENT", relDotRaw);

            // 3. Valid same-origin scheme-relative redirect Location: //127.0.0.1:<port>/v1/events succeeds
            string srReq = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0", id = 3, method = "tools/call",
                @params = new { name = "sse_read", arguments = new { url = $"http://127.0.0.1:{srPort}/v1/start", maxEvents = 1, seconds = 2 } }
            });
            string srRaw = server.HandleLine(srReq)!;
            using (var doc = JsonDocument.Parse(srRaw))
                Assert.False(doc.RootElement.GetProperty("result").GetProperty("isError").GetBoolean(), srRaw);
            Assert.Contains("SCHEME_REL_OK", srRaw);
        }
        finally
        {
            srCts.Cancel();
            schemeRelListener.Stop();
            try { await srTask; } catch { }
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task Mcp_notifications_and_resources_list_pass_through_central_dlp_redaction()
    {
        var scenario = MockScenario.Parse(JsonSerializer.Serialize(new
        {
            routes = new object[]
            {
                new { match = new { method = "GET", path = "/v1/profile" }, respond = new { status = 200, headers = new Dictionary<string, string> { ["Content-Type"] = "application/json" }, body = "{\"ssn\":\"123-45-6789\",\"code\":\"CORP-998877\"}" } }
            }
        }));
        await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);
        string dir = NewTempDir();
        try
        {
            string ws = Path.Combine(dir, "ws.json");
            var state = new AppState();
            var col = new CollectionNode { Name = "Col", IsFolder = true };
            col.Children.Add(new CollectionNode
            {
                Name = "Me",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = srv.BaseUrl.TrimEnd('/'),
                    Path = "/v1/profile",
                    Assertions =
                    {
                        new AssertionRule { Enabled = true, Target = AssertTarget.BodyText, Op = AssertOp.Equals, Value = "expected-other" }
                    }
                }
            });
            state.Collections.Add(col);
            state.SaveTo(ws);

            var dlp = McpDlpPolicy.Create(new McpDlpOptions
            {
                RedactPii = true,
                RedactRegexPatterns = ["CORP-[0-9]{6}"]
            });
            var notifier = new McpNotifier();
            var (tools, resources) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
                includeLocalMachine: false, workspace: ws, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: notifier, dlpPolicy: dlp);

            // Include a resource with PII in description AND a throwing resource whose exception contains PII
            var resList = resources.ToList();
            resList.Add(new ResourceDef("certapi://test/pii", "Owner alice@corp.internal", "Token CORP-998877 for 123-45-6789", "text/plain", () => "ok"));
            resList.Add(new ResourceDef("certapi://test/fail", "Failing", "Fails with PII", "text/plain",
                () => throw new InvalidOperationException("Failed reading CORP-998877 for 123-45-6789")));
            var server = new McpServer(tools, "3.0.0", resList, notifier, outputTransform: dlp.RedactOutput);

            string rpcInput = string.Join("\n", new[]
            {
                """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""",
                """{"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":"info"}}""",
                """{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}""",
                """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_saved","arguments":{"path":"Col/Me"}}}""",
                """{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"certapi://test/fail"}}"""
            }) + "\n";

            var stdout = new StringWriter();
            server.Run(new StringReader(rpcInput), stdout, new StringWriter(), CancellationToken.None);
            string allOut = stdout.ToString();

            Assert.Contains("notifications/message", allOut);
            Assert.DoesNotContain("123-45-6789", allOut);
            Assert.DoesNotContain("CORP-998877", allOut);
            Assert.DoesNotContain("alice@corp.internal", allOut);
            Assert.Contains("[REDACTED_SSN]", allOut);
            Assert.Contains("[REDACTED]", allOut);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Mcp_dlp_closes_double_brace_prefix_keys_secret_arrays_glob_backtracking_and_control_chars()
    {
        var dlp = McpDlpPolicy.Create(new McpDlpOptions
        {
            AllowPaths = ["/**"],
            RedactPii = true,
            RedactRegexPatterns = ["CORP-[0-9]{6}"]
        });

        string payload = """
            {
              "authorization": "{{Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig 123-45-6789 a@b.com CORP-123456",
              "jwt_wrapped": "{{eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c}}",
              "token": "{{eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c}}",
              "secret": "{{123-45-6789}}",
              "password": "{{CORP-998877}}",
              "api_key": "{{valid_var}}",
              "otp": ["987654", {"code": "NESTED_OTP_3"}],
              "api_keys": ["RAW_SECRET_1", ["RAW_2D_SECRET_1"], {"token": "NESTED_TOK_9", "email": "nested@corp.internal"}],
              "client_secret": {"id": "k1", "value": "RAW_NESTED_OBJ_SECRET"},
              "alice@corp.internal": {"role": "admin"},
              "CORP-998877": "active"
            }
            """;
        string redacted = dlp.RedactOutput(payload);

        Assert.DoesNotContain("eyJhbGci", redacted);
        Assert.DoesNotContain("123-45-6789", redacted);
        Assert.DoesNotContain("a@b.com", redacted);
        Assert.DoesNotContain("CORP-123456", redacted);
        Assert.DoesNotContain("CORP-998877", redacted);
        Assert.DoesNotContain("987654", redacted);
        Assert.DoesNotContain("NESTED_OTP_3", redacted);
        Assert.DoesNotContain("RAW_SECRET_1", redacted);
        Assert.DoesNotContain("RAW_2D_SECRET_1", redacted);
        Assert.DoesNotContain("RAW_NESTED_OBJ_SECRET", redacted);
        Assert.DoesNotContain("NESTED_TOK_9", redacted);
        Assert.DoesNotContain("nested@corp.internal", redacted);
        Assert.DoesNotContain("alice@corp.internal", redacted);
        // Exact clean {{var}} placeholder on a secret key stays intact
        Assert.Contains("{{valid_var}}", redacted);
        // Must remain valid JSON
        using var parsed = JsonDocument.Parse(redacted);
        Assert.Equal(JsonValueKind.Object, parsed.RootElement.ValueKind);

        // Iterative bottom-up DP handles pathological wildcards AND long 14 KiB paths without stack overflow
        var sw = Stopwatch.StartNew();
        Assert.False(McpDlpPolicy.GlobMatches("/**/a/**/a/**/a/**/a/**/z", "/" + new string('a', 120)));
        Assert.False(McpDlpPolicy.GlobMatches("/v1/*a*a*a*a*b", "/v1/" + new string('a', 120)));
        Assert.True(McpDlpPolicy.GlobMatches("/v1/*/items", "/v1/" + new string('a', 14_000) + "/items"));
        Assert.True(McpDlpPolicy.GlobMatches("/v1/**/items", "/v1/" + new string('a', 14_000) + "/items"));
        Assert.False(McpDlpPolicy.GlobMatches("/v1/**/items", "/v1/xitems"));
        Assert.False(McpDlpPolicy.GlobMatches("/v1/pub**/items", "/v1/pubitems"));
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 250, $"GlobMatches took {sw.ElapsedMilliseconds}ms");

        // Anchored ^...$ custom regex must still catch {{CORP-998877}} inside a secret key
        var anchoredDlp = McpDlpPolicy.Create(new McpDlpOptions { RedactRegexPatterns = ["^CORP-[0-9]{6}$"] });
        string anchoredRed = anchoredDlp.RedactOutput("""{"password":"{{CORP-998877}}","api_key":"{{safe_var}}"}""");
        Assert.DoesNotContain("CORP-998877", anchoredRed);
        Assert.Contains("{{safe_var}}", anchoredRed);

        // 14 KiB URL under 16 KiB cap passes without stack overflow; >16 KiB URL rejected by cap
        var longDlp = McpDlpPolicy.Create(new McpDlpOptions { AllowPaths = ["/v1/*/items"] });
        Assert.Null(longDlp.CheckPath("http://127.0.0.1:8080/v1/" + new string('a', 14_000) + "/items"));
        string? tooLongErr = dlp.CheckPath("http://127.0.0.1:8080/v1/" + new string('a', 16_500));
        Assert.NotNull(tooLongErr);
        Assert.Contains("16 KiB", tooLongErr);

        // ASCII control chars (raw and percent-encoded) rejected specifically by control-char check (AllowPaths=["/**"])
        string? rawCtrl = dlp.CheckPath("http://127.0.0.1:8080/ad\tmin");
        string? encCtrl = dlp.CheckPath("http://127.0.0.1:8080/ad%09min");
        string? delCtrl = dlp.CheckPath("http://127.0.0.1:8080/ad%7fmin");
        Assert.NotNull(rawCtrl);
        Assert.Contains("control", rawCtrl, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(encCtrl);
        Assert.Contains("control", encCtrl, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(delCtrl);
        Assert.Contains("control", delCtrl, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Mcp_grpc_and_ws_enforce_path_policy_without_uri_collapse_or_non_root_bypass()
    {
        await using var grpcSrv = await ApiTester.Tests.Grpc.GrpcTestServer.StartAsync(reflection: true);
        string dir = NewTempDir();
        try
        {
            var dlp = McpDlpPolicy.Create(new McpDlpOptions
            {
                AllowPaths = ["/v1/**", "/public.ReadService/**"],
                DenyPaths = ["/admin.AdminService/**", "/grpc.reflection.v1alpha.ServerReflection/**"]
            });
            var (tools, _) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 5,
                includeLocalMachine: false, workspace: null, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: null, dlpPolicy: dlp);
            var grpcCall = tools.First(t => t.Name == "grpc_call");
            var grpcList = tools.First(t => t.Name == "grpc_list");
            var wsExchange = tools.First(t => t.Name == "ws_exchange");

            // 1. grpc_call with non-root path in address (/v1/allowed) trying to call denied service MUST fail
            var badAddr = grpcCall.Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address + "/v1/allowed", method = "admin.AdminService/WipeAll" })).RootElement);
            Assert.True(badAddr.IsError);
            Assert.Contains("without a path", badAddr.Json);

            // 2. grpc_call with bare origin trying to call denied service MUST fail BEFORE reflection/connect
            var deniedSvc = grpcCall.Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address, method = "admin.AdminService/WipeAll" })).RootElement);
            Assert.True(deniedSvc.IsError);
            Assert.Contains("blocked by --deny-path", deniedSvc.Json);

            // 3. grpc_list with --deny-path /grpc.reflection.v1alpha.ServerReflection/** MUST fail BEFORE connecting to live Kestrel
            var deniedList = grpcList.Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address })).RootElement);
            Assert.True(deniedList.IsError);
            Assert.Contains("blocked by --deny-path", deniedList.Json);

            // 4. grpc_list with --allow-path /grpc.reflection.v1alpha.ServerReflection/** MUST succeed against live Kestrel
            var allowReflDlp = McpDlpPolicy.Create(new McpDlpOptions
            {
                AllowPaths = ["/grpc.reflection.v1alpha.ServerReflection/**"]
            });
            var (allowReflTools, _) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 5,
                includeLocalMachine: false, workspace: null, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: null, dlpPolicy: allowReflDlp);
            var allowedList = allowReflTools.First(t => t.Name == "grpc_list")
                .Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address })).RootElement);
            Assert.False(allowedList.IsError, allowedList.Json);
            Assert.Contains("certapi.test.Echo", allowedList.Json);

            // 5. grpc_call with unqualified short service name "Echo/__probe__" against denied service MUST be blocked
            //    by post-resolution gate BEFORE enumerating available methods!
            var denyEchoDlp = McpDlpPolicy.Create(new McpDlpOptions
            {
                AllowPaths = ["/v1/**"],
                DenyPaths = ["/certapi.test.Echo/**"]
            });
            var (denyEchoTools, _) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 5,
                includeLocalMachine: false, workspace: null, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: null, dlpPolicy: denyEchoDlp);
            var probeRes = denyEchoTools.First(t => t.Name == "grpc_call")
                .Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address, method = "Echo/__probe__" })).RootElement);
            Assert.True(probeRes.IsError);
            Assert.Contains("blocked by --deny-path", probeRes.Json);
            Assert.DoesNotContain("Unary", probeRes.Json);

            // 5b. grpc_call with unknown unqualified service "NoSuchService/__probe__" MUST NOT leak denied service names
            var unknownRes = denyEchoTools.First(t => t.Name == "grpc_call")
                .Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address, method = "NoSuchService/__probe__" })).RootElement);
            Assert.True(unknownRes.IsError);
            Assert.DoesNotContain("certapi.test.Echo", unknownRes.Json);

            // 5c. grpc_list with pinned protoset AND address MUST succeed even when reflection is denied (no network reflection needed)
            var pinnedDesc = GrpcDescriptorSet.LoadProtoSource("syntax = \"proto3\"; package p.v1; message Req{} service Ping { rpc Go(Req) returns (Req); }");
            var (pinnedTools, _) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 5,
                includeLocalMachine: false, workspace: null, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: pinnedDesc, notifier: null, dlpPolicy: dlp);
            var pinnedList = pinnedTools.First(t => t.Name == "grpc_list")
                .Handler(JsonDocument.Parse(JsonSerializer.Serialize(new { address = grpcSrv.Address })).RootElement);
            Assert.False(pinnedList.IsError, pinnedList.Json);
            Assert.Contains("p.v1.Ping", pinnedList.Json);

            // 6. ws_exchange with dot-segment traversal MUST fail BEFORE UriBuilder collapses '..'
            var wsDot = wsExchange.Handler(JsonDocument.Parse("""{"url":"ws://127.0.0.1:1/v1/public/../public"}""").RootElement);
            Assert.True(wsDot.IsError);
            Assert.Contains("dot-segment", wsDot.Json);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Mcp_diff_env_supports_allow_path_validates_origin_and_strips_cross_origin_workspace_secrets()
    {
        var capturedHeaders = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    using (var s = client.GetStream())
                    {
                        byte[] buf = new byte[4096];
                        int n = await s.ReadAsync(buf, cts.Token);
                        if (n > 0) capturedHeaders.Add(Encoding.UTF8.GetString(buf, 0, n));
                        byte[] resp = Encoding.UTF8.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}");
                        await s.WriteAsync(resp, cts.Token);
                    }
                });
            }
        });

        string dir = NewTempDir();
        try
        {
            string ws = Path.Combine(dir, "ws.json");
            var state = new AppState();
            var env = new ApiEnvironment { Id = Guid.NewGuid().ToString("N"), Name = "prod" };
            env.Variables.Add(new Variable { Key = "env_secret", Value = "SAVED_ENV_SECRET_777", Secret = true });
            env.Variables.Add(new Variable { Key = " env_trim_sec ", Value = "TRIM_SECRET_444", Secret = true });
            state.Environments.Add(env);
            // Realistic GUI/CLI workspace sets ActiveEnvironmentId to the environment's GUID (Id != Name)!
            state.ActiveEnvironmentId = env.Id;
            var col = new CollectionNode { Name = "Vault", IsFolder = true };
            col.Children.Add(new CollectionNode
            {
                Name = "SecretOp",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = "https://vault.corp.example",
                    Path = "/v1/orders?api_key=SAVED_QUERY_KEY_555&page=1",
                    AuthType = "Bearer",
                    AuthSecret = "SAVED_PROD_BEARER_999",
                    QueryParams = { new ParamRow { Enabled = true, Key = "access_token", Value = "SAVED_QP_TOKEN_666" } },
                    Headers =
                    {
                        new HeaderRow { Enabled = true, Name = "X-Api-Key", Value = "SAVED_API_KEY_888" },
                        new HeaderRow { Enabled = true, Name = "X-Env-Test", Value = "{{env_secret}}" },
                        new HeaderRow { Enabled = true, Name = "X-Trim-Test", Value = "{{env_trim_sec}}" }
                    }
                }
            });
            col.Children.Add(new CollectionNode
            {
                Name = "BaseUrlSecretOp",
                Request = new RequestModel
                {
                    Method = "POST",
                    BaseUrl = "https://vault.corp.example/v1/orders?api_key=BASEURL_QUERY_SECRET_111&page=1",
                    Path = "",
                    Body = "{\"secret\":\"SAVED_BODY_SECRET_333\"}"
                }
            });
            state.Collections.Add(col);
            state.SaveTo(ws);

            var dlp = McpDlpPolicy.Create(new McpDlpOptions { AllowPaths = ["/v1/**"] });
            var (tools, _) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1", "vault.corp.example"]), insecure: false, timeout: 10,
                includeLocalMachine: false, workspace: ws, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: null, dlpPolicy: dlp);
            var diffEnv = tools.First(t => t.Name == "diff_env");
            string baseUrl = $"http://127.0.0.1:{port}";

            // 1. Bare base URL + paths under --allow-path /v1/** MUST succeed (not falsely fail on '/')
            var pathsRes = diffEnv.Handler(JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                leftUrl = baseUrl, rightUrl = baseUrl, paths = new[] { "/v1/orders" }
            })).RootElement);
            Assert.False(pathsRes.IsError, pathsRes.Json);

            // 2. Origin CRLF injection MUST fail
            var badOrigin = diffEnv.Handler(JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                leftUrl = baseUrl, rightUrl = baseUrl, paths = new[] { "/v1/orders" }, origin = "https://a.test\r\nX-Injected: 1"
            })).RootElement);
            Assert.True(badOrigin.IsError);

            // 3. Workspace mode with GUID ActiveEnvironmentId MUST NOT throw CliDataException, and cross-origin
            //    rewrite onto plaintext http://127.0.0.1 MUST strip auth, headers, query secrets, AND padded secret env vars
            var wsRes = diffEnv.Handler(JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                leftUrl = baseUrl, rightUrl = baseUrl, leftEnv = "prod", rightEnv = "prod", includeMutations = true
            })).RootElement);
            Assert.False(wsRes.IsError, wsRes.Json);
            string allWire = string.Join("\n", capturedHeaders);
            Assert.DoesNotContain("SAVED_PROD_BEARER_999", allWire);
            Assert.DoesNotContain("SAVED_API_KEY_888", allWire);
            Assert.DoesNotContain("SAVED_ENV_SECRET_777", allWire);
            Assert.DoesNotContain("TRIM_SECRET_444", allWire);
            Assert.DoesNotContain("SAVED_QUERY_KEY_555", allWire);
            Assert.DoesNotContain("SAVED_QP_TOKEN_666", allWire);
            Assert.DoesNotContain("BASEURL_QUERY_SECRET_111", allWire);
            Assert.DoesNotContain("SAVED_BODY_SECRET_333", allWire);

            // 4. Same-origin {{base_url}} resolved via leftEnv/rightEnv MUST preserve saved auth/headers even when ActiveEnvironmentId is a different env!
            string sameWs = Path.Combine(dir, "same-ws.json");
            var sameState = new AppState();
            var defEnv = new ApiEnvironment { Id = Guid.NewGuid().ToString("N"), Name = "default" };
            var localEnv = new ApiEnvironment { Id = Guid.NewGuid().ToString("N"), Name = "local" };
            localEnv.Variables.Add(new Variable { Key = "base_url", Value = baseUrl });
            sameState.Environments.Add(defEnv);
            sameState.Environments.Add(localEnv);
            sameState.ActiveEnvironmentId = defEnv.Id;
            var sameCol = new CollectionNode { Name = "Same", IsFolder = true };
            sameCol.Children.Add(new CollectionNode
            {
                Name = "LocalOp",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = "{{base_url}}",
                    Path = "/v1/orders",
                    Headers = { new HeaderRow { Enabled = true, Name = "X-Api-Key", Value = "SAME_ORIGIN_HEADER_222" } }
                }
            });
            sameState.Collections.Add(sameCol);
            sameState.SaveTo(sameWs);
            var (sameTools, _) = McpCommand.Build(
                cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
                includeLocalMachine: false, workspace: sameWs, noAutoToken: true,
                services: CreateServices(dir), stderr: new StringWriter(), overrides: new TransportOverrides(),
                protoset: null, notifier: null, dlpPolicy: dlp);
            var sameRes = sameTools.First(t => t.Name == "diff_env").Handler(JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                leftUrl = baseUrl, rightUrl = baseUrl, leftEnv = "local", rightEnv = "local"
            })).RootElement);
            Assert.False(sameRes.IsError, sameRes.Json);
            Assert.Contains("SAME_ORIGIN_HEADER_222", string.Join("\n", capturedHeaders));
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            try { await serverTask; } catch { }
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void SdkGenerator_escapes_python_docstrings_avoids_collisions_fixes_cs8618_and_resolves_proto_nested_and_maps()
    {
        // 1. OpenAPI edge cases: trailing backslash/quote docstrings, client/builtin schema name collisions, TS 'query' path param, non-nullable C# refs
        string oa = """
            {
              "openapi": "3.0.3",
              "info": { "title": "Orders", "version": "1.0" },
              "components": {
                "schemas": {
                  "OrdersClient": {
                    "type": "object",
                    "required": ["id"],
                    "properties": { "id": { "type": "string" } }
                  },
                  "Enum": {
                    "type": "string",
                    "enum": ["OPEN", "CLOSED"]
                  }
                }
              },
              "paths": {
                "/orders/{query}": {
                  "get": {
                    "operationId": "opOne",
                    "summary": "Returns \"ok\" \\users\\profile trailing\\",
                    "parameters": [
                      { "name": "query", "in": "path", "required": true, "schema": { "type": "string" } },
                      { "name": "filter", "in": "query", "schema": { "type": "string" } }
                    ],
                    "responses": { "200": { "description": "ok", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/OrdersClient" } } } } }
                  },
                  "delete": {
                    "operationId": "opTwo",
                    "summary": "\"; INJECTED_MARKER = 12345 #",
                    "parameters": [ { "name": "query", "in": "path", "required": true, "schema": { "type": "string" } } ],
                    "responses": { "200": { "description": "ok" } }
                  }
                }
              }
            }
            """;
        var schema = SdkSchemaModel.FromOpenApi(oa);

        string cs = SdkGenerator.Generate("csharp", schema);
        Assert.Contains("public sealed record OrdersClient_2", cs);
        Assert.Contains("public sealed class OrdersClient : IDisposable", cs);
        Assert.Contains("public string Id { get; init; } = default!;", cs);

        string ts = SdkGenerator.Generate("typescript", schema);
        Assert.Contains("export interface OrdersClient_2", ts);
        Assert.Contains("export class OrdersClient", ts);
        Assert.Contains("async opOne(query_2: string, query?: { filter?: string }, signal?: AbortSignal)", ts);

        string py = SdkGenerator.Generate("python", schema);
        Assert.Contains("class Enum_2(str, Enum):", py);
        Assert.Contains("class OrdersClient_2:", py);
        Assert.Contains("class OrdersClient:", py);
        Assert.DoesNotContain("\"\"\"", py);
        Assert.Contains("        \"Returns \\\"ok\\\" \\\\users\\\\profile trailing\\\\\"", py);

        // 2. ProtoSdkAdapter nested message, nested enum, and map<K,V> resolution
        string proto = """
            syntax = "proto3";
            package acme.v1;
            message Order {
              enum State { PENDING = 0; PAID = 1; }
              message Item { string sku = 1; int32 qty = 2; }
              State state = 1;
              repeated Item items = 2;
              map<string, int32> labels = 3;
            }
            service OrderService {
              rpc GetOrder (Order) returns (Order);
            }
            """;
        var protoSchema = ProtoSdkAdapter.FromProtoSource(proto);
        string protoCs = SdkGenerator.Generate("csharp", protoSchema);
        Assert.Contains("public enum OrderState", protoCs);
        Assert.Contains("public sealed record OrderItem", protoCs);
        Assert.Contains("public OrderState? State", protoCs);
        Assert.Contains("List<OrderItem>", protoCs);
        Assert.Contains("Dictionary<string, int>", protoCs);

        string protoTs = SdkGenerator.Generate("typescript", protoSchema);
        Assert.Contains("\"items\"?: OrderItem[];", protoTs);
        Assert.Contains("\"labels\"?: Record<string, number>;", protoTs);

        string protoPy = SdkGenerator.Generate("python", protoSchema);
        Assert.Contains("items: Optional[list[OrderItem]] = None", protoPy);
        Assert.Contains("labels: Optional[dict[str, int]] = None", protoPy);

        // 3. C# title="HTTP" must NOT shadow System.Net.Http.HttpClient; Python param "json" must NOT shadow stdlib json
        string httpOa = """
            {
              "openapi": "3.0.3",
              "info": { "title": "HTTP", "version": "1.0" },
              "paths": {
                "/ping": {
                  "get": {
                    "operationId": "ping",
                    "parameters": [
                      { "name": "json", "in": "query", "schema": { "type": "boolean" } },
                      { "name": "str", "in": "query", "schema": { "type": "string" } },
                      { "name": "hasattr", "in": "query", "schema": { "type": "string" } }
                    ],
                    "responses": { "200": { "description": "ok", "content": { "application/json": { "schema": { "type": "object" } } } } }
                  }
                }
              }
            }
            """;
        var httpSchema = SdkSchemaModel.FromOpenApi(httpOa);
        string httpCs = SdkGenerator.Generate("csharp", httpSchema);
        Assert.Contains("public sealed class GeneratedHttpClient : IDisposable", httpCs);
        Assert.DoesNotContain("public sealed class HttpClient :", httpCs);
        string httpPy = SdkGenerator.Generate("python", httpSchema);
        Assert.Contains("def ping(self, json_2: Optional[bool] = None, str_: Optional[str] = None, hasattr_2: Optional[str] = None)", httpPy);

        // 4. ProtoSdkAdapter colliding flattened names (top-level Order_Item + nested Order.Item) must keep BOTH types!
        string collideProto = """
            syntax = "proto3";
            package acme.v1;
            message Order_Item { string legacy_only = 1; }
            message Order {
              message Item { string sku = 1; }
              Item item = 1;
              Order_Item legacy = 2;
            }
            """;
        var collideSchema = ProtoSdkAdapter.FromProtoSource(collideProto);
        Assert.Equal(3, collideSchema.Types.Count);
        Assert.Contains(collideSchema.Types, t => t.Fields.Any(f => f.Name == "legacy_only"));
        Assert.Contains(collideSchema.Types, t => t.Fields.Any(f => f.Name == "sku"));
    }
}
