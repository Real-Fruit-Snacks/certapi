using System.IO;
using System.Text.Json;
using System.Xml.Linq;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseTwentyTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p20-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static CliServices CreateServices(string dir) => new()
    {
        WorkingDirectory = dir,
        LiveStatePath = Path.Combine(dir, "live.json"),
        UserConfigPath = null,
    };

    [Fact]
    public async Task DiffEnv_parity_breaking_warning_info_ignore_path_and_fail_on_thresholds()
    {
        string dir = NewTempDir();
        try
        {
            var leftScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/parity" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true,\"version\":1}" } },
                    { "match": { "method": "GET", "path": "/breaking" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":42,\"currency\":\"USD\",\"legacy\":true}" } },
                    { "match": { "method": "GET", "path": "/warning" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json", "X-Region": "east" }, "body": "{\"id\":1}" } },
                    { "match": { "method": "GET", "path": "/info" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":1,\"build\":\"aaa\"}" } }
                  ]
                }
                """);
            var rightScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/parity" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true,\"version\":1}" } },
                    { "match": { "method": "GET", "path": "/breaking" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":\"42\",\"currency\":\"USD\"}" } },
                    { "match": { "method": "GET", "path": "/warning" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json", "X-Region": "west" }, "body": "{\"id\":1,\"extraField\":9}" } },
                    { "match": { "method": "GET", "path": "/info" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":1,\"build\":\"bbb\"}" } }
                  ]
                }
                """);
            Assert.Empty(leftScenario.Warnings);
            Assert.Empty(rightScenario.Warnings);

            await using var leftSrv = MockServer.Start(0, MockTlsMode.Http, scenario: leftScenario);
            await using var rightSrv = MockServer.Start(0, MockTlsMode.Http, scenario: rightScenario);

            // 1. Parity -> exit 0, no false-positive CORS findings
            {
                var stdout = new StringWriter();
                int rc = CliApp.Run(
                    ["diff-env", "--paths", "/parity", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--json"],
                    stdout, new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, rc);
                using var doc = JsonDocument.Parse(stdout.ToString());
                Assert.Equal(1, doc.RootElement.GetProperty("parityCount").GetInt32());
                Assert.Equal(0, doc.RootElement.GetProperty("breakingCount").GetInt32());
                Assert.Empty(doc.RootElement.GetProperty("operations")[0].GetProperty("findings").EnumerateArray());
            }

            // 2. Breaking (removed field `legacy` + type flip `id` number->string) -> exit 1
            {
                var stdout = new StringWriter();
                int rc = CliApp.Run(
                    ["diff-env", "--paths", "/breaking", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--json"],
                    stdout, new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Failure, rc);
                using var doc = JsonDocument.Parse(stdout.ToString());
                Assert.Equal(1, doc.RootElement.GetProperty("breakingCount").GetInt32());
                string raw = stdout.ToString();
                Assert.Contains("Field removed", raw);
                Assert.Contains("JSON type changed", raw);
            }

            // 3. Warning (added field + non-volatile header drift) -> exit 0 on breaking, exit 1 on warning
            {
                int rcBreak = CliApp.Run(
                    ["diff-env", "--paths", "/warning", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--fail-on", "breaking"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, rcBreak);

                int rcWarn = CliApp.Run(
                    ["diff-env", "--paths", "/warning", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--fail-on", "warning"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Failure, rcWarn);
            }

            // 4. Info (value change) -> exit 0 on warning, exit 1 on any, exit 0 when --ignore-path build
            {
                Assert.Equal(ExitCodes.Ok, CliApp.Run(
                    ["diff-env", "--paths", "/info", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--fail-on", "warning"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir)));

                Assert.Equal(ExitCodes.Failure, CliApp.Run(
                    ["diff-env", "--paths", "/info", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--fail-on", "any"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir)));

                Assert.Equal(ExitCodes.Ok, CliApp.Run(
                    ["diff-env", "--paths", "/info", "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--fail-on", "any", "--ignore-path", "build"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir)));
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task DiffEnv_openapi_ref_schema_mutation_safety_cors_and_redacted_ci_reports()
    {
        string dir = NewTempDir();
        try
        {
            int postCalls = 0;
            var leftScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/orders/1" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json", "Access-Control-Allow-Origin": "https://portal.corp", "X-Api-Key": "LEFT_HDR_SECRET_111" }, "body": "{\"id\":1,\"total\":25,\"access_token\":\"LEFT_BODY_SECRET_222\"}" } },
                    { "match": { "method": "POST", "path": "/orders" }, "respond": { "status": 201, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":99}" } }
                  ]
                }
                """);
            var rightScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/orders/1" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json", "X-Api-Key": "RIGHT_HDR_SECRET_333" }, "body": "{\"id\":1,\"total\":\"not-a-number\",\"access_token\":\"RIGHT_BODY_SECRET_444\"}" } },
                    { "match": { "method": "POST", "path": "/orders" }, "respond": { "status": 201, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":99}" } }
                  ]
                }
                """);

            await using var leftSrv = MockServer.Start(0, MockTlsMode.Http, onRequest: log => { if (log.Method == "POST") Interlocked.Increment(ref postCalls); }, scenario: leftScenario);
            await using var rightSrv = MockServer.Start(0, MockTlsMode.Http, onRequest: log => { if (log.Method == "POST") Interlocked.Increment(ref postCalls); }, scenario: rightScenario);

            string specPath = Path.Combine(dir, "orders-openapi.json");
            File.WriteAllText(specPath, """
                {
                  "openapi": "3.0.3",
                  "info": { "title": "Orders", "version": "1.0" },
                  "components": {
                    "schemas": {
                      "Order": {
                        "type": "object",
                        "required": ["id", "total"],
                        "properties": {
                          "id": { "type": "integer" },
                          "total": { "type": "number" },
                          "access_token": { "type": "string" }
                        }
                      }
                    }
                  },
                  "paths": {
                    "/orders/{orderId}": {
                      "get": {
                        "operationId": "getOrder",
                        "parameters": [
                          { "name": "orderId", "in": "path", "required": true, "schema": { "type": "integer", "example": 1 } }
                        ],
                        "responses": {
                          "200": {
                            "description": "ok",
                            "content": {
                              "application/json": {
                                "schema": { "$ref": "#/components/schemas/Order" }
                              }
                            }
                          }
                        }
                      }
                    },
                    "/orders": {
                      "post": {
                        "operationId": "createOrder",
                        "responses": { "201": { "description": "created" } }
                      }
                    }
                  }
                }
                """);

            string junitPath = Path.Combine(dir, "drift.junit.xml");
            string htmlPath = Path.Combine(dir, "drift.html");

            // 1. Safe-by-default skips POST, validates OpenAPI $ref schema, detects CORS drop, and redacts secrets everywhere!
            var ghOut = new StringWriter();
            var textErr = new StringWriter();
            int rc = CliApp.Run(
                [
                    "diff-env", "--openapi", specPath,
                    "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl,
                    "--origin", "https://portal.corp",
                    "--junit", junitPath, "--html-report", htmlPath, "--github-annotations"
                ],
                ghOut, textErr, services: CreateServices(dir));

            Assert.Equal(ExitCodes.Failure, rc);
            Assert.Equal(0, postCalls); // POST was NOT sent!

            string ghText = ghOut.ToString();
            string junitText = File.ReadAllText(junitPath);
            string htmlText = File.ReadAllText(htmlPath);
            string errText = textErr.ToString();

            // Verify OpenAPI $ref schema violation & CORS drop detected
            Assert.Contains("openapi-schema", ghText);
            Assert.Contains("cors", ghText);
            Assert.Contains("::error ", ghText);

            // Verify JUnit XML parses cleanly & records skipped mutation + breaking failure
            var xdoc = XDocument.Parse(junitText);
            Assert.Single(xdoc.Descendants("skipped"));
            Assert.Single(xdoc.Descendants("failure"));

            // Verify HTML report generated with Cyclorama Dawn title
            Assert.Contains("Cross-Environment Contract Drift", htmlText);

            // Verify zero secret leakage across ALL outputs
            string[] sentinels = ["LEFT_HDR_SECRET_111", "LEFT_BODY_SECRET_222", "RIGHT_HDR_SECRET_333", "RIGHT_BODY_SECRET_444"];
            foreach (string s in sentinels)
            {
                Assert.DoesNotContain(s, ghText, StringComparison.Ordinal);
                Assert.DoesNotContain(s, junitText, StringComparison.Ordinal);
                Assert.DoesNotContain(s, htmlText, StringComparison.Ordinal);
                Assert.DoesNotContain(s, errText, StringComparison.Ordinal);
            }

            // 2. --safe-mode refuses --include-mutations with exit 2
            var safeErr = new StringWriter();
            Assert.Equal(ExitCodes.Usage, CliApp.Run(
                ["--safe-mode", "diff-env", "--openapi", specPath, "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--include-mutations"],
                new StringWriter(), safeErr, services: CreateServices(dir)));
            Assert.Contains("safe mode", safeErr.ToString(), StringComparison.OrdinalIgnoreCase);

            // 3. Explicit --include-mutations (without safe-mode) runs POST
            CliApp.Run(
                ["diff-env", "--openapi", specPath, "--left-url", leftSrv.BaseUrl, "--right-url", rightSrv.BaseUrl, "--include-mutations"],
                new StringWriter(), new StringWriter(), services: CreateServices(dir));
            await Servers.ServersTests.WaitUntil(() => postCalls == 2); // 1 Left + 1 Right; told of just after the answer
            Assert.Equal(2, postCalls);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task DiffEnv_workspace_envs_latency_regression_and_tls_downgrade_check()
    {
        string dir = NewTempDir();
        try
        {
            var fastScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/v1/ping" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"pong\":true}" } }
                  ]
                }
                """);
            var slowScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/v1/ping" }, "respond": { "status": 200, "delayMs": 400, "headers": { "Content-Type": "application/json" }, "body": "{\"pong\":true}" } }
                  ]
                }
                """);
            await using var fastSrv = MockServer.Start(0, MockTlsMode.Http, scenario: fastScenario);
            await using var slowSrv = MockServer.Start(0, MockTlsMode.Http, scenario: slowScenario);

            // Workspace with two environments (Staging vs Prod) and a saved collection request
            var state = new AppState();
            var staging = new ApiEnvironment { Name = "Staging" };
            staging.Variables.Add(new Variable { Key = "baseUrl", Value = fastSrv.BaseUrl.TrimEnd('/') });
            var prod = new ApiEnvironment { Name = "Prod" };
            prod.Variables.Add(new Variable { Key = "baseUrl", Value = slowSrv.BaseUrl.TrimEnd('/') });
            state.Environments.Add(staging);
            state.Environments.Add(prod);

            var folder = new CollectionNode { Name = "Health", IsFolder = true };
            folder.Children.Add(new CollectionNode
            {
                Name = "Ping",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = "{{baseUrl}}",
                    Path = "/v1/ping?api_key=WORKSPACE_QSECRET_777"
                }
            });
            state.Collections.Add(folder);

            string wsPath = Path.Combine(dir, "workspace.json");
            state.SaveTo(wsPath);

            var stdout = new StringWriter();
            int rc = CliApp.Run(
                [
                    "diff-env", "Health", "--workspace", wsPath,
                    "--left", "Staging", "--right", "Prod",
                    "--samples", "4", "--max-latency-ratio", "2.0",
                    "--fail-on", "warning", "--json"
                ],
                stdout, new StringWriter(), services: CreateServices(dir));

            Assert.Equal(ExitCodes.Failure, rc);
            string json = stdout.ToString();
            Assert.DoesNotContain("WORKSPACE_QSECRET_777", json);
            using var doc = JsonDocument.Parse(json);
            Assert.Equal(1, doc.RootElement.GetProperty("warningCount").GetInt32());
            Assert.Contains("latency", json);

            // Pure unit verification of TLS downgrade (Tls13 -> Tls12) + https -> http detection
            var op = new DriftOperation { Name = "GET /secure", Method = "GET", UrlTemplate = "/secure" };
            var okHist = new HdrHistogram();
            okHist.RecordMs(5);
            var tlsLeft = new ApiResponse { StatusCode = 200, Body = "{\"ok\":true}"u8.ToArray(), ContentType = "application/json", Connection = new ConnectionInfo { TlsProtocol = "Tls13" } };
            var tlsRight = new ApiResponse { StatusCode = 200, Body = "{\"ok\":true}"u8.ToArray(), ContentType = "application/json", Connection = new ConnectionInfo { TlsProtocol = "Tls12" } };
            var tlsRes = EnvironmentDriftRunner.CompareResponses(
                op, new Uri("https://left.test/secure"), new Uri("https://right.test/secure"),
                "https://left.test/secure", "https://right.test/secure",
                tlsLeft, tlsRight, okHist, okHist, 1, new DriftRunOptions());
            Assert.Equal("breaking", tlsRes.HighestSeverity);
            Assert.Contains(tlsRes.Findings, f => f.Category == "tls" && f.Severity == "breaking");

            var schemeRes = EnvironmentDriftRunner.CompareResponses(
                op, new Uri("https://left.test/secure"), new Uri("http://right.test/secure"),
                "https://left.test/secure", "http://right.test/secure",
                tlsLeft, tlsLeft, okHist, okHist, 1, new DriftRunOptions());
            Assert.Equal("breaking", schemeRes.HighestSeverity);
            Assert.Contains(schemeRes.Findings, f => f.Category == "tls" && f.Message.Contains("https to http"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task DiffEnv_hardening_all_format_redaction_204_default_nullable_ref_cors_narrow_samples_and_basic_auth()
    {
        string dir = NewTempDir();
        try
        {
            // 1. Secret redaction across ALL 5 formats (nested JSON object type-change, relative Location,
            //    --left-url/--right-url userinfo, and --paths secret query params like sig/subscription-key).
            var leftSec = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/v1/orders" },
                      "respond": {
                        "status": 200,
                        "headers": { "Content-Type": "application/json", "Location": "/cb?code=REL_CODE_555", "Access-Control-Allow-Origin": "*" },
                        "body": "{\"profile\":{\"token\":\"NESTED_TOK_111\",\"private_key\":\"NESTED_PK_222\"}}"
                      }
                    },
                    {
                      "match": { "method": "GET", "path": "/v1/empty" },
                      "respond": { "status": 204 }
                    },
                    {
                      "match": { "method": "GET", "path": "/v1/nullable" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"customer\":null}" }
                    }
                  ]
                }
                """);
            var rightSec = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/v1/orders" },
                      "respond": {
                        "status": 200,
                        "headers": { "Content-Type": "application/json", "Location": "/cb?code=REL_CODE_666", "Access-Control-Allow-Origin": "https://narrow.corp" },
                        "body": "{\"profile\":null}"
                      }
                    },
                    {
                      "match": { "method": "GET", "path": "/v1/empty" },
                      "respond": { "status": 204 }
                    },
                    {
                      "match": { "method": "GET", "path": "/v1/nullable" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"customer\":null}" }
                    }
                  ]
                }
                """);
            await using var lSrv = MockServer.Start(0, MockTlsMode.Http, scenario: leftSec);
            await using var rSrv = MockServer.Start(0, MockTlsMode.Http, scenario: rightSec);

            string leftUrlWithCreds = $"http://svc:LEFTPASS99@127.0.0.1:{lSrv.Port}";
            string rightUrlWithCreds = $"http://svc:RIGHTPASS88@127.0.0.1:{rSrv.Port}";
            string junitPath = Path.Combine(dir, "sec.junit.xml");
            string htmlPath = Path.Combine(dir, "sec.html");

            var jsonOut = new StringWriter();
            var ghOut = new StringWriter();
            var textOut = new StringWriter();

            int rcJson = CliApp.Run(
                ["diff-env", "--paths", "/v1/orders?api_key=PATHKEY77&subscription-key=AZUREKEY66&sig=SIGKEY55", "--left-url", leftUrlWithCreds, "--right-url", rightUrlWithCreds, "--junit", junitPath, "--html-report", htmlPath, "--json"],
                jsonOut, new StringWriter(), services: CreateServices(dir));
            Assert.Equal(ExitCodes.Failure, rcJson);

            CliApp.Run(
                ["diff-env", "--paths", "/v1/orders?api_key=PATHKEY77&subscription-key=AZUREKEY66&sig=SIGKEY55", "--left-url", leftUrlWithCreds, "--right-url", rightUrlWithCreds, "--github-annotations"],
                ghOut, textOut, services: CreateServices(dir));

            string[] outputs = [jsonOut.ToString(), ghOut.ToString(), textOut.ToString(), File.ReadAllText(junitPath), File.ReadAllText(htmlPath)];
            string[] sentinels = ["LEFTPASS99", "RIGHTPASS88", "PATHKEY77", "AZUREKEY66", "SIGKEY55", "NESTED_TOK_111", "NESTED_PK_222", "REL_CODE_555", "REL_CODE_666"];
            foreach (string outText in outputs)
                foreach (string secret in sentinels)
                    Assert.DoesNotContain(secret, outText, StringComparison.Ordinal);

            // CORS narrowing without --origin (* -> https://narrow.corp) MUST be flagged as Breaking!
            Assert.Contains("cors", jsonOut.ToString());

            // 2. OpenAPI 204 + default error schema AND nullable: true + $ref -> 0 false-positive Breaking!
            string oaPath = Path.Combine(dir, "oa204.json");
            File.WriteAllText(oaPath, """
                {
                  "openapi": "3.0.3",
                  "components": {
                    "schemas": {
                      "Error": { "type": "object", "required": ["code"], "properties": { "code": { "type": "string" } } },
                      "Customer": { "type": "object", "properties": { "name": { "type": "string" } } }
                    }
                  },
                  "paths": {
                    "/v1/empty": {
                      "get": {
                        "responses": {
                          "204": { "description": "No Content" },
                          "default": { "description": "Error", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Error" } } } }
                        }
                      }
                    },
                    "/v1/nullable": {
                      "get": {
                        "responses": {
                          "200": {
                            "description": "ok",
                            "content": {
                              "application/json": {
                                "schema": {
                                  "type": "object",
                                  "properties": { "customer": { "$ref": "#/components/schemas/Customer", "nullable": true } }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """);
            var oaOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(
                ["diff-env", "--openapi", oaPath, "--left-url", lSrv.BaseUrl, "--right-url", rSrv.BaseUrl, "--json"],
                oaOut, new StringWriter(), services: CreateServices(dir)));

            // 3. Multi-sample stability: 200 once then 500 three times MUST NOT report parity!
            var stableSc = MockScenario.Parse("""
                { "routes": [ { "match": { "method": "GET", "path": "/flaky" }, "respond": { "status": 200, "body": "{\"ok\":true}", "headers": { "Content-Type": "application/json" } } } ] }
                """);
            var flakySc = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/flaky" },
                      "respondSequence": [
                        { "status": 200, "body": "{\"ok\":true}", "headers": { "Content-Type": "application/json" } },
                        { "status": 500, "body": "{\"err\":1}", "headers": { "Content-Type": "application/json" } }
                      ]
                    }
                  ]
                }
                """);
            await using var stableSrv = MockServer.Start(0, MockTlsMode.Http, scenario: stableSc);
            await using var flakySrv = MockServer.Start(0, MockTlsMode.Http, scenario: flakySc);
            var flakyOut = new StringWriter();
            Assert.Equal(ExitCodes.Failure, CliApp.Run(
                ["diff-env", "--paths", "/flaky", "--left-url", stableSrv.BaseUrl, "--right-url", flakySrv.BaseUrl, "--samples", "4", "--json"],
                flakyOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("stability", flakyOut.ToString());

            // 4. Workspace Basic auth expands {{user}}/{{pass}} per side BEFORE Base64 encoding + inline query preserved & redacted
            string expectedLeftBasic = "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("alice:passL"));
            string expectedRightBasic = "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("bob:passR"));
            var authLeftSc = MockScenario.Parse($$"""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/me", "query": { "api_key": "INLINE_Q_999" }, "headers": { "Authorization": "{{expectedLeftBasic}}" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true}" }
                    }
                  ]
                }
                """);
            var authRightSc = MockScenario.Parse($$"""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/me", "query": { "api_key": "INLINE_Q_999" }, "headers": { "Authorization": "{{expectedRightBasic}}" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true}" }
                    }
                  ]
                }
                """);
            await using var authLeft = MockServer.Start(0, MockTlsMode.Http, scenario: authLeftSc);
            await using var authRight = MockServer.Start(0, MockTlsMode.Http, scenario: authRightSc);
            var wsState = new AppState();
            var eL = new ApiEnvironment { Name = "L" };
            eL.Variables.Add(new Variable { Key = "base", Value = authLeft.BaseUrl.TrimEnd('/') });
            eL.Variables.Add(new Variable { Key = "u", Value = "alice" });
            eL.Variables.Add(new Variable { Key = "p", Value = "passL" });
            var eR = new ApiEnvironment { Name = "R" };
            eR.Variables.Add(new Variable { Key = "base", Value = authRight.BaseUrl.TrimEnd('/') });
            eR.Variables.Add(new Variable { Key = "u", Value = "bob" });
            eR.Variables.Add(new Variable { Key = "p", Value = "passR" });
            wsState.Environments.Add(eL);
            wsState.Environments.Add(eR);
            wsState.Collections.Add(new CollectionNode
            {
                Name = "AuthCheck",
                Request = new RequestModel { Method = "GET", BaseUrl = "{{base}}", Path = "/me?api_key=INLINE_Q_999", AuthType = "Basic", AuthUser = "{{u}}", AuthSecret = "{{p}}" }
            });
            string authWs = Path.Combine(dir, "auth-ws.json");
            wsState.SaveTo(authWs);
            var authOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["diff-env", "--workspace", authWs, "--left", "L", "--right", "R", "--json"], authOut, new StringWriter(), services: CreateServices(dir)));
            Assert.DoesNotContain("INLINE_Q_999", authOut.ToString());
            using (var adoc = JsonDocument.Parse(authOut.ToString()))
            {
                Assert.Equal(1, adoc.RootElement.GetProperty("parityCount").GetInt32());
                var op0 = adoc.RootElement.GetProperty("operations")[0];
                Assert.Equal(200, op0.GetProperty("leftStatus").GetInt32());
                Assert.Equal(200, op0.GetProperty("rightStatus").GetInt32());
            }

            // 5. RewriteUrlOntoBase handles prefix dedup, query merging, relative paths, and protocol-relative URLs (no %3F)
            Assert.Equal("http://new.host/api?a=1", EnvironmentDriftRunner.RewriteUrlOntoBase("http://old.host/api?a=1", "http://new.host/api"));
            Assert.Equal("http://new.host/v2/health?env=1", EnvironmentDriftRunner.RewriteUrlOntoBase("/health", "http://new.host/v2?env=1"));
            Assert.Equal("http://new.host/v1/orders?page=2", EnvironmentDriftRunner.RewriteUrlOntoBase("/v1/orders?page=2", "http://new.host"));
            Assert.Equal("http://new.host/v1/orders?page=2", EnvironmentDriftRunner.RewriteUrlOntoBase("//old.host/v1/orders?page=2", "http://new.host"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task DiffEnv_r2_auth_benign_json_openapi_servers_and_env_proxy_hold()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p20-r2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // 1. Workspace ApiKey, lowercase "bearer", Hmac (SavedAuth.For), AND non-duplicated inline query when QueryParams populated
            var leftAuthSc = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/apikey", "headers": { "X-Custom-Key": "LKEY" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"api\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/bearer", "headers": { "Authorization": "Bearer LTOK" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"bearer\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/qcheck", "query": { "a": "1" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"q\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/hmac" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"hmac\"}" }
                    }
                  ]
                }
                """);
            var rightAuthSc = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/apikey", "headers": { "X-Custom-Key": "RKEY" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"api\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/bearer", "headers": { "Authorization": "Bearer RTOK" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"bearer\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/qcheck", "query": { "a": "1" } },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"q\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/hmac" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":\"hmac\"}" }
                    }
                  ]
                }
                """);
            var leftLogs = new System.Collections.Concurrent.ConcurrentBag<MockRequestLog>();
            await using var lSrv = MockServer.Start(0, MockTlsMode.Http, onRequest: r => leftLogs.Add(r), scenario: leftAuthSc);
            await using var rSrv = MockServer.Start(0, MockTlsMode.Http, scenario: rightAuthSc);

            // Also spin up a tiny loopback check verifying SavedAuth.For (AwsSigV4) signs the request
            // AND QueryNoDupOp sends exact /qcheck?a=1 (never duplicated /qcheck?a=1&a=1).
            var rawLines = new System.Collections.Concurrent.ConcurrentBag<string>();
            using var sigListener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            sigListener.Start();
            int sigPort = ((System.Net.IPEndPoint)sigListener.LocalEndpoint).Port;
            using var sigCts = new CancellationTokenSource();
            var sigTask = Task.Run(async () =>
            {
                while (!sigCts.IsCancellationRequested)
                {
                    try
                    {
                        using var c = await sigListener.AcceptTcpClientAsync(sigCts.Token);
                        using var s = c.GetStream();
                        byte[] buf = new byte[4096];
                        int n = await s.ReadAsync(buf, sigCts.Token);
                        string reqTxt = System.Text.Encoding.ASCII.GetString(buf, 0, n);
                        string firstLine = reqTxt.Split("\r\n", 2)[0];
                        rawLines.Add(firstLine);
                        bool ok = firstLine.StartsWith("GET /qcheck?a=1 ", StringComparison.Ordinal) ||
                            (firstLine.StartsWith("GET /aws ", StringComparison.Ordinal) &&
                             reqTxt.Contains("AWS4-HMAC-SHA256", StringComparison.OrdinalIgnoreCase));
                        string resp = ok
                            ? "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                            : "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"ok\":false}";
                        await s.WriteAsync(System.Text.Encoding.ASCII.GetBytes(resp), sigCts.Token);
                    }
                    catch { break; }
                }
            });

            var ws = new AppState();
            var eL = new ApiEnvironment { Name = "L" };
            eL.Variables.Add(new Variable { Key = "base", Value = lSrv.BaseUrl.TrimEnd('/') });
            eL.Variables.Add(new Variable { Key = "k", Value = "LKEY" });
            eL.Variables.Add(new Variable { Key = "t", Value = "LTOK" });
            var eR = new ApiEnvironment { Name = "R" };
            eR.Variables.Add(new Variable { Key = "base", Value = rSrv.BaseUrl.TrimEnd('/') });
            eR.Variables.Add(new Variable { Key = "k", Value = "RKEY" });
            eR.Variables.Add(new Variable { Key = "t", Value = "RTOK" });
            ws.Environments.Add(eL);
            ws.Environments.Add(eR);
            ws.Collections.Add(new CollectionNode
            {
                Name = "ApiKeyOp",
                Request = new RequestModel { Method = "GET", BaseUrl = "{{base}}", Path = "/apikey", AuthType = "ApiKey", AuthUser = "X-Custom-Key", AuthSecret = "{{k}}" }
            });
            ws.Collections.Add(new CollectionNode
            {
                Name = "LowerBearerOp",
                Request = new RequestModel { Method = "GET", BaseUrl = "{{base}}", Path = "/bearer", AuthType = "bearer", AuthSecret = "{{t}}" }
            });
            var qReq = new RequestModel { Method = "GET", BaseUrl = $"http://127.0.0.1:{sigPort}", Path = "/qcheck?a=1" };
            qReq.QueryParams.Add(new ParamRow { Key = "a", Value = "1", Enabled = true });
            ws.Collections.Add(new CollectionNode { Name = "QueryNoDupOp", Request = qReq });
            ws.Collections.Add(new CollectionNode
            {
                Name = "AwsSigOp",
                Request = new RequestModel { Method = "GET", BaseUrl = $"http://127.0.0.1:{sigPort}", Path = "/aws", AuthType = "AwsSigV4", AuthUser = "AKIA_TEST", AuthSecret = "AWS_SECRET_KEY", AuthScope = "us-east-1/execute-api" }
            });
            string wsPath = Path.Combine(dir, "r2-auth.json");
            ws.SaveTo(wsPath);

            var authOut = new StringWriter();
            try
            {
                Assert.Equal(ExitCodes.Ok, CliApp.Run(["diff-env", "--workspace", wsPath, "--left", "L", "--right", "R", "--json"], authOut, new StringWriter(), services: CreateServices(dir)));
                using (var doc = JsonDocument.Parse(authOut.ToString()))
                {
                    var ops = doc.RootElement.GetProperty("operations");
                    Assert.Equal(4, ops.GetArrayLength());
                    foreach (var op in ops.EnumerateArray())
                    {
                        Assert.Equal(200, op.GetProperty("leftStatus").GetInt32());
                        Assert.Equal(200, op.GetProperty("rightStatus").GetInt32());
                    }
                }
                Assert.Contains(rawLines, line => line.StartsWith("GET /qcheck?a=1 ", StringComparison.Ordinal));
                Assert.DoesNotContain(rawLines, line => line.Contains("a=1&a=1", StringComparison.Ordinal));
            }
            finally
            {
                sigCts.Cancel();
                sigListener.Stop();
                await sigTask;
            }

            // 2. Benign JSON fields (author, max_tokens, signal, tokenCount) are NOT masked;
            //    secret numeric field (pin) catches Breaking number->string type flip without leaking secret digits!
            var benignL = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/fields" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"author\":\"Alice\",\"max_tokens\":4096,\"tokenCount\":5,\"pin\":98765}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/enum" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"password\":\"BAD_ENUM_SECRET_77\"}" }
                    }
                  ]
                }
                """);
            var benignR = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/fields" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"author\":\"Bob\",\"max_tokens\":\"not-num\",\"tokenCount\":\"5\",\"pin\":\"98765\"}" }
                    },
                    {
                      "match": { "method": "GET", "path": "/enum" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"password\":\"BAD_ENUM_SECRET_77\"}" }
                    }
                  ]
                }
                """);
            await using var bL = MockServer.Start(0, MockTlsMode.Http, scenario: benignL);
            await using var bR = MockServer.Start(0, MockTlsMode.Http, scenario: benignR);

            var fieldOut = new StringWriter();
            Assert.Equal(ExitCodes.Failure, CliApp.Run(
                ["diff-env", "--paths", "/fields", "--left-url", bL.BaseUrl, "--right-url", bR.BaseUrl, "--json"],
                fieldOut, new StringWriter(), services: CreateServices(dir)));
            string fieldJson = fieldOut.ToString();
            Assert.DoesNotContain("98765", fieldJson);
            Assert.Contains("max_tokens", fieldJson);
            Assert.Contains("tokenCount", fieldJson);
            Assert.Contains("pin", fieldJson);
            Assert.Contains("author", fieldJson);
            // Non-secret max_tokens / tokenCount values must NOT be falsely masked as [REDACTED] in findings
            Assert.Contains("4096", fieldJson);
            Assert.Contains("not-num", fieldJson);
            Assert.DoesNotContain("tokenCount: [REDACTED]", fieldJson);

            // 3. RedactSchemaError scrubs secret enum values across password, pin, AND otp (IsSecretJsonPath aligned with IsSecretJsonKey)
            var pinOtpSc = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/enum" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"password\":\"BAD_ENUM_SECRET_77\",\"pin\":98765,\"otp\":\"OTP_SECRET_999\"}" } }
                  ]
                }
                """);
            await using var poL = MockServer.Start(0, MockTlsMode.Http, scenario: pinOtpSc);
            await using var poR = MockServer.Start(0, MockTlsMode.Http, scenario: pinOtpSc);
            string enumSpec = Path.Combine(dir, "enum-oa.json");
            File.WriteAllText(enumSpec, """
                {
                  "openapi": "3.0.3",
                  "paths": {
                    "/enum": {
                      "get": {
                        "responses": {
                          "200": {
                            "description": "ok",
                            "content": {
                              "application/json": {
                                "schema": {
                                  "type": "object",
                                  "properties": {
                                    "password": { "type": "string", "enum": ["expected-a"] },
                                    "pin": { "type": "integer", "enum": [1111, 2222] },
                                    "otp": { "type": "string", "enum": ["expected-otp"] }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """);
            var enumOut = new StringWriter();
            Assert.Equal(ExitCodes.Failure, CliApp.Run(
                ["diff-env", "--openapi", enumSpec, "--left-url", poL.BaseUrl, "--right-url", poR.BaseUrl, "--json"],
                enumOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("schema", enumOut.ToString());
            Assert.DoesNotContain("BAD_ENUM_SECRET_77", enumOut.ToString());
            // Also verify direct pin & otp schema errors scrub their raw values
            var pinSpec = Path.Combine(dir, "pin-oa.json");
            File.WriteAllText(pinSpec, """
                {
                  "openapi": "3.0.3",
                  "paths": {
                    "/enum": {
                      "get": {
                        "responses": {
                          "200": {
                            "description": "ok",
                            "content": {
                              "application/json": {
                                "schema": {
                                  "type": "object",
                                  "properties": { "pin": { "type": "integer", "enum": [1111, 2222] } }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """);
            var pinOut = new StringWriter();
            Assert.Equal(ExitCodes.Failure, CliApp.Run(
                ["diff-env", "--openapi", pinSpec, "--left-url", poL.BaseUrl, "--right-url", poR.BaseUrl, "--json"],
                pinOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("schema", pinOut.ToString());
            Assert.DoesNotContain("98765", pinOut.ToString());

            var otpSpec = Path.Combine(dir, "otp-oa.json");
            File.WriteAllText(otpSpec, """
                {
                  "openapi": "3.0.3",
                  "paths": {
                    "/enum": {
                      "get": {
                        "responses": {
                          "200": {
                            "description": "ok",
                            "content": {
                              "application/json": {
                                "schema": {
                                  "type": "object",
                                  "properties": { "otp": { "type": "string", "enum": ["expected-otp"] } }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
                """);
            var otpOut = new StringWriter();
            Assert.Equal(ExitCodes.Failure, CliApp.Run(
                ["diff-env", "--openapi", otpSpec, "--left-url", poL.BaseUrl, "--right-url", poR.BaseUrl, "--json"],
                otpOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("schema", otpOut.ToString());
            Assert.DoesNotContain("OTP_SECRET_999", otpOut.ToString());

            // 4. OpenAPI servers[0].url with {param} AND host template https://{tenant}.corp.test/api/v2
            var opsPathTpl = EnvironmentDriftRunner.FromOpenApi("""
                {
                  "openapi": "3.0.3",
                  "servers": [ { "url": "https://api.corp.test/api/{version}", "variables": { "version": { "default": "v2" } } } ],
                  "paths": { "/orders": { "get": { "responses": { "200": { "description": "ok" } } } } }
                }
                """);
            Assert.Single(opsPathTpl);
            Assert.Equal("/api/{version}/orders", opsPathTpl[0].UrlTemplate);
            Assert.Equal("v2", opsPathTpl[0].DefaultPathParams!["version"]);

            var opsHostTpl = EnvironmentDriftRunner.FromOpenApi("""
                {
                  "openapi": "3.0.3",
                  "servers": [ { "url": "https://{tenant}.corp.test/api/v2" } ],
                  "paths": { "/orders": { "get": { "responses": { "200": { "description": "ok" } } } } }
                }
                """);
            Assert.Single(opsHostTpl);
            Assert.Equal("/api/v2/orders", opsHostTpl[0].UrlTemplate);

            // 5. HtmlReportBuilder JsonSecretNumberRegex supports scientific notation (parseable JSON!),
            //    redacts secret_*/password_* suffixes, and KvSecretFieldRegex redacts backslash passwords without breaking JSON \"
            string sciRed = HtmlReportBuilder.RedactFreeText("{\"pin\":1e5,\"max_tokens\":1e5,\"x-goog-signature\":\"S\",\"secret_key\":\"SK_1\",\"password_hash\":\"PH_2\",\"secretValue\":\"SV_3\"}");
            using (var sciDoc = JsonDocument.Parse(sciRed))
            {
                Assert.Equal("[REDACTED]", sciDoc.RootElement.GetProperty("pin").GetString());
                Assert.Equal(1e5, sciDoc.RootElement.GetProperty("max_tokens").GetDouble());
                Assert.Equal("[REDACTED]", sciDoc.RootElement.GetProperty("x-goog-signature").GetString());
                Assert.Equal("[REDACTED]", sciDoc.RootElement.GetProperty("secret_key").GetString());
                Assert.Equal("[REDACTED]", sciDoc.RootElement.GetProperty("password_hash").GetString());
                Assert.Equal("[REDACTED]", sciDoc.RootElement.GetProperty("secretValue").GetString());
            }
            string bsPwd = HtmlReportBuilder.RedactFreeText("password=ab\\cd next=ok");
            Assert.DoesNotContain("cd", bsPwd);
            Assert.Contains("next=ok", bsPwd);

            // 6. DiffEnvCommand forwards services.Environment (NO_PROXY) to TransportFlags.Parse
            var envServices = new CliServices
            {
                WorkingDirectory = dir,
                LiveStatePath = Path.Combine(dir, "env-ws.json"),
                UserConfigPath = null,
                Environment = name => name.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase) ? "127.0.0.1" : null
            };
            var noProxyOut = new StringWriter();
            int envRc = CliApp.Run(
                ["diff-env", "--paths", "/hmac", "--left-url", lSrv.BaseUrl, "--right-url", rSrv.BaseUrl, "--proxy", "http://127.0.0.1:1", "--json"],
                noProxyOut, new StringWriter(), services: envServices);
            Assert.Equal(ExitCodes.Ok, envRc);

            // 7. Misconfigured SavedAuth (authProblem != null) records per-side error WITHOUT aborting healthy ops or report output
            var mixedWs = new AppState();
            var mL = new ApiEnvironment { Name = "L" };
            mL.Variables.Add(new Variable { Key = "base", Value = lSrv.BaseUrl.TrimEnd('/') });
            var mR = new ApiEnvironment { Name = "R" };
            mR.Variables.Add(new Variable { Key = "base", Value = rSrv.BaseUrl.TrimEnd('/') });
            mixedWs.Environments.Add(mL);
            mixedWs.Environments.Add(mR);
            mixedWs.Collections.Add(new CollectionNode
            {
                Name = "HealthyOp",
                Request = new RequestModel { Method = "GET", BaseUrl = "{{base}}", Path = "/hmac" }
            });
            mixedWs.Collections.Add(new CollectionNode
            {
                Name = "BadAwsOp",
                Request = new RequestModel { Method = "GET", BaseUrl = "{{base}}", Path = "/hmac", AuthType = "AwsSigV4", AuthUser = "AKIA_X", AuthSecret = "SEC_X", AuthScope = "" }
            });
            string mixedPath = Path.Combine(dir, "mixed-auth.json");
            mixedWs.SaveTo(mixedPath);
            string mixedJunit = Path.Combine(dir, "mixed.junit.xml");
            var mixedOut = new StringWriter();
            int mixedRc = CliApp.Run(["diff-env", "--workspace", mixedPath, "--left", "L", "--right", "R", "--junit", mixedJunit, "--json"], mixedOut, new StringWriter(), services: CreateServices(dir));
            Assert.Equal(ExitCodes.Failure, mixedRc);
            Assert.True(File.Exists(mixedJunit));
            using (var mdoc = JsonDocument.Parse(mixedOut.ToString()))
            {
                var ops = mdoc.RootElement.GetProperty("operations");
                Assert.Equal(2, ops.GetArrayLength());
                Assert.Equal(1, mdoc.RootElement.GetProperty("parityCount").GetInt32());
                Assert.Equal(1, mdoc.RootElement.GetProperty("breakingCount").GetInt32());
                Assert.Contains("region", mixedOut.ToString(), StringComparison.OrdinalIgnoreCase);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
