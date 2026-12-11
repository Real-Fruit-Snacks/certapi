using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseNineteenTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p19-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static CliServices CreateServices(string dir) => new()
    {
        WorkingDirectory = dir,
        LiveStatePath = Path.Combine(dir, "live.json"),
        UserConfigPath = null,
        IsGuiRunning = () => false
    };

    [Fact]
    public async Task Cassette_record_inspect_replay_diff_export_har_and_safe_mode()
    {
        string dir = NewTempDir();
        try
        {
            var scenarioV1 = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/v1/orders" }, "respond": { "status": 200, "headers": { "X-Env": "v1", "Content-Type": "application/json" }, "body": "{\"orders\":[{\"id\":1,\"total\":42}]}" } },
                    { "match": { "method": "POST", "path": "/v1/orders" }, "respond": { "status": 201, "headers": { "Content-Type": "application/json" }, "body": "{\"id\":2,\"created\":true}" } }
                  ]
                }
                """);
            Assert.Empty(scenarioV1.Warnings);
            var scenarioV2 = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/v1/orders" }, "respond": { "status": 200, "headers": { "X-Env": "v2", "Content-Type": "application/json" }, "body": "{\"orders\":[{\"id\":1,\"total\":99}]}" } }
                  ]
                }
                """);
            Assert.Empty(scenarioV2.Warnings);

            await using var server1 = MockServer.Start(0, MockTlsMode.Http, scenario: scenarioV1);
            await using var server2 = MockServer.Start(0, MockTlsMode.Http, scenario: scenarioV2);

            string cas1 = Path.Combine(dir, "v1.certsnap");
            string cas2 = Path.Combine(dir, "v2.certsnap");
            string harOut = Path.Combine(dir, "out.har");
            string htmlOut = Path.Combine(dir, "diff.html");

            // 1. Record from live URL (GZip compressed by default)
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int code = CliApp.Run(
                    ["cassette", "record", cas1, "--url", $"{server1.BaseUrl.TrimEnd('/')}/v1/orders?api_key=TOPSECRET"],
                    stdout, stderr, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, code);
                byte[] magic = File.ReadAllBytes(cas1);
                Assert.True(magic.Length >= 2 && magic[0] == 0x1F && magic[1] == 0x8B, "Default cassette should be GZip-compressed");
            }

            // 2. Inspect cassette & confirm URL secret was redacted
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int code = CliApp.Run(["cassette", "inspect", cas1, "--entry", "0", "--json"], stdout, stderr, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, code);
                Assert.DoesNotContain("TOPSECRET", stdout.ToString());
                Assert.Contains("REDACTED", stdout.ToString());
            }

            // 3. Replay against server1 with --diff --fail-on-diff -> exit 0 (identical)
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int code = CliApp.Run(["cassette", "replay", cas1, "--diff", "--fail-on-diff"], stdout, stderr, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, code);
            }

            // 4. Replay against server2 (--base-url) with --diff --fail-on-diff -> exit 1 (drift!)
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int code = CliApp.Run(
                    ["cassette", "replay", cas1, "--base-url", server2.BaseUrl, "--diff", "--fail-on-diff", "--json"],
                    stdout, stderr, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Failure, code);
                using var doc = JsonDocument.Parse(stdout.ToString());
                Assert.Equal(1, doc.RootElement.GetProperty("differentCount").GetInt32());
            }

            // 5. Record plain JSON (--no-compress) from server2 and diff v1 vs v2 with --html-report
            {
                int recCode = CliApp.Run(
                    ["cassette", "record", cas2, "--url", $"{server2.BaseUrl.TrimEnd('/')}/v1/orders", "--no-compress"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, recCode);
                Assert.Equal((byte)'{', File.ReadAllBytes(cas2)[0]); // plain JSON

                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int diffCode = CliApp.Run(["cassette", "diff", cas1, cas2, "--html-report", htmlOut], stdout, stderr, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Failure, diffCode);
                Assert.True(File.Exists(htmlOut));
                Assert.Contains("Cassette Golden-Master Diff", File.ReadAllText(htmlOut));
            }

            // 6. Export HAR via HarWriter.RecordedUrl
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int code = CliApp.Run(["cassette", "export-har", cas1, "-o", harOut], stdout, stderr, services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, code);
                var har = HarReader.Parse(File.ReadAllText(harOut));
                Assert.Single(har.Log.Entries);
                Assert.DoesNotContain("TOPSECRET", har.Log.Entries[0].Request.Url);
            }

            // 7. --safe-mode blocks mutating POST replay & record
            {
                string postCas = Path.Combine(dir, "post.certsnap");
                int recOk = CliApp.Run(
                    ["cassette", "record", postCas, "--url", $"{server1.BaseUrl.TrimEnd('/')}/v1/orders", "-X", "POST", "-d", "{\"x\":1}"],
                    new StringWriter(), new StringWriter(), services: CreateServices(dir));
                Assert.Equal(ExitCodes.Ok, recOk);

                var err1 = new StringWriter();
                Assert.Equal(ExitCodes.Usage, CliApp.Run(["--safe-mode", "cassette", "replay", postCas], new StringWriter(), err1, services: CreateServices(dir)));
                Assert.Contains("safe mode", err1.ToString(), StringComparison.OrdinalIgnoreCase);

                var err2 = new StringWriter();
                Assert.Equal(ExitCodes.Usage, CliApp.Run(["--safe-mode", "cassette", "record", Path.Combine(dir, "b.certsnap"), "--url", $"{server1.BaseUrl.TrimEnd('/')}/v1/orders", "-X", "POST"], new StringWriter(), err2, services: CreateServices(dir)));
                Assert.Contains("safe mode", err2.ToString(), StringComparison.OrdinalIgnoreCase);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Cassette_default_redacts_headers_urls_bodies_and_stream_frames_and_enforces_streaming_gzip_cap()
    {
        string dir = NewTempDir();
        try
        {
            string jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
            var req = new ApiRequest
            {
                Method = HttpMethod.Post,
                Url = "https://svc:URL_PASS_123@api.corp.test/login?api_key=QUERY_KEY_999",
                Headers = [new KeyValuePair<string, string>("Authorization", "Bearer HDR_SECRET_TOKEN"), new KeyValuePair<string, string>("Cookie", "sid=COOKIE_SECRET_88")],
                Body = "{\"user\":\"alice\",\"password\":\"BODY_PW_777\",\"token\":\"BODY_TOK_555\"}",
                ContentType = "application/json",
                Timeout = TimeSpan.FromSeconds(5)
            };
            var resp = new ApiResponse
            {
                StatusCode = 200,
                ReasonPhrase = "OK",
                Headers = [new KeyValuePair<string, string>("Set-Cookie", "session=RESP_COOKIE_44"), new KeyValuePair<string, string>("Content-Type", "application/json")],
                Body = Encoding.UTF8.GetBytes("{\"access_token\":\"RESP_ACCESS_333\",\"ok\":true}"),
                ContentType = "application/json",
                Elapsed = TimeSpan.FromMilliseconds(12)
            };

            var httpEntry = CassetteArchive.FromExchange(0, req, resp, includeSecrets: false);
            var wsEntry = CassetteArchive.FromFrames(
                1, "ws", "GET", "https://u:WS_URL_PW@api.corp.test/ws?token=WS_QTOK",
                [new KeyValuePair<string, string>("Authorization", "Bearer WS_HDR_TOK")],
                101, [],
                [
                    new CassetteFrame { Direction = "recv", Opcode = "text", Payload = $"{{\"password\":\"WS_JSON_PW\",\"jwt\":\"{jwt}\"}}", OffsetMs = 10 },
                    new CassetteFrame { Direction = "recv", Opcode = "text", Payload = "Authorization: Bearer WS_TEXT_BEARER_SECRET", OffsetMs = 20 }
                ],
                includeSecrets: false);

            var doc = new CassetteDocument { Entries = [httpEntry, wsEntry] };
            string path = Path.Combine(dir, "redacted.certsnap");
            CassetteArchive.Save(doc, path, compress: false);
            string raw = File.ReadAllText(path);

            string[] sentinels =
            [
                "URL_PASS_123", "QUERY_KEY_999", "HDR_SECRET_TOKEN", "COOKIE_SECRET_88",
                "BODY_PW_777", "BODY_TOK_555", "RESP_COOKIE_44", "RESP_ACCESS_333",
                "WS_URL_PW", "WS_QTOK", "WS_HDR_TOK", "WS_JSON_PW", "WS_TEXT_BEARER_SECRET", jwt
            ];
            foreach (string s in sentinels)
                Assert.DoesNotContain(s, raw, StringComparison.Ordinal);

            // GZip bomb streaming decompression cap test (tiny compressed stream expanding > 1 MiB cap)
            using var bombStream = new MemoryStream();
            using (var gz = new GZipStream(bombStream, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                byte[] prefix = Encoding.UTF8.GetBytes("{\"schemaVersion\":1,\"entries\":[{\"responseBody\":\"");
                gz.Write(prefix, 0, prefix.Length);
                byte[] chunk = new byte[65536];
                Array.Fill(chunk, (byte)'A');
                for (int i = 0; i < 32; i++) // 2 MiB decompressed
                    gz.Write(chunk, 0, chunk.Length);
                byte[] suffix = Encoding.UTF8.GetBytes("\"}]}");
                gz.Write(suffix, 0, suffix.Length);
            }
            bombStream.Position = 0;
            Assert.True(bombStream.Length < 16384, "Compressed bomb should be tiny");
            Assert.Throws<InvalidDataException>(() => CassetteArchive.Load(bombStream, maxBytes: 512 * 1024));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Send_and_batch_cassette_flags_and_TcpListener_DigitalTwin_http_sse_ws_playback()
    {
        string dir = NewTempDir();
        try
        {
            var scenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/items" }, "respond": { "status": 200, "headers": { "X-Custom": "alpha", "Content-Type": "application/json" }, "body": "{\"items\":[1,2,3]}" } }
                  ]
                }
                """);
            Assert.Empty(scenario.Warnings);
            await using var mock = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);

            // 1. send --cassette appends redacted entry
            string sendCas = Path.Combine(dir, "send.certsnap");
            Assert.Equal(ExitCodes.Ok, CliApp.Run(
                ["send", $"{mock.BaseUrl.TrimEnd('/')}/items?api_key=SENDSECRET", "--cassette", sendCas, "--no-auto-token"],
                new StringWriter(), new StringWriter(), services: CreateServices(dir)));
            var sendDoc = CassetteArchive.Load(sendCas);
            Assert.Single(sendDoc.Entries);
            Assert.DoesNotContain("SENDSECRET", sendDoc.Entries[0].Url);

            // 2. batch --cassette records batch run
            string batchCas = Path.Combine(dir, "batch.certsnap");
            using (var input = new StringReader($"{mock.BaseUrl.TrimEnd('/')}/items\n{mock.BaseUrl.TrimEnd('/')}/items\n"))
            {
                Assert.Equal(ExitCodes.Ok, CliApp.Run(
                    ["batch", "-", "--cassette", batchCas],
                    input, new StringWriter(), new StringWriter(), services: CreateServices(dir)));
            }
            var batchDoc = CassetteArchive.Load(batchCas);
            Assert.Equal(2, batchDoc.Entries.Count);

            // 3. Build multi-protocol cassette (HTTP + SSE + WebSocket) and serve via TcpListener DigitalTwinServer!
            string twinCasPath = Path.Combine(dir, "multi.certsnap");
            var multi = new CassetteDocument
            {
                Entries =
                [
                    new CassetteEntry
                    {
                        Index = 0, Protocol = "http1", Method = "GET", Url = "http://twin.local/api/hello",
                        StatusCode = 200, ResponseContentType = "application/json",
                        ResponseHeaders = [new CassetteHeader("X-Twin-Replay", "golden")],
                        ResponseBody = "{\"hello\":\"cassette\"}"
                    },
                    new CassetteEntry
                    {
                        Index = 1, Protocol = "sse", Method = "GET", Url = "http://twin.local/events",
                        StatusCode = 200, ResponseContentType = "text/event-stream",
                        Frames =
                        [
                            new CassetteFrame { Direction = "recv", Id = "1", Event = "tick", Payload = "first", OffsetMs = 0 },
                            new CassetteFrame { Direction = "recv", Id = "2", Event = "tick", Payload = "lineA\nlineB", OffsetMs = 5 }
                        ]
                    },
                    new CassetteEntry
                    {
                        Index = 2, Protocol = "ws", Method = "GET", Url = "http://twin.local/ws",
                        StatusCode = 101,
                        Frames =
                        [
                            new CassetteFrame { Direction = "send", Opcode = "text", Payload = "ping", OffsetMs = 0 },
                            new CassetteFrame { Direction = "recv", Opcode = "text", Payload = "hello-ws", OffsetMs = 5 },
                            new CassetteFrame { Direction = "recv", Opcode = "binary", Encoding = "base64", Payload = Convert.ToBase64String([1, 2, 3, 4]), OffsetMs = 10 }
                        ]
                    }
                ]
            };
            CassetteArchive.Save(multi, twinCasPath, compress: true);

            // 4. Standalone `certapi twin --cassette <file> --check` works without --openapi/--har
            var checkOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["twin", "--cassette", twinCasPath, "--check"], checkOut, new StringWriter(), services: CreateServices(dir)));
            Assert.Contains("3 cassette entry", checkOut.ToString());

            // 5. Live DigitalTwinServer HTTP + SSE + WebSocket playback
            using var engine = new DigitalTwinEngine();
            engine.LoadCassette(CassetteArchive.Load(twinCasPath));
            await using var twin = new DigitalTwinServer(engine, port: 0);
            twin.Start();

            using var http = new HttpClient();

            // HTTP replay check
            using (var r = await http.GetAsync($"{twin.BaseUrl}/api/hello"))
            {
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                Assert.Equal("golden", r.Headers.GetValues("X-Twin-Replay").First());
                Assert.Contains("\"cassette\"", await r.Content.ReadAsStringAsync());
            }

            // Flushed SSE replay check
            using (var r = await http.GetAsync($"{twin.BaseUrl}/events", HttpCompletionOption.ResponseHeadersRead))
            {
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                Assert.Equal("text/event-stream", r.Content.Headers.ContentType?.MediaType);
                string sseText = await r.Content.ReadAsStringAsync();
                Assert.Contains("id: 1\nevent: tick\ndata: first\n\n", sseText);
                Assert.Contains("id: 2\nevent: tick\ndata: lineA\ndata: lineB\n\n", sseText);
            }

            // RFC 6455 WebSocket replay check
            using var ws = new ClientWebSocket();
            await ws.ConnectAsync(new Uri($"ws://127.0.0.1:{twin.Port}/ws"), CancellationToken.None);
            await ws.SendAsync(Encoding.UTF8.GetBytes("ping"), WebSocketMessageType.Text, true, CancellationToken.None);

            byte[] buf = new byte[1024];
            var msg1 = await ws.ReceiveAsync(buf, CancellationToken.None);
            Assert.Equal(WebSocketMessageType.Text, msg1.MessageType);
            Assert.Equal("hello-ws", Encoding.UTF8.GetString(buf, 0, msg1.Count));

            var msg2 = await ws.ReceiveAsync(buf, CancellationToken.None);
            Assert.Equal(WebSocketMessageType.Binary, msg2.MessageType);
            Assert.Equal(new byte[] { 1, 2, 3, 4 }, buf[..msg2.Count]);

            var closeMsg = await ws.ReceiveAsync(buf, CancellationToken.None);
            Assert.Equal(WebSocketMessageType.Close, closeMsg.MessageType);
            Assert.Equal(WebSocketCloseStatus.NormalClosure, closeMsg.CloseStatus);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Cassette_hardening_alg_none_jwt_sse_json_link_header_export_har_replay_prefix_and_batch_ndjson()
    {
        string dir = NewTempDir();
        try
        {
            // 1. alg=none unsigned JWT (trailing dot), SSE data: JSON, header lines in WS frame, and Link header
            string unsignedJwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyOTk5In0.";
            var req = new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = "https://api.corp.test/stream",
                Headers = [new KeyValuePair<string, string>("Referer", "https://app.corp/cb?token=REF_TOK_999")]
            };
            var resp = new ApiResponse
            {
                StatusCode = 200,
                ReasonPhrase = "OK",
                ContentType = "text/event-stream",
                Headers =
                [
                    new KeyValuePair<string, string>("Link", "<https://api.corp.test/next?api_key=LINK_KEY_888>; rel=\"next\""),
                    new KeyValuePair<string, string>("Location", "/redirect?code=REL_CODE_777&sig=REL_SIG_666")
                ],
                Body = Encoding.UTF8.GetBytes($"id: 1\nevent: auth\ndata: {{\"access_token\":\"SSE_AT_555\",\"jwt\":\"{unsignedJwt}\"}}\n\n")
            };

            var entry = CassetteArchive.FromExchange(0, req, resp, includeSecrets: false);
            var wsEntry = CassetteArchive.FromFrames(
                1, "ws", "GET", "https://api.corp.test/ws", [], 101, [],
                [new CassetteFrame { Direction = "recv", Opcode = "text", Payload = $"X-Api-Key: WS_KEY_444\nCookie: sid=WS_SID_333\n{unsignedJwt}" }],
                includeSecrets: false);

            string redPath = Path.Combine(dir, "hardened.certsnap");
            CassetteArchive.Save(new CassetteDocument { Entries = [entry, wsEntry] }, redPath, compress: false);
            string saved = File.ReadAllText(redPath);
            foreach (string secret in new[] { unsignedJwt, "REF_TOK_999", "LINK_KEY_888", "REL_CODE_777", "REL_SIG_666", "SSE_AT_555", "WS_KEY_444", "WS_SID_333" })
                Assert.DoesNotContain(secret, saved, StringComparison.Ordinal);

            // 2. Unredacted cassette (SecretsIncluded=true) must still redact on export-har and default inspect
            var rawEntry = CassetteArchive.FromExchange(0, req, resp, includeSecrets: true);
            string rawPath = Path.Combine(dir, "raw.certsnap");
            CassetteArchive.Save(new CassetteDocument { SecretsIncluded = true, Entries = [rawEntry] }, rawPath, compress: false);

            string harOut = Path.Combine(dir, "clean.har");
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "export-har", rawPath, "-o", harOut], new StringWriter(), new StringWriter(), services: CreateServices(dir)));
            string harText = File.ReadAllText(harOut);
            foreach (string secret in new[] { "REF_TOK_999", "LINK_KEY_888", "REL_CODE_777", "REL_SIG_666", "SSE_AT_555", unsignedJwt })
                Assert.DoesNotContain(secret, harText, StringComparison.Ordinal);

            var inspectOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "inspect", rawPath, "--entry", "0", "--json"], inspectOut, new StringWriter(), services: CreateServices(dir)));
            foreach (string secret in new[] { "REF_TOK_999", "LINK_KEY_888", "REL_CODE_777", "SSE_AT_555", unsignedJwt })
                Assert.DoesNotContain(secret, inspectOut.ToString(), StringComparison.Ordinal);

            // 3. replay --entry rejects ws/sse stream entries clearly with exit 3
            var wsErr = new StringWriter();
            Assert.Equal(ExitCodes.Data, CliApp.Run(["cassette", "replay", redPath, "--entry", "1"], new StringWriter(), wsErr, services: CreateServices(dir)));
            Assert.Contains("twin --cassette", wsErr.ToString());

            // 4. replay --base-url preserves path prefix and redacts credentials in RightSource --json
            var prefixScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/v2/orders" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"ok\":true}" } }
                  ]
                }
                """);
            await using var prefixSrv = MockServer.Start(0, MockTlsMode.Http, scenario: prefixScenario);
            string ordCas = Path.Combine(dir, "ord.certsnap");
            CassetteArchive.Save(new CassetteDocument
            {
                Entries =
                [
                    new CassetteEntry
                    {
                        Index = 0, Protocol = "http1", Method = "GET", Url = "http://old.test/orders", StatusCode = 200,
                        ResponseContentType = "application/json",
                        ResponseHeaders = [new CassetteHeader("Content-Type", "application/json")],
                        ResponseBody = "{\"ok\":true}"
                    }
                ]
            }, ordCas);
            var replayOut = new StringWriter();
            string baseWithCreds = $"http://svc:REPLAY_PASS_123@127.0.0.1:{prefixSrv.Port}/v2";
            Assert.Equal(ExitCodes.Ok, CliApp.Run(
                ["cassette", "replay", ordCas, "--base-url", baseWithCreds, "--diff", "--fail-on-diff", "--json"],
                replayOut, new StringWriter(), services: CreateServices(dir)));
            Assert.DoesNotContain("REPLAY_PASS_123", replayOut.ToString(), StringComparison.Ordinal);

            // 5. batch --ndjson --cassette without --max-body does NOT leak bodyPreview on stdout
            var secretBodyScenario = MockScenario.Parse("""
                {
                  "routes": [
                    { "match": { "method": "GET", "path": "/secret" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"access_token\":\"BATCH_BODY_SECRET_999\"}" } }
                  ]
                }
                """);
            await using var batchSrv = MockServer.Start(0, MockTlsMode.Http, scenario: secretBodyScenario);
            string batchCas = Path.Combine(dir, "batch-clean.certsnap");
            var batchOut = new StringWriter();
            using (var input = new StringReader($"{batchSrv.BaseUrl.TrimEnd('/')}/secret\n"))
            {
                Assert.Equal(ExitCodes.Ok, CliApp.Run(["batch", "-", "--ndjson", "--cassette", batchCas], input, batchOut, new StringWriter(), services: CreateServices(dir)));
            }
            Assert.DoesNotContain("BATCH_BODY_SECRET_999", batchOut.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("bodyPreview", batchOut.ToString(), StringComparison.Ordinal);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task DigitalTwinServer_hardening_chunked_overflow_head_content_encoding_post_sse_timeout_and_crud_cursor()
    {
        using var engine = new DigitalTwinEngine();
        engine.LoadOpenApiJson("""
            {
              "openapi": "3.0.3",
              "paths": {
                "/items": {
                  "get": { "responses": { "200": { "description": "ok" } } },
                  "head": { "responses": { "200": { "description": "ok" } } },
                  "post": { "responses": { "201": { "description": "created" } } }
                },
                "/items/{id}": {
                  "delete": { "responses": { "204": { "description": "deleted" } } }
                }
              }
            }
            """);
        engine.LoadCassette(new CassetteDocument
        {
            Entries =
            [
                new CassetteEntry
                {
                    Index = 0, Protocol = "http1", Method = "GET", Url = "http://t.local/items",
                    StatusCode = 200, ResponseContentType = "application/json",
                    ResponseHeaders = [new CassetteHeader("Content-Encoding", "gzip"), new CassetteHeader("X-Order", "first")],
                    ResponseBody = "[\"first\"]"
                },
                new CassetteEntry
                {
                    Index = 1, Protocol = "http1", Method = "GET", Url = "http://t.local/items",
                    StatusCode = 200, ResponseContentType = "application/json",
                    ResponseBody = "[\"second\"]"
                },
                new CassetteEntry
                {
                    Index = 2, Protocol = "sse", Method = "POST", Url = "http://t.local/chat/stream",
                    StatusCode = 200, ResponseContentType = "text/event-stream",
                    ResponseHeaders = [new CassetteHeader("Access-Control-Allow-Origin", "https://ui.corp")],
                    Frames =
                    [
                        new CassetteFrame { Direction = "send", Payload = "ignored-client-frame", OffsetMs = 0 },
                        new CassetteFrame { Direction = "recv", Event = "msg", Payload = "safe\revent: injected\rdata: pwned", OffsetMs = 0 }
                    ]
                }
            ]
        });

        await using var twin = new DigitalTwinServer(engine, port: 0) { RequestReadTimeout = TimeSpan.FromMilliseconds(250) };
        twin.Start();

        // 1. Stateful CRUD does NOT advance sequential cassette cursor; Content-Encoding: gzip stripped!
        using var handler = new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All };
        using var http = new HttpClient(handler);
        Assert.Equal(HttpStatusCode.Created, (await http.PostAsync($"{twin.BaseUrl}/items", new StringContent("{\"id\":\"1\"}", Encoding.UTF8, "application/json"))).StatusCode);
        string fromCrud = await http.GetStringAsync($"{twin.BaseUrl}/items");
        Assert.Contains("\"id\":\"1\"", fromCrud);
        Assert.Equal(HttpStatusCode.NoContent, (await http.DeleteAsync($"{twin.BaseUrl}/items/1")).StatusCode);
        using (var rFallback = await http.GetAsync($"{twin.BaseUrl}/items"))
        {
            Assert.Equal(HttpStatusCode.OK, rFallback.StatusCode);
            Assert.DoesNotContain("gzip", rFallback.Content.Headers.ContentEncoding);
            Assert.Equal("[\"first\"]", await rFallback.Content.ReadAsStringAsync());
        }

        // 2. POST SSE works, preserves CORS header, skips send frames, and normalizes bare \r against event injection
        using (var sseResp = await http.PostAsync($"{twin.BaseUrl}/chat/stream", new StringContent("{}")))
        {
            Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);
            Assert.Equal("https://ui.corp", sseResp.Headers.GetValues("Access-Control-Allow-Origin").First());
            string sseBody = await sseResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("ignored-client-frame", sseBody);
            Assert.Contains("data: safe\ndata: event: injected\ndata: data: pwned\n\n", sseBody);
        }

        // 3. HEAD suppresses wire body bytes
        static async Task<string> SendRawAsync(int port, string rawHttp)
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port);
            using var s = tcp.GetStream();
            byte[] reqBytes = Encoding.ASCII.GetBytes(rawHttp);
            await s.WriteAsync(reqBytes);
            await s.FlushAsync();
            tcp.Client.Shutdown(SocketShutdown.Send);
            using var ms = new MemoryStream();
            await s.CopyToAsync(ms);
            return Encoding.UTF8.GetString(ms.ToArray());
        }

        string headRaw = await SendRawAsync(twin.Port, "HEAD /items HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", headRaw);
        int hdrEnd = headRaw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        Assert.True(hdrEnd > 0);
        Assert.Equal(0, headRaw[(hdrEnd + 4)..].Length);

        // 4. Chunked signed-long overflow -> 413 (NOT 500!), bad terminator -> 400, truncated EOF trailer -> 400
        string overflowResp = await SendRawAsync(twin.Port, "POST /items HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n7fffffffffffffff\r\n");
        Assert.StartsWith("HTTP/1.1 413 ", overflowResp);

        string badTermResp = await SendRawAsync(twin.Port, "POST /items HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naGARBAGE\r\n0\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 400 ", badTermResp);

        string truncTrailerResp = await SendRawAsync(twin.Port, "POST /items HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n");
        Assert.StartsWith("HTTP/1.1 400 ", truncTrailerResp);

        // 5. Idle Slowloris socket closes promptly via RequestReadTimeout
        using var idle = new TcpClient();
        await idle.ConnectAsync(IPAddress.Loopback, twin.Port);
        using var idleStream = idle.GetStream();
        await idleStream.WriteAsync(Encoding.ASCII.GetBytes("GET /items HTTP/1.1\r\n"));
        byte[] probe = new byte[16];
        int n = await idleStream.ReadAsync(probe).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(0, n);

        // 6. HEAD falls back to GET on GET-only cassette route (returns 200 + Content-Length > 0, 0 wire body bytes);
        //    204 with non-empty recorded body omits Content-Length and sends 0 body bytes.
        var headEngine = new DigitalTwinEngine();
        headEngine.LoadCassette(new CassetteDocument
        {
            Entries =
            [
                new CassetteEntry
                {
                    Index = 0, Protocol = "http1", Method = "GET", Url = "http://t.local/only-get",
                    StatusCode = 200, ResponseContentType = "application/json", ResponseBody = "[1,2,3]"
                },
                new CassetteEntry
                {
                    Index = 1, Protocol = "http1", Method = "GET", Url = "http://t.local/no-content",
                    StatusCode = 204, ResponseContentType = "application/json", ResponseBody = "{\"stale\":1}"
                },
                new CassetteEntry
                {
                    Index = 2, Protocol = "sse", Method = "GET", Url = "http://t.local/bad-b64-sse",
                    StatusCode = 200, ResponseContentType = "text/event-stream",
                    Frames = [new CassetteFrame { Direction = "recv", Event = "e", Payload = "!!!not-base64!!!", Encoding = "base64", OffsetMs = 0 }]
                },
                new CassetteEntry
                {
                    Index = 3, Protocol = "ws", Method = "GET", Url = "http://t.local/ws-get-only",
                    StatusCode = 101,
                    Frames = [new CassetteFrame { Direction = "recv", Opcode = "text", Payload = "hi", OffsetMs = 0 }]
                }
            ]
        });
        await using var headTwin = new DigitalTwinServer(headEngine, port: 0) { RequestReadTimeout = TimeSpan.FromSeconds(2) };
        headTwin.Start();

        string headGetFallback = await SendRawAsync(headTwin.Port, "HEAD /only-get HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", headGetFallback);
        Assert.Contains("Content-Length: 7\r\n", headGetFallback);
        int hIdx = headGetFallback.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        Assert.Equal(0, headGetFallback[(hIdx + 4)..].Length);

        string noContentRaw = await SendRawAsync(headTwin.Port, "GET /no-content HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 204 No Content\r\n", noContentRaw);
        Assert.DoesNotContain("Content-Length:", noContentRaw, StringComparison.OrdinalIgnoreCase);
        int ncIdx = noContentRaw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        Assert.Equal(0, noContentRaw[(ncIdx + 4)..].Length);

        // 7. Expect: 100-continue yields HTTP/1.1 100 Continue when client pauses for interim response before sending body
        using (var tcp100 = new TcpClient())
        {
            await tcp100.ConnectAsync(IPAddress.Loopback, headTwin.Port);
            using var s100 = tcp100.GetStream();
            await s100.WriteAsync(Encoding.ASCII.GetBytes("POST /only-get HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n"));
            await s100.FlushAsync();
            byte[] interimBuf = new byte[64];
            int interimN = await s100.ReadAsync(interimBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            string interim = Encoding.ASCII.GetString(interimBuf, 0, interimN);
            Assert.StartsWith("HTTP/1.1 100 Continue\r\n\r\n", interim);
            await s100.WriteAsync(Encoding.ASCII.GetBytes("{}"));
            await s100.FlushAsync();
            tcp100.Client.Shutdown(SocketShutdown.Send);
            using var restMs = new MemoryStream();
            await s100.CopyToAsync(restMs);
            Assert.StartsWith("HTTP/1.1 404 ", Encoding.ASCII.GetString(restMs.ToArray()));
        }

        // 8. Chunked trailers exceeding MaxHeaderBytes -> 431 Request Header Fields Too Large
        var bigTrailers = new StringBuilder("POST /only-get HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n");
        for (int i = 0; i < 900; i++)
            bigTrailers.Append("X-Trailer-").Append(i).Append(": ").Append('a', 80).Append("\r\n");
        bigTrailers.Append("\r\n");
        string trailer431 = await SendRawAsync(headTwin.Port, bigTrailers.ToString());
        Assert.StartsWith("HTTP/1.1 431 ", trailer431);

        // 9. POST WebSocket upgrade rejected (RFC 6455 requires GET)
        string postWs = await SendRawAsync(headTwin.Port,
            "POST /ws-get-only HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        Assert.DoesNotContain("HTTP/1.1 101 ", postWs);

        // 10. Invalid base64 after SSE 200 headers are written does NOT append HTTP/1.1 500 onto the stream
        string badB64Sse = await SendRawAsync(headTwin.Port, "GET /bad-b64-sse HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", badB64Sse);
        Assert.DoesNotContain("HTTP/1.1 500", badB64Sse);
    }

    [Fact]
    public async Task Cassette_structural_json_sse_framing_jwt_and_send_redaction_hold()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p19-r2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // 1. Benign JSON fields stay intact with valid JSON syntax and exact numeric types;
            //    secret JSON keys and inline secrets inside escaped strings are redacted cleanly.
            string benignAndSecret = """{"author":"Alice","assignedTo":"team-1","design":"v2","max_tokens":4096,"signal":-65,"tokenCount":5,"token_ttl":1e5,"cmd":"curl -d \"code=ESC_CODE_99\"","access_token":"AT_SECRET_11","pin":4321}""";
            string redactedJson = CassetteArchive.RedactTextPayload(benignAndSecret, "application/json");
            Assert.DoesNotContain("ESC_CODE_99", redactedJson);
            Assert.DoesNotContain("AT_SECRET_11", redactedJson);
            Assert.DoesNotContain("4321", redactedJson);
            using (var doc = JsonDocument.Parse(redactedJson))
            {
                var root = doc.RootElement;
                Assert.Equal("Alice", root.GetProperty("author").GetString());
                Assert.Equal("team-1", root.GetProperty("assignedTo").GetString());
                Assert.Equal("v2", root.GetProperty("design").GetString());
                Assert.Equal(4096, root.GetProperty("max_tokens").GetInt32());
                Assert.Equal(-65, root.GetProperty("signal").GetInt32());
                Assert.Equal(5, root.GetProperty("tokenCount").GetInt32());
                Assert.Equal(1e5, root.GetProperty("token_ttl").GetDouble());
                Assert.Equal(JsonValueKind.String, root.GetProperty("cmd").ValueKind);
                Assert.Equal("[REDACTED]", root.GetProperty("access_token").GetString());
            }

            // 2. SSE FromExchange redaction preserves single-line valid JSON after data: and replays cleanly via DigitalTwinServer
            string rawSse = "id: 1\nevent: auth\ndata: {\"access_token\":\"SSE_TOK_555\",\"user\":\"alice\"}\n\n";
            string redSse = CassetteArchive.RedactTextPayload(rawSse, "text/event-stream");
            Assert.DoesNotContain("SSE_TOK_555", redSse);
            string[] sseLines = redSse.Replace("\r\n", "\n").Split('\n');
            string dataLine = Assert.Single(sseLines, l => l.StartsWith("data:", StringComparison.Ordinal));
            using (var sseJson = JsonDocument.Parse(dataLine[5..].Trim()))
            {
                Assert.Equal("[REDACTED]", sseJson.RootElement.GetProperty("access_token").GetString());
                Assert.Equal("alice", sseJson.RootElement.GetProperty("user").GetString());
            }

            // 3. JwtRegex & RedactHeaderValue / RedactUrlOrRelative edge cases:
            //    signed JWT before '&', in URL path '/', non-eyJ payload ('eyI'), unsigned JWT in Location,
            //    protocol-relative //user:pass@host, x-goog-signature/credential, multi-URL & Bearer inside names.
            string jwtQuery = "https://api.corp/cb?state=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.SIG_Q_123&next=/home";
            string jwtPath = "https://api.corp/verify/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.SIG_P_456/confirm";
            string jwtNonEyJ = "payload=eyJhbGciOiJIUzI1NiJ9.eyIxIjoiYWRtaW4ifQ.SIG_N_789";
            string unsignedJwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";

            Assert.DoesNotContain("SIG_Q_123", CassetteArchive.RedactTextPayload(jwtQuery, "text/plain"));
            Assert.DoesNotContain("SIG_P_456", CassetteArchive.RedactTextPayload(jwtPath, "text/plain"));
            Assert.DoesNotContain("SIG_N_789", CassetteArchive.RedactTextPayload(jwtNonEyJ, "text/plain"));
            Assert.DoesNotContain("SIG_Q_123", HtmlReportBuilder.RedactFreeText(jwtQuery));
            Assert.DoesNotContain("SIG_P_456", HtmlReportBuilder.RedactFreeText(jwtPath));
            Assert.DoesNotContain("SIG_N_789", HtmlReportBuilder.RedactFreeText(jwtNonEyJ));

            string locAbsJwt = CassetteArchive.RedactHeaderValue("Location", $"https://app.corp/cb?state={unsignedJwt}");
            string locRelJwt = CassetteArchive.RedactHeaderValue("Location", $"/cb?state={unsignedJwt}");
            string locProtoRel = CassetteArchive.RedactHeaderValue("Location", "//svc:PASS_REL_99@evil.corp/cb?code=C1");
            string linkGcs = CassetteArchive.RedactHeaderValue("Link", "</next?x-goog-signature=GCS_SIG_99&x-goog-credential=GCS_CR_99&authorization=AUTH_99>; rel=\"next\"");
            string multiUrl = CassetteArchive.RedactUrlOrRelative("https://u:PASS1@a.corp/v1 vs https://u:PASS2@b.corp/v1 (Bearer INLINE_TOK_77)");

            Assert.DoesNotContain("eyJhbGciOiJub25lIn0", locAbsJwt);
            Assert.DoesNotContain("eyJhbGciOiJub25lIn0", locRelJwt);
            Assert.DoesNotContain("PASS_REL_99", locProtoRel);
            Assert.DoesNotContain("C1", locProtoRel);
            Assert.DoesNotContain("GCS_SIG_99", linkGcs);
            Assert.DoesNotContain("GCS_CR_99", linkGcs);
            Assert.DoesNotContain("AUTH_99", linkGcs);
            Assert.DoesNotContain("PASS1", multiUrl);
            Assert.DoesNotContain("PASS2", multiUrl);
            Assert.DoesNotContain("INLINE_TOK_77", multiUrl);

            // 4. FormatInspectText (text mode) AND ComparePair (headers + bodies) redact SecretsIncluded cassettes
            var secretLeft = new CassetteDocument
            {
                SecretsIncluded = true,
                Entries =
                [
                    new CassetteEntry
                    {
                        Index = 0, Protocol = "http1", Method = "GET", Url = "https://u:TEXTPASS@api.corp/v1?api_key=TEXTKEY",
                        StatusCode = 200,
                        ResponseHeaders = [new CassetteHeader("Location", "/cb?code=HDR_LEFT_11")],
                        ResponseContentType = "application/json",
                        ResponseBody = "{\"access_token\":\"BODY_LEFT_22\",\"author\":\"Alice\"}"
                    }
                ]
            };
            var secretRight = new CassetteDocument
            {
                SecretsIncluded = true,
                Entries =
                [
                    new CassetteEntry
                    {
                        Index = 0, Protocol = "http1", Method = "GET", Url = "https://u:TEXTPASS@api.corp/v1?api_key=TEXTKEY",
                        StatusCode = 200,
                        ResponseHeaders = [new CassetteHeader("Location", "/cb?code=HDR_RIGHT_33")],
                        ResponseContentType = "application/json",
                        ResponseBody = "{\"access_token\":\"BODY_RIGHT_44\",\"author\":\"Bob\"}"
                    }
                ]
            };
            string inspectText = CassetteArchive.FormatInspectText(CassetteArchive.RedactDocument(secretLeft), entryIndex: 0);
            Assert.DoesNotContain("TEXTPASS", inspectText);
            Assert.DoesNotContain("TEXTKEY", inspectText);
            Assert.DoesNotContain("HDR_LEFT_11", inspectText);
            Assert.DoesNotContain("BODY_LEFT_22", inspectText);

            var diffReport = CassetteArchive.Diff(secretLeft, secretRight, "left", "right");
            string diffText = CassetteArchive.FormatDiffText(diffReport);
            Assert.DoesNotContain("HDR_LEFT_11", diffText);
            Assert.DoesNotContain("HDR_RIGHT_33", diffText);
            Assert.DoesNotContain("BODY_LEFT_22", diffText);
            Assert.DoesNotContain("BODY_RIGHT_44", diffText);
            Assert.Contains("author", diffText); // non-secret diff still caught!

            // 5. send --cassette forces includeSecrets=false EVEN WHEN --har-include-secrets is passed
            var sc = MockScenario.Parse("""
                {
                  "routes": [
                    {
                      "match": { "method": "GET", "path": "/secret-ep" },
                      "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"access_token\":\"SEND_CAS_SECRET_88\"}" }
                    }
                  ]
                }
                """);
            await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: sc);
            string harOut = Path.Combine(dir, "s.har");
            string casOut = Path.Combine(dir, "s.certsnap");
            var services = new CliServices { WorkingDirectory = dir, LiveStatePath = Path.Combine(dir, "ws.json"), UserConfigPath = null, IsGuiRunning = () => false };
            int rc = CliApp.Run(["send", $"{srv.BaseUrl}secret-ep?api_key=SEND_Q_99", "--har", harOut, "--har-include-secrets", "--cassette", casOut],
                new StringWriter(), new StringWriter(), services: services);
            Assert.Equal(ExitCodes.Ok, rc);
            var recorded = CassetteArchive.Load(casOut);
            Assert.False(recorded.SecretsIncluded);
            string casJson = CassetteArchive.SerializeJson(recorded);
            Assert.DoesNotContain("SEND_CAS_SECRET_88", casJson);
            Assert.DoesNotContain("SEND_Q_99", casJson);

            // 6. Standalone CassetteArchive.JwtRegex (JSON value with no ':'/'=' so HtmlReportBuilder fallback is skipped),
            //    protocol-relative URL containing https:// in query, oauth2Token camelCase boundary,
            //    CompareWithLive on --include-secrets cassette with numeric pin, and cross-mode Diff symmetry.
            string jsonJwtOnly = CassetteArchive.RedactTextPayload("{\"jwt\":\"eyJhbGciOiJIUzI1NiJ9.eyIxIjoiYWRtaW4ifQ.SIG_JSON_ONLY\",\"oauth2Token\":\"OAUTH_TOK_42\"}", "application/json");
            Assert.DoesNotContain("SIG_JSON_ONLY", jsonJwtOnly);
            Assert.DoesNotContain("OAUTH_TOK_42", jsonJwtOnly);

            string protoRelWithEmbeddedScheme = CassetteArchive.RedactUrlOrRelative("//user:SECRET_PW_99@host.corp/cb?next=https://example.com");
            Assert.DoesNotContain("SECRET_PW_99", protoRelWithEmbeddedScheme);

            var pinSc = MockScenario.Parse("""
                { "routes": [ { "match": { "method": "GET", "path": "/pin" }, "respond": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "{\"pin\":98765,\"ok\":true}" } } ] }
                """);
            await using var pinSrv = MockServer.Start(0, MockTlsMode.Http, scenario: pinSc);
            string pinSecPath = Path.Combine(dir, "pin-sec.certsnap");
            string pinRedPath = Path.Combine(dir, "pin-red.certsnap");
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "record", pinSecPath, "--url", $"{pinSrv.BaseUrl}pin", "--include-secrets"], new StringWriter(), new StringWriter(), services: services));
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "record", pinRedPath, "--url", $"{pinSrv.BaseUrl}pin"], new StringWriter(), new StringWriter(), services: services));

            // Replaying an --include-secrets cassette against the identical server MUST be identical (exit 0)
            var replaySecOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "replay", pinSecPath, "--diff", "--fail-on-diff", "--json"], replaySecOut, new StringWriter(), services: services));
            Assert.DoesNotContain("98765", replaySecOut.ToString());

            // Cross-mode Diff(redacted, secretsIncluded) on identical responses MUST also be identical
            var crossDiff = CassetteArchive.Diff(CassetteArchive.Load(pinRedPath), CassetteArchive.Load(pinSecPath), "red", "sec");
            Assert.True(crossDiff.Identical, string.Join("; ", crossDiff.Entries.SelectMany(e => e.Differences)));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
