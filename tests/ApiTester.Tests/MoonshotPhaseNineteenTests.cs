using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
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
}
