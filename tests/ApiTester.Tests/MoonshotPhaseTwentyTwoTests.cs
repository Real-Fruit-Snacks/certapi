using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;
using ApiTester.Grpc;

namespace ApiTester.Tests;

/// <summary>End-to-end tests for Wave 4 Phase 22: first-class <c>certapi graphql</c> (introspect,
/// query, RFC <c>graphql-transport-ws</c> and GraphQL-over-SSE subscribe), zero-schema
/// <c>.proto</c> inference (<see cref="ProtoSchemaInferrer"/> + <c>certapi export proto</c>),
/// and cross-platform portable <c>net10.0</c> runtime guards.</summary>
public sealed class MoonshotPhaseTwentyTwoTests
{
    private const string SampleIntrospectionJson = """
        {
          "data": {
            "__schema": {
              "queryType": { "name": "Query" },
              "mutationType": { "name": "Mutation" },
              "subscriptionType": { "name": "Subscription" },
              "types": [
                {
                  "kind": "OBJECT",
                  "name": "Query",
                  "fields": [
                    {
                      "name": "health",
                      "args": [],
                      "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "String" } }
                    },
                    {
                      "name": "user",
                      "args": [
                        { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
                      ],
                      "type": { "kind": "OBJECT", "name": "User" }
                    }
                  ]
                },
                {
                  "kind": "OBJECT",
                  "name": "Mutation",
                  "fields": [
                    {
                      "name": "deleteUser",
                      "args": [
                        { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
                      ],
                      "type": { "kind": "SCALAR", "name": "Boolean" }
                    }
                  ]
                },
                {
                  "kind": "OBJECT",
                  "name": "Subscription",
                  "fields": [
                    {
                      "name": "ticks",
                      "args": [],
                      "type": { "kind": "SCALAR", "name": "Int" }
                    }
                  ]
                },
                {
                  "kind": "OBJECT",
                  "name": "User",
                  "fields": [
                    { "name": "id", "args": [], "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } },
                    { "name": "name", "args": [], "type": { "kind": "SCALAR", "name": "String" } }
                  ]
                }
              ]
            }
          }
        }
        """;

    private static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    private static (int Code, string Out, string Err) RunCli(string? stdinText, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        using var sr = new StringReader(stdinText ?? "");
        int code = CliApp.Run(args, sr, so, se, services: new CliServices { IsGuiRunning = () => false, UserConfigPath = null });
        return (code, so.ToString(), se.ToString());
    }

    // ------------------------------------------------------------------ Pillar 1: certapi graphql

    [Fact]
    public async Task Graphql_introspect_outputs_summary_sdl_and_writes_file()
    {
        int port = FreePort();
        var scenario = MockScenario.Parse(JsonSerializer.Serialize(new
        {
            routes = new object[]
            {
                new { match = new { method = "POST", path = "/graphql" }, respond = new { status = 200, headers = new Dictionary<string, string> { ["Content-Type"] = "application/json" }, body = SampleIntrospectionJson } }
            }
        }));
        await using var mock = MockServer.Start(port, MockTlsMode.Http, scenario: scenario);
        string url = $"http://127.0.0.1:{port}/graphql";

        var summary = RunCli(null, "graphql", "introspect", url);
        Assert.Equal(0, summary.Code);
        Assert.Contains("Query", summary.Out);
        Assert.Contains("User (2)", summary.Out);

        string outFile = Path.Combine(Path.GetTempPath(), $"certapi-gql-{Guid.NewGuid():N}.graphql");
        try
        {
            var sdl = RunCli(null, "graphql", "introspect", url, "--sdl", "--out", outFile);
            Assert.Equal(0, sdl.Code);
            Assert.True(File.Exists(outFile));
            string written = File.ReadAllText(outFile);
            Assert.Contains("type Query {", written);
            Assert.Contains("health: String!", written);
            Assert.Contains("type User {", written);
        }
        finally
        {
            if (File.Exists(outFile)) File.Delete(outFile);
        }
    }

    [Fact]
    public async Task Graphql_query_supports_variables_select_stdin_safe_mode_and_error_exit()
    {
        using var server = await StartLoopbackHttpAsync(async (req, resp) =>
        {
            string body = req.Body;
            using var doc = JsonDocument.Parse(body);
            string query = doc.RootElement.GetProperty("query").GetString() ?? "";
            string? op = doc.RootElement.TryGetProperty("operationName", out var opEl) && opEl.ValueKind == JsonValueKind.String
                ? opEl.GetString() : null;
            string id = doc.RootElement.TryGetProperty("variables", out var vars) && vars.TryGetProperty("id", out var idEl)
                ? idEl.GetString() ?? "" : "";

            if (query.Contains("failPlease", StringComparison.Ordinal))
                return (200, "application/json", """{"data":null,"errors":[{"message":"forced failure"}]}""");

            string json = JsonSerializer.Serialize(new
            {
                data = new { user = new { id, name = $"User-{id}", op = op ?? "" } }
            });
            return (200, "application/json", json);
        });

        string url = server.Url + "graphql";

        // Inline query + variables + operation + --select
        var ok = RunCli(null, "graphql", "query", url,
            "query GetUser($id: ID!) { user(id: $id) { id name } }",
            "--variables", """{"id":"42"}""",
            "--operation", "GetUser",
            "--select", "data.user.name");
        Assert.Equal(0, ok.Code);
        Assert.Equal("User-42", ok.Out.Trim());

        // Stdin @-
        var viaStdin = RunCli("query { user(id: \"7\") { name } }",
            "graphql", "query", url, "@-", "--variables", """{"id":"7"}""", "--select", "$.data.user.id");
        Assert.Equal(0, viaStdin.Code);
        Assert.Equal("7", viaStdin.Out.Trim());

        // Safe-mode allows read-only query
        var safeOk = RunCli(null, "--safe-mode", "graphql", "query", url, "query { user(id: \"1\") { name } }", "--json");
        Assert.Equal(0, safeOk.Code);
        Assert.Contains("User-", safeOk.Out);

        // Safe-mode blocks mutation BEFORE any network send
        var safeMut = RunCli(null, "--safe-mode", "graphql", "query", url, "mutation { deleteUser(id: \"1\") }");
        Assert.Equal(2, safeMut.Code);
        Assert.Contains("Safe mode", safeMut.Err);

        // Safe-mode blocks subscribe
        var safeSub = RunCli(null, "--safe-mode", "graphql", "subscribe", url, "subscription { ticks }");
        Assert.Equal(2, safeSub.Code);
        Assert.Contains("Safe mode", safeSub.Err);

        // GraphQL response errors return exit 1
        var err = RunCli(null, "graphql", "query", url, "query { failPlease }");
        Assert.Equal(1, err.Code);
        Assert.Contains("forced failure", err.Out);
    }

    [Fact]
    public async Task Graphql_subscribe_ws_speaks_rfc_graphql_transport_ws_including_ping_pong()
    {
        int port = FreePort();
        var negotiatedProtocol = "";
        bool sawConnectionInit = false;
        bool sawPong = false;
        bool sawSubscribe = false;
        bool sawComplete = false;

        using var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(serverCts.Token);
            using var stream = client.GetStream();
            var reqText = await ReadHttpHeadersAsync(stream, serverCts.Token);

            string? wsKey = null;
            foreach (string line in reqText.Split("\r\n"))
            {
                if (line.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase))
                    wsKey = line.Split(':', 2)[1].Trim();
                if (line.StartsWith("Sec-WebSocket-Protocol:", StringComparison.OrdinalIgnoreCase))
                    negotiatedProtocol = line.Split(':', 2)[1].Trim();
            }
            Assert.NotNull(wsKey);
            string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            string handshake =
                "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                $"Sec-WebSocket-Accept: {accept}\r\n" +
                "Sec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(handshake), serverCts.Token);

            using var ws = WebSocket.CreateFromStream(stream, isServer: true, subProtocol: "graphql-transport-ws", keepAliveInterval: TimeSpan.FromSeconds(30));

            // 1. Expect connection_init
            string initFrame = await ReceiveWsTextAsync(ws, serverCts.Token);
            using (var doc = JsonDocument.Parse(initFrame))
                sawConnectionInit = doc.RootElement.GetProperty("type").GetString() == "connection_init";

            // 2. Send ping first, wait for pong, then send connection_ack
            await SendWsTextAsync(ws, """{"type":"ping","payload":{"n":1}}""", serverCts.Token);
            string pongFrame = await ReceiveWsTextAsync(ws, serverCts.Token);
            using (var doc = JsonDocument.Parse(pongFrame))
                sawPong = doc.RootElement.GetProperty("type").GetString() == "pong"
                    && doc.RootElement.GetProperty("payload").GetProperty("n").GetInt32() == 1;

            await SendWsTextAsync(ws, """{"type":"connection_ack"}""", serverCts.Token);

            // 3. Expect subscribe
            string subFrame = await ReceiveWsTextAsync(ws, serverCts.Token);
            string subId;
            using (var doc = JsonDocument.Parse(subFrame))
            {
                sawSubscribe = doc.RootElement.GetProperty("type").GetString() == "subscribe"
                    && doc.RootElement.GetProperty("payload").GetProperty("query").GetString()!.Contains("ticks");
                subId = doc.RootElement.GetProperty("id").GetString()!;
            }

            // 4. Emit two next events and wait for client complete
            await SendWsTextAsync(ws, $"{{\"id\":\"{subId}\",\"type\":\"next\",\"payload\":{{\"data\":{{\"ticks\":1}}}}}}", serverCts.Token);
            await SendWsTextAsync(ws, $"{{\"id\":\"{subId}\",\"type\":\"next\",\"payload\":{{\"data\":{{\"ticks\":2}}}}}}", serverCts.Token);

            string completeFrame = await ReceiveWsTextAsync(ws, serverCts.Token);
            using (var doc = JsonDocument.Parse(completeFrame))
                sawComplete = doc.RootElement.GetProperty("type").GetString() == "complete";
        }, serverCts.Token);

        var r = RunCli(null, "graphql", "subscribe", $"ws://127.0.0.1:{port}/graphql",
            "subscription { ticks }", "--protocol", "ws", "--max-events", "2", "--timeout", "10", "--json");
        await serverTask;

        Assert.Equal(0, r.Code);
        Assert.Contains("graphql-transport-ws", negotiatedProtocol);
        Assert.True(sawConnectionInit);
        Assert.True(sawPong);
        Assert.True(sawSubscribe);
        Assert.True(sawComplete);
        string[] lines = r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(2, lines.Length);
        Assert.Contains("\"ticks\":1", lines[0]);
        Assert.Contains("\"ticks\":2", lines[1]);
    }

    [Fact]
    public async Task Graphql_subscribe_sse_streams_events_and_respects_max_events()
    {
        using var server = await StartLoopbackHttpAsync((req, _) =>
        {
            Assert.Equal("POST", req.Method);
            Assert.Contains("text/event-stream", req.Headers.GetValueOrDefault("accept", ""));
            string sse =
                "event: next\n" +
                "data: {\"data\":{\"ticks\":10}}\n\n" +
                "event: next\n" +
                "data: {\"data\":{\"ticks\":20}}\n\n" +
                "event: complete\n\n";
            return Task.FromResult((200, "text/event-stream", sse));
        });

        var r = RunCli(null, "graphql", "subscribe", server.Url + "graphql",
            "subscription { ticks }", "--protocol", "sse", "--max-events", "2", "--json");
        Assert.Equal(0, r.Code);
        string[] lines = r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(2, lines.Length);
        Assert.Contains("\"ticks\":10", lines[0]);
        Assert.Contains("\"ticks\":20", lines[1]);
    }

    // ------------------------------------------------------------------ Pillar 2: Zero-Schema .proto Inferrer

    [Fact]
    public void ProtoSchemaInferrer_infers_scalars_nested_repeated_packed_and_compiles_via_ProtoSourceCompiler()
    {
        // Build a rich sample protobuf message:
        // field 1: varint (42) -> int64
        // field 2: string ("hello") -> string
        // field 3: nested message { field 1: varint 7, field 2: string "sub" } -> Field3Message
        // field 4: double (3.14159) -> double
        // field 5: float (2.5f) -> float
        // field 6: repeated string ("a", "b") -> repeated string
        // field 7: packed repeated varints ([1, 2, 3]) -> repeated int64
        // field 8: raw non-UTF8 bytes -> bytes
        byte[] nested = Concat(
            EncodeVarintField(1, 7),
            EncodeLengthDelimitedField(2, Encoding.UTF8.GetBytes("sub")));

        byte[] sample1 = Concat(
            EncodeVarintField(1, 42),
            EncodeLengthDelimitedField(2, Encoding.UTF8.GetBytes("hello")),
            EncodeLengthDelimitedField(3, nested),
            EncodeFixed64Field(4, (ulong)BitConverter.DoubleToInt64Bits(3.14159)),
            EncodeFixed32Field(5, (uint)BitConverter.SingleToInt32Bits(2.5f)),
            EncodeLengthDelimitedField(6, Encoding.UTF8.GetBytes("alpha")),
            EncodeLengthDelimitedField(6, Encoding.UTF8.GetBytes("beta")),
            EncodeLengthDelimitedField(7, new byte[] { 1, 2, 3 }),
            EncodeLengthDelimitedField(8, new byte[] { 0xFF, 0xFE, 0x00, 0x81 }));

        string proto = ProtoSchemaInferrer.InferFromBinary(sample1, packageName: "acme.orders.v1", rootMessageName: "OrderEvent");

        Assert.Contains("syntax = \"proto3\";", proto);
        Assert.Contains("package acme.orders.v1;", proto);
        Assert.Contains("message OrderEvent {", proto);
        Assert.Contains("int64 field_1 = 1;", proto);
        Assert.Contains("string field_2 = 2;", proto);
        Assert.Contains("message Field3Message {", proto);
        Assert.Contains("Field3Message field_3 = 3;", proto);
        Assert.Contains("double field_4 = 4;", proto);
        Assert.Contains("float field_5 = 5;", proto);
        Assert.Contains("repeated string field_6 = 6;", proto);
        Assert.Contains("repeated int64 field_7 = 7;", proto);
        Assert.Contains("bytes field_8 = 8;", proto);

        // Round-trip proof: the inferred .proto MUST compile cleanly through ApiTester.Grpc's ProtoSourceCompiler!
        var compiled = ProtoSourceCompiler.CompileSource(proto, "inferred.proto");
        var fileDesc = Assert.Single(compiled);
        Assert.Equal("acme.orders.v1", fileDesc.Package);
        var rootMsg = Assert.Single(fileDesc.MessageType, m => m.Name == "OrderEvent");
        Assert.Equal(8, rootMsg.Field.Count);
        Assert.Contains(rootMsg.NestedType, n => n.Name == "Field3Message");
    }

    [Fact]
    public void Export_proto_cli_infers_from_grpc_framed_bin_har_and_cassette_and_sanitizes_names()
    {
        byte[] msg1 = Concat(EncodeVarintField(1, 100), EncodeLengthDelimitedField(2, Encoding.UTF8.GetBytes("item-1")));
        byte[] msg2 = Concat(EncodeVarintField(1, 200), EncodeLengthDelimitedField(2, Encoding.UTF8.GetBytes("item-2")), EncodeVarintField(3, 1));
        byte[] framed = Concat(GrpcFrame(msg1), GrpcFrame(msg2));

        string dir = Path.Combine(Path.GetTempPath(), $"certapi-proto-inf-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string binFile = Path.Combine(dir, "capture.bin");
            string outProto = Path.Combine(dir, "out.proto");
            File.WriteAllBytes(binFile, framed);

            var rBin = RunCli(null, "export", "proto", "--from-bin", binFile,
                "--package", "message.1bad.v1", "--message", "99-event!", "-o", outProto);
            Assert.Equal(0, rBin.Code);
            string binProto = File.ReadAllText(outProto);
            Assert.Contains("package message_pkg._1bad.v1;", binProto);
            Assert.Contains("message M99Event {", binProto);
            Assert.Contains("int64 field_1 = 1;", binProto);
            Assert.Contains("string field_2 = 2;", binProto);
            Assert.Contains("int64 field_3 = 3;", binProto);
            // Must compile cleanly even with adversarial --package / --message inputs
            var compiled = ProtoSourceCompiler.CompileSource(binProto, "out.proto");
            Assert.Single(compiled);

            // HAR input (with --host filter)
            string harFile = Path.Combine(dir, "cap.har");
            string harJson = JsonSerializer.Serialize(new
            {
                log = new
                {
                    version = "1.2",
                    entries = new object[]
                    {
                        new
                        {
                            request = new { method = "POST", url = "https://grpc.corp/svc/Call" },
                            response = new
                            {
                                status = 200,
                                content = new
                                {
                                    mimeType = "application/grpc-web+proto",
                                    encoding = "base64",
                                    text = Convert.ToBase64String(GrpcFrame(msg2))
                                }
                            }
                        }
                    }
                }
            });
            File.WriteAllText(harFile, harJson);
            var rHar = RunCli(null, "export", "proto", "--from-har", harFile, "--host", "grpc.corp");
            Assert.Equal(0, rHar.Code);
            Assert.Contains("int64 field_3 = 3;", rHar.Out);

            // Cassette input (also includes non-protobuf base64 image/png that must be ignored)
            string casFile = Path.Combine(dir, "cap.certsnap");
            var cas = new CassetteDocument
            {
                Entries =
                {
                    new CassetteEntry
                    {
                        Method = "GET",
                        Url = "https://cdn.corp/logo.png",
                        StatusCode = 200,
                        ResponseContentType = "image/png",
                        ResponseBodyEncoding = "base64",
                        ResponseBody = Convert.ToBase64String(new byte[] { 0x89, 0x50, 0x4E, 0x47 })
                    },
                    new CassetteEntry
                    {
                        Method = "POST",
                        Url = "https://grpc.corp/svc/Call",
                        StatusCode = 200,
                        ResponseContentType = "application/protobuf",
                        ResponseBodyEncoding = "base64",
                        ResponseBody = Convert.ToBase64String(msg2)
                    }
                }
            };
            CassetteArchive.Save(cas, casFile);
            var rCas = RunCli(null, "export", "proto", "--from-cassette", casFile, "--message", "SnapMsg");
            Assert.Equal(0, rCas.Code);
            Assert.Contains("message SnapMsg {", rCas.Out);
            Assert.Contains("int64 field_3 = 3;", rCas.Out);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void ProtoSchemaInferrer_widens_conflicting_wire_types_to_bytes_and_merges_packed_and_unpacked_varints()
    {
        // Field 1: wireType 0 in sample A, wireType 2 non-packed string in sample B -> conflict -> bytes
        // Field 2: wireType 0 (single varint) in sample A, wireType 2 packed varints [1,2,3] in sample B -> repeated int64
        byte[] sampleA = Concat(EncodeVarintField(1, 9), EncodeVarintField(2, 5));
        byte[] sampleB = Concat(EncodeLengthDelimitedField(1, Encoding.UTF8.GetBytes("text")), EncodeLengthDelimitedField(2, new byte[] { 1, 2, 3 }));

        Assert.True(ProtobufWireDecoder.TryParseWireMessage(sampleA, out var mA));
        Assert.True(ProtobufWireDecoder.TryParseWireMessage(sampleB, out var mB));
        string proto = ProtoSchemaInferrer.Infer([mA!, mB!]);
        Assert.Contains("bytes field_1 = 1;", proto);
        Assert.Contains("repeated int64 field_2 = 2;", proto);
    }

    // ------------------------------------------------------------------ Pillar 3: Cross-platform portable guards

    [Fact]
    public void Cross_platform_runtime_guards_work_without_throwing()
    {
        // Named cross-process lock executes cleanly on both Windows and Linux
        string tmp = Path.Combine(Path.GetTempPath(), $"certapi-lock-{Guid.NewGuid():N}.json");
        int result = AppState.RunWithStateLock(tmp, () => 42);
        Assert.Equal(42, result);

        // CertificateStoreService safely handles LocalMachine probe on any OS
        var certs = new CertificateStoreService().ListClientCertificates(includeLocalMachine: true);
        Assert.NotNull(certs);

        // WarmDaemonClient.PipeExists returns false for nonexistent pipe on any OS
        Assert.False(WarmDaemonClient.PipeExists("certapi-nonexistent-pipe-" + Guid.NewGuid().ToString("N")));

        // Multi-call argv0 extraction works identically for Windows and POSIX paths on every OS
        Assert.Equal(new[] { "graphql", "introspect", "https://a/g" },
            CliApp.ResolveMultiCallArgs(@"C:\tools\certapi-graphql.exe", new[] { "introspect", "https://a/g" }));
        Assert.Equal(new[] { "graphql", "introspect", "https://a/g" },
            CliApp.ResolveMultiCallArgs("/usr/local/bin/certapi-graphql", new[] { "introspect", "https://a/g" }));

        // Cross-process lock must NEVER swallow or double-execute action() when action throws IOException
        int calls = 0;
        Assert.Throws<IOException>(() => AppState.RunWithStateLock(tmp, () =>
        {
            calls++;
            throw new IOException("simulated disk failure");
        }));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Graphql_introspect_json_errors_and_validation_guards_behave_consistently()
    {
        string? seenStandingHeader = null;
        bool sawSecondCtrlCQuits = false;
        using var server = await StartLoopbackHttpAsync((req, _) =>
        {
            if (req.Headers.TryGetValue("x-standing", out var v))
            {
                seenStandingHeader = v;
                sawSecondCtrlCQuits = CliApp.SecondCtrlCQuits;
            }
            if (req.Path.Contains("partial-err", StringComparison.Ordinal))
                return Task.FromResult((200, "application/json", SampleIntrospectionJson.TrimEnd().TrimEnd('}') + ",\"errors\":[{\"message\":\"Partial introspection error\"}]}"));
            return Task.FromResult((200, "application/json", """{"data":null,"errors":[{"message":"Introspection is disabled"}]}"""));
        });

        string url = server.Url + "graphql";

        // introspect --json, default summary, AND --sdl on HTTP 200 with data=null + GraphQL errors all exit 1 consistently
        var errJson = RunCli(null, "graphql", "introspect", url, "--json");
        Assert.Equal(1, errJson.Code);
        Assert.Contains("Introspection is disabled", errJson.Out);

        var errNullSummary = RunCli(null, "graphql", "introspect", url);
        Assert.Equal(1, errNullSummary.Code);
        Assert.Contains("Introspection is disabled", errNullSummary.Err);

        var errNullSdl = RunCli(null, "graphql", "introspect", url, "--sdl");
        Assert.Equal(1, errNullSdl.Code);
        Assert.Contains("Introspection is disabled", errNullSdl.Err);

        // introspect default summary & --sdl ALSO exit 1 (and warn on stderr) when errors[] is present alongside __schema
        var errSummary = RunCli(null, "graphql", "introspect", server.Url + "partial-err");
        Assert.Equal(1, errSummary.Code);
        Assert.Contains("Partial introspection error", errSummary.Err);
        var errSdl = RunCli(null, "graphql", "introspect", server.Url + "partial-err", "--sdl");
        Assert.Equal(1, errSdl.Code);
        Assert.Contains("Partial introspection error", errSdl.Err);

        // Standing profile headers reach the GraphQL endpoint + SecondCtrlCQuits armed for graphql @-
        string cfgFile = Path.Combine(Path.GetTempPath(), $"certapi-gql-cfg-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(cfgFile, """{"defaultProfile":"default","profiles":{"default":{"headers":{"X-Standing":"from-profile"}}}}""");
            var so = new StringWriter();
            var se = new StringWriter();
            using var sr = new StringReader("query { ok }");
            var profServices = new CliServices { IsGuiRunning = () => false, UserConfigPath = null };
            int profCode = CliApp.Run(["--config", cfgFile, "graphql", "query", url, "@-"], sr, so, se, services: profServices);
            Assert.Equal(1, profCode); // server returned GraphQL errors
            Assert.Equal("from-profile", seenStandingHeader);
            Assert.True(sawSecondCtrlCQuits);
        }
        finally { if (File.Exists(cfgFile)) File.Delete(cfgFile); }

        // Inapplicable subcommand flags return exit 2
        var badFlag = RunCli(null, "graphql", "query", url, "query { ok }", "--sdl");
        Assert.Equal(2, badFlag.Code);

        // CRLF header injection returns exit 2
        var badHeader = RunCli(null, "graphql", "query", url, "query { ok }", "-H", "X-Test: a\r\nb");
        Assert.Equal(2, badHeader.Code);

        // Missing explicit --workspace returns exit 3 (not silently ignored)
        string missingWs = Path.Combine(Path.GetTempPath(), $"certapi-missing-{Guid.NewGuid():N}.json");
        var badWs = RunCli(null, "graphql", "query", url, "query { ok }", "--workspace", missingWs);
        Assert.Equal(3, badWs.Code);

        // GraphQL-over-SSE: error event prints [!] and exits 1; mid-stream TCP reset exits 1 with [x] stderr
        using var sseErrServer = await StartLoopbackHttpAsync((_, _) =>
            Task.FromResult((200, "text/event-stream", "event: next\ndata: {\"data\":null,\"errors\":[{\"message\":\"SSE boom\"}]}\n\nevent: complete\n\n")));
        var sseErr = RunCli(null, "graphql", "subscribe", sseErrServer.Url + "graphql",
            "subscription { ticks }", "--protocol", "sse");
        Assert.Equal(1, sseErr.Code);
        Assert.Contains("[!] next #1:", sseErr.Out);

        int dropPort = FreePort();
        using var dropListener = new TcpListener(IPAddress.Loopback, dropPort);
        dropListener.Start();
        using var dropCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var dropTask = Task.Run(async () =>
        {
            using var c = await dropListener.AcceptTcpClientAsync(dropCts.Token);
            using var s = c.GetStream();
            _ = await ReadHttpHeadersAsync(s, dropCts.Token);
            // Advertise chunked SSE stream, send half a chunk, then force TCP RST (IOException on client ReadLineAsync)
            string head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n50\r\ndata: partial";
            await s.WriteAsync(Encoding.ASCII.GetBytes(head), dropCts.Token);
            await s.FlushAsync(dropCts.Token);
            c.Client.LingerState = new LingerOption(true, 0);
        }, dropCts.Token);
        var sseDrop = RunCli(null, "graphql", "subscribe", $"http://127.0.0.1:{dropPort}/graphql",
            "subscription { ticks }", "--protocol", "sse", "--timeout", "5");
        await dropTask;
        Assert.Equal(1, sseDrop.Code);
        Assert.Contains("[x] graphql SSE stream interrupted", sseDrop.Err);
    }

    [Fact]
    public async Task Graphql_subscribe_ws_handles_abrupt_drop_timeout_complete_next_errors_and_pre_ack_frames()
    {
        // Case 1: abrupt TCP drop immediately after connection_ack (0 events) -> MUST exit 1 with stderr error
        {
            int port = FreePort();
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var t = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                using var stream = client.GetStream();
                await AcceptWsHandshakeAsync(stream, cts.Token);
                using var ws = WebSocket.CreateFromStream(stream, isServer: true, subProtocol: "graphql-transport-ws", keepAliveInterval: TimeSpan.FromSeconds(30));
                _ = await ReceiveWsTextAsync(ws, cts.Token); // connection_init
                await SendWsTextAsync(ws, """{"type":"connection_ack"}""", cts.Token);
                _ = await ReceiveWsTextAsync(ws, cts.Token); // subscribe
                client.Client.LingerState = new LingerOption(true, 0); // force TCP RST
            }, cts.Token);

            var r = RunCli(null, "graphql", "subscribe", $"ws://127.0.0.1:{port}/graphql",
                "subscription { ticks }", "--protocol", "ws", "--timeout", "5");
            await t;
            Assert.Equal(1, r.Code);
            Assert.Contains("graphql-transport-ws", r.Err);
        }

        // Case 2: --timeout fires after connection_ack -> client sends complete frame cleanly
        {
            int port = FreePort();
            bool sawCompleteOnTimeout = false;
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var t = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                using var stream = client.GetStream();
                await AcceptWsHandshakeAsync(stream, cts.Token);
                using var ws = WebSocket.CreateFromStream(stream, isServer: true, subProtocol: "graphql-transport-ws", keepAliveInterval: TimeSpan.FromSeconds(30));
                _ = await ReceiveWsTextAsync(ws, cts.Token); // connection_init
                await SendWsTextAsync(ws, """{"type":"connection_ack"}""", cts.Token);
                _ = await ReceiveWsTextAsync(ws, cts.Token); // subscribe
                string frame = await ReceiveWsTextAsync(ws, cts.Token);
                if (!string.IsNullOrEmpty(frame))
                {
                    using var doc = JsonDocument.Parse(frame);
                    sawCompleteOnTimeout = doc.RootElement.GetProperty("type").GetString() == "complete";
                }
            }, cts.Token);

            var r = RunCli(null, "graphql", "subscribe", $"ws://127.0.0.1:{port}/graphql",
                "subscription { ticks }", "--protocol", "ws", "--timeout", "1");
            await t;
            Assert.Equal(0, r.Code);
            Assert.True(sawCompleteOnTimeout);
        }

        // Case 3: pre-ack next frame ignored, wrong-id frame ignored, payload.errors on next sets exit 1 + [!]
        {
            int port = FreePort();
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var t = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                using var stream = client.GetStream();
                await AcceptWsHandshakeAsync(stream, cts.Token);
                using var ws = WebSocket.CreateFromStream(stream, isServer: true, subProtocol: "graphql-transport-ws", keepAliveInterval: TimeSpan.FromSeconds(30));
                _ = await ReceiveWsTextAsync(ws, cts.Token); // connection_init
                // Pre-ack spoofed next frame MUST be ignored
                await SendWsTextAsync(ws, """{"id":"1","type":"next","payload":{"data":{"spoof":true}}}""", cts.Token);
                await SendWsTextAsync(ws, """{"type":"connection_ack"}""", cts.Token);
                _ = await ReceiveWsTextAsync(ws, cts.Token); // subscribe
                // Missing-id frame MUST be ignored
                await SendWsTextAsync(ws, """{"type":"next","payload":{"data":{"missingId":true}}}""", cts.Token);
                // Real frame with GraphQL payload errors
                await SendWsTextAsync(ws, """{"id":"1","type":"next","payload":{"data":null,"errors":[{"message":"Forbidden"}]}}""", cts.Token);
                await SendWsTextAsync(ws, """{"id":"1","type":"complete"}""", cts.Token);
            }, cts.Token);

            var r = RunCli(null, "graphql", "subscribe", $"ws://127.0.0.1:{port}/graphql",
                "subscription { ticks }", "--protocol", "ws", "--timeout", "5");
            await t;
            Assert.Equal(1, r.Code);
            Assert.DoesNotContain("spoof", r.Out);
            Assert.DoesNotContain("missingId", r.Out);
            Assert.Contains("[!] event #1:", r.Out);
            Assert.Contains("Forbidden", r.Out);
        }
    }

    [Fact]
    public void ProtoSchemaInferrer_handles_har_base64_request_postdata_single_packed_varint_and_nested_root_collision()
    {
        // 1. HAR with base64-encoded request PostData
        byte[] reqPayload = Concat(EncodeVarintField(1, 77), EncodeLengthDelimitedField(2, Encoding.UTF8.GetBytes("req-only")));
        string harJson = JsonSerializer.Serialize(new
        {
            log = new
            {
                version = "1.2",
                entries = new object[]
                {
                    new
                    {
                        request = new
                        {
                            method = "POST",
                            url = "https://grpc.corp/svc/Send",
                            postData = new
                            {
                                mimeType = "application/grpc-web+proto",
                                encoding = "base64",
                                text = Convert.ToBase64String(GrpcFrame(reqPayload))
                            }
                        },
                        response = new { status = 200, content = new { mimeType = "text/plain", text = "" } }
                    }
                }
            }
        });
        var har = HarReader.Parse(harJson);
        string fromHarReq = ProtoSchemaInferrer.InferFromHar(har);
        Assert.Contains("int64 field_1 = 1;", fromHarReq);
        Assert.Contains("string field_2 = 2;", fromHarReq);

        // 2. Mixed unpacked varint + 1-element non-printable packed varint (150 = [0x96, 0x01]) -> repeated int64
        byte[] unpacked = EncodeVarintField(1, 5);
        byte[] singlePacked = EncodeLengthDelimitedField(1, new byte[] { 0x96, 0x01 });
        Assert.True(ProtobufWireDecoder.TryParseWireMessage(unpacked, out var m1));
        Assert.True(ProtobufWireDecoder.TryParseWireMessage(singlePacked, out var m2));
        string merged = ProtoSchemaInferrer.Infer([m1!, m2!]);
        Assert.Contains("repeated int64 field_1 = 1;", merged);

        // 3. Root message name colliding with default nested name "Field1Message" avoids duplicate scope name & compiles cleanly
        byte[] inner = Concat(EncodeVarintField(1, 9), EncodeLengthDelimitedField(2, Encoding.UTF8.GetBytes("ok")));
        byte[] outer = EncodeLengthDelimitedField(1, inner);
        string noCollide = ProtoSchemaInferrer.InferFromBinary(outer, rootMessageName: "Field1Message");
        Assert.Contains("message Field1Message {", noCollide);
        Assert.Contains("message Field1NestedMessage {", noCollide);
        Assert.Single(ProtoSourceCompiler.CompileSource(noCollide, "nocollide.proto"));
    }

    private static async Task AcceptWsHandshakeAsync(NetworkStream stream, CancellationToken ct)
    {
        var reqText = await ReadHttpHeadersAsync(stream, ct);
        string? wsKey = null;
        foreach (string line in reqText.Split("\r\n"))
            if (line.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase))
                wsKey = line.Split(':', 2)[1].Trim();
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        string handshake =
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Accept: {accept}\r\n" +
            "Sec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(handshake), ct);
    }

    // ------------------------------------------------------------------ Wire & Loopback Helpers

    private static byte[] EncodeVarint(ulong value)
    {
        var list = new List<byte>();
        while (value >= 0x80)
        {
            list.Add((byte)((value & 0x7F) | 0x80));
            value >>= 7;
        }
        list.Add((byte)value);
        return list.ToArray();
    }

    private static byte[] EncodeVarintField(uint field, ulong value) =>
        Concat(EncodeVarint((field << 3) | 0u), EncodeVarint(value));

    private static byte[] EncodeFixed64Field(uint field, ulong value)
    {
        byte[] buf = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, value);
        return Concat(EncodeVarint((field << 3) | 1u), buf);
    }

    private static byte[] EncodeFixed32Field(uint field, uint value)
    {
        byte[] buf = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, value);
        return Concat(EncodeVarint((field << 3) | 5u), buf);
    }

    private static byte[] EncodeLengthDelimitedField(uint field, byte[] payload) =>
        Concat(EncodeVarint((field << 3) | 2u), EncodeVarint((ulong)payload.Length), payload);

    private static byte[] GrpcFrame(byte[] payload)
    {
        byte[] header = new byte[5];
        header[0] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(1, 4), (uint)payload.Length);
        return Concat(header, payload);
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int total = parts.Sum(p => p.Length);
        byte[] res = new byte[total];
        int offset = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, res, offset, p.Length);
            offset += p.Length;
        }
        return res;
    }

    private static async Task<string> ReadHttpHeadersAsync(NetworkStream stream, CancellationToken ct)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[1];
        while (true)
        {
            int n = await stream.ReadAsync(buf, ct);
            if (n == 0) break;
            ms.WriteByte(buf[0]);
            if (ms.Length >= 4)
            {
                var arr = ms.GetBuffer();
                long len = ms.Length;
                if (arr[len - 4] == '\r' && arr[len - 3] == '\n' && arr[len - 2] == '\r' && arr[len - 1] == '\n')
                    break;
            }
        }
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    private static async Task<string> ReceiveWsTextAsync(WebSocket ws, CancellationToken ct)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        while (true)
        {
            var r = await ws.ReceiveAsync(buf, ct);
            if (r.MessageType == WebSocketMessageType.Close) return "";
            ms.Write(buf, 0, r.Count);
            if (r.EndOfMessage) break;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static Task SendWsTextAsync(WebSocket ws, string text, CancellationToken ct) =>
        ws.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, endOfMessage: true, ct);

    private sealed record SimpleHttpRequest(string Method, string Path, Dictionary<string, string> Headers, string Body);

    private sealed class LoopbackHttpServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        public string Url { get; }

        public LoopbackHttpServer(TcpListener listener, int port, Func<SimpleHttpRequest, CancellationToken, Task<(int Status, string ContentType, string Body)>> handler)
        {
            _listener = listener;
            Url = $"http://127.0.0.1:{port}/";
            _loop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
                    catch { break; }
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (var s = client.GetStream())
                        {
                            try
                            {
                                string head = await ReadHttpHeadersAsync(s, _cts.Token);
                                if (string.IsNullOrWhiteSpace(head)) return;
                                string[] lines = head.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                                string[] reqLine = lines[0].Split(' ');
                                string method = reqLine[0];
                                string path = reqLine.Length > 1 ? reqLine[1] : "/";
                                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                                int contentLen = 0;
                                for (int i = 1; i < lines.Length; i++)
                                {
                                    int c = lines[i].IndexOf(':');
                                    if (c <= 0) continue;
                                    string k = lines[i][..c].Trim();
                                    string v = lines[i][(c + 1)..].Trim();
                                    headers[k] = v;
                                    if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                                        int.TryParse(v, out contentLen);
                                }
                                byte[] bodyBytes = new byte[contentLen];
                                int read = 0;
                                while (read < contentLen)
                                {
                                    int n = await s.ReadAsync(bodyBytes.AsMemory(read, contentLen - read), _cts.Token);
                                    if (n == 0) break;
                                    read += n;
                                }
                                var (status, ct, respBody) = await handler(new SimpleHttpRequest(method, path, headers, Encoding.UTF8.GetString(bodyBytes, 0, read)), _cts.Token);
                                byte[] respBytes = Encoding.UTF8.GetBytes(respBody);
                                string respHead = $"HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {respBytes.Length}\r\nConnection: close\r\n\r\n";
                                await s.WriteAsync(Encoding.ASCII.GetBytes(respHead), _cts.Token);
                                await s.WriteAsync(respBytes, _cts.Token);
                            }
                            catch { }
                        }
                    });
                }
            });
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { _loop.Wait(500); } catch { }
            _cts.Dispose();
        }
    }

    private static Task<LoopbackHttpServer> StartLoopbackHttpAsync(
        Func<SimpleHttpRequest, CancellationToken, Task<(int Status, string ContentType, string Body)>> handler)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        return Task.FromResult(new LoopbackHttpServer(listener, port, handler));
    }
}
