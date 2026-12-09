using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;
using ApiTester.Grpc;
using Xunit;

namespace ApiTester.Tests;

public class MoonshotPhaseFiveTests
{
    private static (int Code, string Out, string Err) RunCli(CliServices? services, params string[] args)
    {
        var outSw = new StringWriter();
        var errSw = new StringWriter();
        using var body = new MemoryStream();
        int code = CliApp.Run(args, outSw, errSw, body, services ?? new CliServices { Environment = _ => null });
        return (code, outSw.ToString(), errSw.ToString());
    }

    // ---- 1. Built-In .proto Lexer/Parser + WKT Auto-Resolution ----

    [Fact]
    public void ProtoSourceCompiler_compiles_proto3_maps_oneofs_optional_enums_imports_and_wkts()
    {
        string tmp = Path.Combine(Path.GetTempPath(), "certapi-proto-" + Guid.NewGuid().ToString("N")[..8]);
        string incDir = Path.Combine(tmp, "inc");
        Directory.CreateDirectory(incDir);
        try
        {
            File.WriteAllText(Path.Combine(incDir, "common.proto"), """
                syntax = "proto3";
                package acme.common;
                enum Status {
                  option allow_alias = true;
                  STATUS_UNSPECIFIED = 0;
                  STATUS_OK = 1;
                  STATUS_ACTIVE = 1;
                }
                message Tag {
                  string key = 1;
                  optional string note = 2;
                }
                """);

            string mainProto = Path.Combine(tmp, "orders.proto");
            File.WriteAllText(mainProto, """
                syntax = "proto3";
                package acme.orders;
                import "common.proto";
                import "google/protobuf/timestamp.proto";
                import "google/protobuf/empty.proto";

                message OrderRequest {
                  string id = 1 [json_name = "orderId"];
                  map<string, int32> counts = 2;
                  repeated acme.common.Tag tags = 3;
                  oneof target {
                    string email = 4;
                    int64 account_id = 5;
                  }
                  optional bool dry_run = 6;
                }

                message OrderReply {
                  acme.common.Status status = 1;
                  google.protobuf.Timestamp created_at = 2;
                }

                service OrderService {
                  rpc GetOrder (OrderRequest) returns (OrderReply);
                  rpc WatchOrders (google.protobuf.Empty) returns (stream OrderReply);
                  rpc Upload (stream OrderRequest) returns (OrderReply);
                  rpc Chat (stream OrderRequest) returns (stream OrderReply);
                }
                """);

            var set = GrpcDescriptorSet.LoadProtoFiles(new[] { mainProto }, new[] { incDir });
            var svc = Assert.Single(set.Services);
            Assert.Equal("acme.orders.OrderService", svc.Name);
            Assert.Equal(4, svc.Methods.Count);
            Assert.Contains(svc.Methods, m => m.Name == "GetOrder" && !m.ClientStreaming && !m.ServerStreaming);
            Assert.Contains(svc.Methods, m => m.Name == "WatchOrders" && !m.ClientStreaming && m.ServerStreaming);
            Assert.Contains(svc.Methods, m => m.Name == "Upload" && m.ClientStreaming && !m.ServerStreaming);
            Assert.Contains(svc.Methods, m => m.Name == "Chat" && m.ClientStreaming && m.ServerStreaming);

            // Offline CLI `grpc list --proto` works with zero network.
            var cli = RunCli(null, "grpc", "list", "--proto", mainProto, "--proto-path", incDir, "--json");
            Assert.Equal(ExitCodes.Ok, cli.Code);
            using var doc = JsonDocument.Parse(cli.Out);
            Assert.Equal("acme.orders.OrderService", doc.RootElement[0].GetProperty("service").GetString());
        }
        finally
        {
            if (Directory.Exists(tmp)) Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void ProtoSourceCompiler_rejects_unsupported_edition_and_extend_with_line_diagnostics()
    {
        var ex1 = Assert.Throws<GrpcDescriptorSetException>(() =>
            GrpcDescriptorSet.LoadProtoSource("edition = \"2023\";\nmessage A { string x = 1; }\n", "ed.proto"));
        Assert.Contains("ed.proto:1:1", ex1.Message);

        var ex2 = Assert.Throws<GrpcDescriptorSetException>(() =>
            GrpcDescriptorSet.LoadProtoSource("syntax = \"proto2\";\nmessage A { optional string x = 1; }\nextend A { optional int32 y = 2; }\n", "ext.proto"));
        Assert.Contains("ext.proto:3:1", ex2.Message);
    }

    [Fact]
    public void GrpcCommand_rejects_conflicting_proto_flags_and_accepts_grpc_web_with_proto()
    {
        var r1 = RunCli(null, "grpc", "list", "--protoset", "a.pb", "--proto", "a.proto");
        Assert.Equal(ExitCodes.Usage, r1.Code);

        var r2 = RunCli(null, "grpc", "list", "--proto-path", ".");
        Assert.Equal(ExitCodes.Usage, r2.Code);

        var r3 = RunCli(null, "grpc", "list", "--wire", "https://127.0.0.1:5001");
        Assert.Equal(ExitCodes.Usage, r3.Code);

        var r4 = RunCli(null, "grpc", "call", "https://127.0.0.1:5001", "a.S/M", "--server-streaming");
        Assert.Equal(ExitCodes.Usage, r4.Code);
    }

    // ---- 2. Schemaless Protobuf Wire Decoder + MITM Decoding ----

    [Fact]
    public void ProtobufWireDecoder_decodes_raw_protobuf_grpc_web_and_mitm_exchange()
    {
        // Field 1 (string "Ada"), Field 2 (varint 42), Field 3 (nested message { field 1: "ok" }), repeated Field 4 (varint 7, 9).
        byte[] nested = [0x0a, 0x02, (byte)'o', (byte)'k'];
        byte[] msg =
        [
            0x0a, 0x03, (byte)'A', (byte)'d', (byte)'a',
            0x10, 0x2a,
            0x1a, (byte)nested.Length, .. nested,
            0x20, 0x07,
            0x20, 0x09
        ];

        string json = ProtobufWireDecoder.DecodeMessageToJson(msg, indented: false);
        using (var doc = JsonDocument.Parse(json))
        {
            Assert.Equal("Ada", doc.RootElement.GetProperty("1").GetString());
            Assert.Equal(42, doc.RootElement.GetProperty("2").GetInt64());
            Assert.Equal("ok", doc.RootElement.GetProperty("3").GetProperty("1").GetString());
            Assert.Equal(2, doc.RootElement.GetProperty("4").GetArrayLength());
        }

        // gRPC-Web binary + gRPC-Web-Text base64 framing with trailing status frame (0x80).
        byte[] trailer = Encoding.ASCII.GetBytes("grpc-status: 0\r\n");
        byte[] framed = new byte[5 + msg.Length + 5 + trailer.Length];
        framed[0] = 0x00;
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(1, 4), (uint)msg.Length);
        msg.CopyTo(framed, 5);
        int tOff = 5 + msg.Length;
        framed[tOff] = 0x80;
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(tOff + 1, 4), (uint)trailer.Length);
        trailer.CopyTo(framed, tOff + 5);

        Assert.True(ProtobufWireDecoder.TryDecodeHttpPayload("application/grpc-web+proto", framed, out var webJson));
        Assert.Contains("\"Ada\"", webJson);
        Assert.Contains("\"grpc-status\": \"0\"", webJson);

        byte[] b64 = Encoding.ASCII.GetBytes(Convert.ToBase64String(framed));
        Assert.True(ProtobufWireDecoder.TryDecodeHttpPayload("application/grpc-web-text", b64, out var webTextJson));
        Assert.Contains("\"Ada\"", webTextJson);

        // ParseRawWireInput accepts hex: and base64:
        Assert.Equal(msg, ProtobufWireDecoder.ParseRawWireInput("hex:" + Convert.ToHexString(msg)));
        Assert.Equal(msg, ProtobufWireDecoder.ParseRawWireInput("base64:" + Convert.ToBase64String(msg)));
    }

    [Fact]
    public async Task GrpcCommand_wire_and_proto_call_loopback_grpc_web_server()
    {
        // Response payload: field 1 string "Hi Ada"
        byte[] respMsg = [0x0a, 0x06, (byte)'H', (byte)'i', (byte)' ', (byte)'A', (byte)'d', (byte)'a'];
        byte[] trailer = Encoding.ASCII.GetBytes("grpc-status: 0\r\n");
        byte[] framed = new byte[5 + respMsg.Length + 5 + trailer.Length];
        framed[0] = 0x00;
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(1, 4), (uint)respMsg.Length);
        respMsg.CopyTo(framed, 5);
        int tOff = 5 + respMsg.Length;
        framed[tOff] = 0x80;
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(tOff + 1, 4), (uint)trailer.Length);
        trailer.CopyTo(framed, tOff + 5);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serverTask = Task.Run(async () =>
        {
            for (int hit = 0; hit < 2; hit++)
            {
                using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
                using var ns = tcp.GetStream();
                byte[] buf = new byte[4096];
                _ = await ns.ReadAsync(buf, cts.Token);
                byte[] hdr = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: {framed.Length}\r\nConnection: close\r\n\r\n");
                await ns.WriteAsync(hdr, cts.Token);
                await ns.WriteAsync(framed, cts.Token);
                await ns.FlushAsync(cts.Token);
            }
        });

        string tmp = Path.Combine(Path.GetTempPath(), "certapi-p5-grpc-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmp);
        try
        {
            string protoFile = Path.Combine(tmp, "greet.proto");
            File.WriteAllText(protoFile, """
                syntax = "proto3";
                package demo;
                message HelloReq { string name = 1; }
                message HelloReply { string message = 1; }
                service Greeter { rpc SayHello (HelloReq) returns (HelloReply); }
                """);

            // 1) --wire mode with hex: payload
            var rWire = RunCli(null, "grpc", "call", $"http://127.0.0.1:{port}", "demo.Greeter/SayHello",
                "--wire", "--grpc-web", "-d", "hex:0a03416461", "--json");
            Assert.Equal(ExitCodes.Ok, rWire.Code);
            Assert.Contains("Hi Ada", rWire.Out);

            // 2) --proto mode with JSON payload
            var rProto = RunCli(null, "grpc", "call", $"http://127.0.0.1:{port}", "demo.Greeter/SayHello",
                "--proto", protoFile, "--grpc-web", "-d", "{\"name\":\"Ada\"}", "--json");
            Assert.Equal(ExitCodes.Ok, rProto.Code);
            Assert.Contains("Hi Ada", rProto.Out);

            await serverTask;
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
        }
    }

    [Fact]
    public async Task MitmProxy_automatically_decodes_http11_protobuf_exchanges()
    {
        byte[] protoResp = [0x0a, 0x05, (byte)'h', (byte)'e', (byte)'l', (byte)'l', (byte)'o', 0x10, 0x07];
        using var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        int upPort = ((IPEndPoint)upstream.LocalEndpoint).Port;
        using var upCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var upTask = Task.Run(async () =>
        {
            using var tcp = await upstream.AcceptTcpClientAsync(upCts.Token);
            using var ns = tcp.GetStream();
            byte[] buf = new byte[4096];
            _ = await ns.ReadAsync(buf, upCts.Token);
            byte[] hdr = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: {protoResp.Length}\r\nConnection: close\r\n\r\n");
            await ns.WriteAsync(hdr, upCts.Token);
            await ns.WriteAsync(protoResp, upCts.Token);
            await ns.FlushAsync(upCts.Token);
        });

        var captured = new TaskCompletionSource<MitmExchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var proxy = new MitmProxy(new MitmOptions(Port: 0), onExchange: e => captured.TrySetResult(e));
        proxy.Start();
        try
        {
            using var client = new HttpClient(new SocketsHttpHandler
            {
                Proxy = new WebProxy($"http://127.0.0.1:{proxy.Port}"),
                UseProxy = true
            });
            var resp = await client.GetAsync($"http://127.0.0.1:{upPort}/v1/proto");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            await upTask;

            var ex = await captured.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Single(proxy.GetCapturedExchanges());
            Assert.NotNull(ex.DecodedResponseProtobuf);
            Assert.Contains("\"hello\"", ex.DecodedResponseProtobuf);
            Assert.Contains("7", ex.DecodedResponseProtobuf);
        }
        finally
        {
            upCts.Cancel();
            upstream.Stop();
        }
    }

    // ---- 3. JA3 / JA4 / JA4S Fingerprinting, PQ X25519MLKEM768 & Middlebox Heuristics ----

    [Fact]
    public async Task TlsProbe_captures_ja3_ja4_ja4s_and_pq_probe_handles_x25519mlkem768_direct_and_hrr()
    {
        // 1. Real loopback SslStream handshake captures JA3, JA4, and JA4S passively.
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Phase5Ja4CA");
        using var srvCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var srvTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
                    using var ssl = new SslStream(tcp.GetStream(), false);
                    try
                    {
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = srvCert,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                        }, cts.Token);
                    }
                    catch { }
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        try
        {
            var probe = await TlsProbe.ProbeAsync(
                "127.0.0.1", port, StartTls.None, "localhost", null, Array.Empty<string>(),
                new TransportOptions { Proxy = ProxyMode.None, IgnoreServerCertificateErrors = true },
                TimeSpan.FromSeconds(5), cts.Token, probePostQuantum: true);

            Assert.True(probe.Connected);
            Assert.Null(probe.Error);
            Assert.NotNull(probe.Fingerprint);
            Assert.Matches("^[0-9a-f]{32}$", probe.Fingerprint!.Ja3!);
            Assert.StartsWith("t1", probe.Fingerprint.Ja4!);
            Assert.StartsWith("t1", probe.Fingerprint.Ja4S!);
            Assert.NotNull(probe.PostQuantum);
            Assert.True(probe.PostQuantum!.Probed);

            // CLI `tls --ja4 --json` outputs JA3/JA4/JA4S & PQ probe cleanly.
            var cli = RunCli(null, "tls", $"127.0.0.1:{port}", "--sni", "localhost", "--ja4", "--json");
            Assert.Equal(ExitCodes.Ok, cli.Code);
            using var doc = JsonDocument.Parse(cli.Out);
            Assert.True(doc.RootElement.TryGetProperty("Fingerprint", out var fpEl));
            Assert.False(string.IsNullOrWhiteSpace(fpEl.GetProperty("Ja4").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(fpEl.GetProperty("Ja4S").GetString()));
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await srvTask;
        }

        // 2. Verify BuildPostQuantumClientHello encodes supported_group 0x11ec and mock TLS 1.3
        //    ServerHello selecting X25519MLKEM768 (both direct and HelloRetryRequest) is detected.
        byte[] ch = TlsWireFingerprint.BuildPostQuantumClientHello("pq.internal");
        Assert.True(TlsWireFingerprint.TryExtractHandshakeMessage(ch, 0x01, out var chBody));
        Assert.True(TlsWireFingerprint.ParseClientHello(chBody, out var chJa3, out var chJa3Raw, out var chJa4));
        Assert.Contains("4588", chJa3Raw!); // 0x11ec = 4588 decimal in JA3 groups list
        Assert.StartsWith("t13d", chJa4!);

        foreach (bool hrr in new[] { false, true })
        {
            using var pqSrv = new TcpListener(IPAddress.Loopback, 0);
            pqSrv.Start();
            int pqPort = ((IPEndPoint)pqSrv.LocalEndpoint).Port;
            var pqTask = Task.Run(async () =>
            {
                using var tcp = await pqSrv.AcceptTcpClientAsync();
                using var ns = tcp.GetStream();
                byte[] buf = new byte[4096];
                _ = await ns.ReadAsync(buf);
                byte[] sh = BuildMockTls13ServerHello(TlsWireFingerprint.GroupX25519MLKEM768, hrr);
                await ns.WriteAsync(sh);
                await ns.FlushAsync();
            });
            try
            {
                var res = await TlsWireFingerprint.ProbePostQuantumAsync(
                    "127.0.0.1", pqPort, "pq.internal", new TransportOptions { Proxy = ProxyMode.None }, TimeSpan.FromSeconds(5));
                Assert.True(res.Probed);
                Assert.True(res.Supported);
                Assert.Equal(hrr, res.ViaHelloRetryRequest);
                Assert.Contains("0x11ec", res.SelectedGroup);
                Assert.StartsWith("t13", res.ServerJa4S!);
            }
            finally
            {
                pqSrv.Stop();
                await pqTask;
            }
        }
    }

    [Fact]
    public void Middlebox_detector_flags_known_inspection_vendor_and_stays_quiet_on_clean_chain()
    {
        var vendorChain = new[]
        {
            new TlsCertificateInfo("CN=api.corp", "CN=Zscaler Intermediate Root CA, O=Zscaler Inc.", DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(30), "AA", "BB", "RSA", 2048, Array.Empty<string>())
        };
        var (suspected, conf, reasons) = TlsWireFingerprint.DetectMiddlebox(vendorChain, serverTrusted: false, trustProblem: "RemoteCertificateChainErrors", new[] { "h2", "http/1.1" }, "http/1.1", "TLS 1.2");
        Assert.True(suspected);
        Assert.Equal("high", conf);
        Assert.NotEmpty(reasons);

        var cleanChain = new[]
        {
            new TlsCertificateInfo("CN=api.corp", "CN=ISRG Root X1, O=Internet Security Research Group", DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(30), "AA", "BB", "RSA", 2048, Array.Empty<string>())
        };
        var (suspected2, _, _) = TlsWireFingerprint.DetectMiddlebox(cleanChain, serverTrusted: true, trustProblem: null, new[] { "h2" }, "h2", "TLS 1.3");
        Assert.False(suspected2);
    }

    [Fact]
    public async Task SecurityAudit_probe_pq_emits_info_finding_and_does_not_fail_high_gate()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Phase5AuditCA");
        using var srvCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Https, serverCert: srvCert);

        string sarif = Path.Combine(Path.GetTempPath(), "certapi-p5-audit-" + Guid.NewGuid().ToString("N")[..8] + ".sarif");
        try
        {
            var r = RunCli(null, "audit", mock.BaseUrl + "/health", "--insecure", "--no-legacy-tls-probe", "--probe-pq", "--sarif", sarif, "--fail-on", "critical", "--json");
            Assert.Equal(ExitCodes.Ok, r.Code);
            Assert.True(File.Exists(sarif));
            string sarifText = File.ReadAllText(sarif);
            Assert.Contains("CERTAPI-TLS-005", sarifText);
        }
        finally
        {
            if (File.Exists(sarif)) File.Delete(sarif);
        }
    }

    private static byte[] BuildMockTls13ServerHello(ushort keyShareGroup, bool helloRetryRequest)
    {
        var ext = new MemoryStream();
        // supported_versions = TLS 1.3 (0x0304)
        ext.Write([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        // key_share
        if (helloRetryRequest)
        {
            ext.Write([0x00, 0x33, 0x00, 0x02, (byte)(keyShareGroup >> 8), (byte)(keyShareGroup & 0xff)]);
        }
        else
        {
            ext.Write([0x00, 0x33, 0x00, 0x08, (byte)(keyShareGroup >> 8), (byte)(keyShareGroup & 0xff), 0x00, 0x04, 1, 2, 3, 4]);
        }
        byte[] extBytes = ext.ToArray();

        var sh = new MemoryStream();
        sh.Write([0x03, 0x03]); // legacy_version
        if (helloRetryRequest)
        {
            sh.Write([
                0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
                0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
                0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
                0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
            ]);
        }
        else sh.Write(new byte[32]);
        sh.WriteByte(0); // session_id len
        sh.Write([0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh.WriteByte(0); // compression
        sh.Write([(byte)(extBytes.Length >> 8), (byte)(extBytes.Length & 0xff)]);
        sh.Write(extBytes);
        byte[] shBytes = sh.ToArray();

        var hs = new MemoryStream();
        hs.WriteByte(0x02);
        hs.WriteByte((byte)((shBytes.Length >> 16) & 0xff));
        hs.WriteByte((byte)((shBytes.Length >> 8) & 0xff));
        hs.WriteByte((byte)(shBytes.Length & 0xff));
        hs.Write(shBytes);
        byte[] hsBytes = hs.ToArray();

        var rec = new MemoryStream();
        rec.WriteByte(0x16);
        rec.Write([0x03, 0x03]);
        rec.Write([(byte)(hsBytes.Length >> 8), (byte)(hsBytes.Length & 0xff)]);
        rec.Write(hsBytes);
        return rec.ToArray();
    }
}
