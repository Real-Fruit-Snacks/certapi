using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Hostile-input and cross-site regressions for the v2.1.2 hardening pass: loopback
/// listeners, secret handling, state saves under contention and bounded parsers.</summary>
public class HardeningTests
{
    // ---- serve --h2-listener: cross-site browser requests are refused like the HttpListener gateway ----

    [Fact]
    public async Task H2_listener_refuses_cross_site_browser_requests_on_both_protocols()
    {
        using var upListener = new HttpListener();
        int upPort = FreePort();
        upListener.Prefixes.Add($"http://127.0.0.1:{upPort}/");
        upListener.Start();
        int forwarded = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var upTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await upListener.GetContextAsync().WaitAsync(cts.Token);
                    Interlocked.Increment(ref forwarded);
                    byte[] ok = "ok"u8.ToArray();
                    ctx.Response.ContentLength64 = ok.Length;
                    await ctx.Response.OutputStream.WriteAsync(ok, cts.Token);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        try
        {
            var routes = new GatewayRoutes(new[] { new GatewayRoute("/", new Uri($"http://127.0.0.1:{upPort}")) });
            using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(10));
            await using var h2 = new Http2GatewayServer(gateway, port: 0, serverCertificate: null);
            h2.Start();
            string host = $"127.0.0.1:{h2.Port}";

            // HTTP/1.1: a simple cross-site form POST, and a no-cors fetch marked cross-site.
            string evilOrigin = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
            Assert.StartsWith("HTTP/1.1 403", evilOrigin, StringComparison.Ordinal);
            string crossSite = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403", crossSite, StringComparison.Ordinal);
            Assert.Equal(0, Volatile.Read(ref forwarded));

            // Programs (no Origin, no Sec-Fetch-*) and pages on this machine still pass.
            string program = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200", program, StringComparison.Ordinal);
            string local = await SendRawHttp11Async(h2.Port,
                $"POST /mutate HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200", local, StringComparison.Ordinal);

            // HTTP/2 (h2c prior knowledge): the same refusal.
            using var http = new HttpClient();
            using var h2Req = new HttpRequestMessage(HttpMethod.Post, $"{h2.BaseUrl}/mutate")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new StringContent("hi")
            };
            h2Req.Headers.TryAddWithoutValidation("Origin", "https://evil.example");
            using var h2Resp = await http.SendAsync(h2Req);
            Assert.Equal(HttpStatusCode.Forbidden, h2Resp.StatusCode);
            Assert.Equal(2, Volatile.Read(ref forwarded));
        }
        finally
        {
            cts.Cancel();
            upListener.Stop();
            await upTask;
        }
    }

    // ---- state.json: a save is not lost while another process reads the file ----

    [Fact]
    public async Task Save_succeeds_while_readers_hold_the_state_file_open()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "state.json");
        try
        {
            var state = new AppState();
            state.SaveTo(path);
            using var stop = new CancellationTokenSource();
            var readers = Enumerable.Range(0, 2).Select(i => Task.Run(() =>
            {
                while (!stop.IsCancellationRequested)
                {
                    try { _ = AppState.PeekFrom(path); }
                    catch (IOException) { }   // the file is briefly absent between moves
                }
            })).ToArray();

            int failures = 0;
            var until = DateTime.UtcNow.AddSeconds(1.5);
            int saves = 0;
            while (DateTime.UtcNow < until)
            {
                try { state.SaveTo(path); saves++; }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { failures++; }
            }
            stop.Cancel();
            await Task.WhenAll(readers);
            Assert.True(saves > 0);
            Assert.Equal(0, failures);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    // ---- Credentials typed into a request leave an export, a note's name and an OAuth fragment ----

    [Fact]
    public void Export_strip_removes_credentials_typed_into_request_headers_queries_and_addresses()
    {
        var state = new AppState();
        var tab = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/api?api_key=QUERY_SECRET_000&page=2" };
        tab.Headers.Add(new HeaderRow { Name = "X-Api-Key", Value = "API_KEY_SECRET_456" });
        tab.Headers.Add(new HeaderRow { Name = "Cookie", Value = "sid=COOKIE_SECRET_789" });
        tab.Headers.Add(new HeaderRow { Name = "Authorization", Value = "Bearer {{token}}" });
        tab.Headers.Add(new HeaderRow { Name = "Accept", Value = "application/json" });
        tab.QueryParams.Add(new ParamRow { Key = "access_token", Value = "PARAM_SECRET_111" });
        state.Tabs.Add(tab);
        var history = new HistoryEntry { Method = "GET", BaseUrl = "https://api.internal", Url = "/h?token=HIST_SECRET_222" };
        history.Headers.Add(new HeaderRow { Name = "Authorization", Value = "Bearer HIST_BEARER_333" });
        state.History.Add(history);
        var saved = new RequestModel { Method = "GET", BaseUrl = "https://api.internal", Path = "/c" };
        saved.Headers.Add(new HeaderRow { Name = "X-Api-Key", Value = "SAVED_KEY_444" });
        state.Collections.Add(new CollectionNode { Name = "GET /c?api_key=NAME_SECRET_555", Request = saved });

        var summary = StateSecrets.Strip(state);
        string json = state.ToJson();

        foreach (var secret in new[] { "QUERY_SECRET_000", "API_KEY_SECRET_456", "COOKIE_SECRET_789", "PARAM_SECRET_111",
                                       "HIST_SECRET_222", "HIST_BEARER_333", "SAVED_KEY_444", "NAME_SECRET_555" })
            Assert.DoesNotContain(secret, json);
        Assert.Contains("Bearer {{token}}", json);     // a variable reference is not the secret
        Assert.Contains("application/json", json);
        Assert.Contains("page=2", json);
        Assert.True(summary.Any);
        Assert.Equal(8, summary.RequestCredentials);
        Assert.Contains("credentials in request headers", summary.Describe());
    }

    [Fact]
    public void Markdown_export_redacts_a_request_name_that_carries_a_query_secret()
    {
        var state = new AppState();
        state.Collections.Add(new CollectionNode
        {
            Name = "POST /api?api_key=QUERY_SECRET_000",
            Request = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/api" }
        });

        var files = MarkdownExport.Build(state, new MarkdownExportOptions());

        Assert.DoesNotContain(files, f => f.RelativePath.Contains("QUERY_SECRET_000") || f.Content.Contains("QUERY_SECRET_000"));
        var kept = MarkdownExport.Build(state, new MarkdownExportOptions { IncludeSecrets = true });
        Assert.Contains(kept, f => f.RelativePath.Contains("QUERY_SECRET_000"));
    }

    [Theory]
    [InlineData("https://app.internal/cb#access_token=FRAG_SECRET_999&state=1", "https://app.internal/cb#access_token=REDACTED&state=1")]
    [InlineData("https://app.internal/cb?code=CODE_1#id_token=FRAG_2", "https://app.internal/cb?code=REDACTED#id_token=REDACTED")]
    [InlineData("https://app.internal/docs#section-2", "https://app.internal/docs#section-2")]
    [InlineData("https://app.internal/a?page=1#top", "https://app.internal/a?page=1#top")]
    public void Url_redaction_covers_oauth_fragment_tokens(string url, string expected) =>
        Assert.Equal(expected, MarkdownSecrets.RedactUrl(url));

    // ---- fuzz --raw-engine: a hostile compressed body cannot choose the probe's memory or time ----

    [Fact]
    public async Task Raw_probe_caps_decoded_bytes_of_a_gzip_bomb()
    {
        byte[] bomb;
        using (var ms = new MemoryStream())
        {
            using (var gz = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true))
            {
                byte[] zeros = new byte[1024 * 1024];
                for (int i = 0; i < 320; i++) gz.Write(zeros);   // 320 MiB decoded
            }
            bomb = ms.ToArray();
        }
        await using var server = OneShotServer.Start(bomb, "gzip");
        using var probe = new RawHttpProbeClient(null, new TransportOptions(), null, concurrency: 1, primaryHost: "127.0.0.1");

        var r = await probe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{server.Port}/bomb" }, CancellationToken.None);

        Assert.Equal(200, r.StatusCode);
        Assert.InRange(r.BodyLength, RawHttpProbeClient.MaxDecodedBytes, RawHttpProbeClient.MaxDecodedBytes + 64 * 1024);
    }

    [Fact]
    public async Task Raw_probe_reports_wire_length_instead_of_buffering_a_huge_compressed_body()
    {
        var rng = new Random(7);
        byte[] raw = new byte[RawHttpProbeClient.MaxBufferedCompressedBytes + 1024 * 1024];
        rng.NextBytes(raw);
        byte[] gzipped;
        using (var ms = new MemoryStream())
        {
            using (var gz = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true))
                gz.Write(raw);
            gzipped = ms.ToArray();
        }
        await using var server = OneShotServer.Start(gzipped, "gzip");
        using var probe = new RawHttpProbeClient(null, new TransportOptions(), null, concurrency: 1, primaryHost: "127.0.0.1");

        var r = await probe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{server.Port}/big" }, CancellationToken.None);

        Assert.Equal(200, r.StatusCode);
        Assert.Equal(gzipped.Length, r.BodyLength);
    }

    /// <summary>A loopback server that answers every request on a connection with one fixed body.</summary>
    private sealed class OneShotServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private Task _loop = Task.CompletedTask;
        public int Port { get; private set; }

        public static OneShotServer Start(byte[] body, string? contentEncoding)
        {
            var s = new OneShotServer();
            s._listener.Start();
            s.Port = ((IPEndPoint)s._listener.LocalEndpoint).Port;
            s._loop = Task.Run(async () =>
            {
                while (!s._cts.IsCancellationRequested)
                {
                    TcpClient tcp;
                    try { tcp = await s._listener.AcceptTcpClientAsync(s._cts.Token); }
                    catch { break; }
                    _ = Task.Run(async () =>
                    {
                        using (tcp)
                        using (var st = tcp.GetStream())
                        {
                            try
                            {
                                var buf = new byte[4096];
                                if (await st.ReadAsync(buf, s._cts.Token) <= 0) return;
                                const string crlf = "\r\n";
                                string enc = contentEncoding is null ? "" : $"Content-Encoding: {contentEncoding}{crlf}";
                                await st.WriteAsync(Encoding.ASCII.GetBytes(
                                    $"HTTP/1.1 200 OK{crlf}{enc}Content-Length: {body.Length}{crlf}Connection: close{crlf}{crlf}"), s._cts.Token);
                                await st.WriteAsync(body, s._cts.Token);
                                await st.FlushAsync(s._cts.Token);
                            }
                            catch { }
                        }
                    });
                }
            });
            return s;
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _loop; } catch { }
            _cts.Dispose();
        }
    }

    // ---- XML pretty-printing: deep nesting cannot blow a small body up into gigabytes ----

    [Fact]
    public void Deeply_nested_xml_is_shown_raw_instead_of_indented_without_bound()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 6000; i++) sb.Append("<a>");
        for (int i = 0; i < 6000; i++) sb.Append("</a>");
        byte[] body = Encoding.UTF8.GetBytes(sb.ToString());

        var r = new ResponseFormatter().Format(new ApiResponse { StatusCode = 200, ContentType = "application/xml", Body = body });

        Assert.True(r.Text.Length <= ResponseFormatter.MaxPrettyXmlChars(body.Length), $"pretty output was {r.Text.Length:N0} chars");
        Assert.NotEqual(BodyKind.Xml, r.Kind);

        var ordinary = new ResponseFormatter().Format(new ApiResponse
        {
            StatusCode = 200, ContentType = "application/xml", Body = Encoding.UTF8.GetBytes("<root><item id=\"1\">x</item></root>")
        });
        Assert.Equal(BodyKind.Xml, ordinary.Kind);
        Assert.Contains("  <item", ordinary.Text);
    }

    // ---- HTTP/2 wire log: every credential header is hidden, not only the standard four ----

    [Theory]
    [InlineData("x-api-key")]
    [InlineData("x-auth-token")]
    [InlineData("x-certapi-token")]
    public void H2_wire_log_hides_non_standard_credential_headers(string name)
    {
        var payload = new List<byte> { 0x00, (byte)name.Length };
        payload.AddRange(Encoding.ASCII.GetBytes(name));
        payload.Add(13);
        payload.AddRange("TOPSECRET_XYZ"u8.ToArray());
        byte[] frame = new byte[9 + payload.Count];
        frame[2] = (byte)payload.Count; frame[3] = 0x01; frame[4] = 0x04; frame[8] = 1;   // HEADERS, END_HEADERS, stream 1
        payload.CopyTo(frame, 9);

        var read = Assert.Single(Http2FrameReader.Read(frame, WireDirection.Sent).Frames);
        Assert.DoesNotContain("TOPSECRET_XYZ", read.Detail);
        Assert.Contains($"{name}: (redacted)", read.Detail);
    }

    // ---- serve --h2-listener: a flood of empty CONTINUATION frames ends the connection ----

    [Fact]
    public async Task H2_listener_ends_a_connection_that_floods_empty_continuation_frames()
    {
        var routes = new GatewayRoutes(new[] { new GatewayRoute("/", new Uri("http://127.0.0.1:9")) });
        using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(5));
        await using var h2 = new Http2GatewayServer(gateway, port: 0, serverCertificate: null);
        h2.Start();

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, h2.Port);
        using var s = tcp.GetStream();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await s.WriteAsync(Encoding.ASCII.GetBytes("PRI * HTTP/2.0" + CrLf + CrLf + "SM" + CrLf + CrLf), cts.Token);
        await s.WriteAsync(H2Frame(0x04, 0, 0, Array.Empty<byte>()), cts.Token);
        byte[] hdrs = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
        {
            new(":method", "GET"), new(":path", "/"), new(":scheme", "http"), new(":authority", $"127.0.0.1:{h2.Port}")
        });
        await s.WriteAsync(H2Frame(0x01, 0x00, 1, hdrs), cts.Token);   // HEADERS without END_HEADERS
        var reader = Task.Run(async () =>
        {
            byte[] hdr = new byte[9];
            try
            {
                while (true)
                {
                    if (!await ReadExactAsync(s, hdr, cts.Token)) return ConnectionEnded;
                    int len = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2];
                    byte[] pay = new byte[len];
                    if (len > 0 && !await ReadExactAsync(s, pay, cts.Token)) return ConnectionEnded;
                    if (hdr[3] == 0x07) return (uint)((pay[4] << 24) | (pay[5] << 16) | (pay[6] << 8) | pay[7]);
                }
            }
            // The server closing while frames are still arriving resets the connection, and the
            // reset can discard the GOAWAY before it is read: the connection ended either way.
            catch (IOException) { return ConnectionEnded; }
        });
        byte[] empty = H2Frame(0x09, 0x00, 1, Array.Empty<byte>());
        try
        {
            for (int i = 0; i < 5_000 && !reader.IsCompleted; i++)
                await s.WriteAsync(empty, cts.Token);
        }
        catch (IOException) { }   // the server closed the connection

        // Without the cap the server reads empty frames until the 10 s token cancels the reader.
        uint result = await reader;
        Assert.True(result is 0x0Bu or ConnectionEnded, $"expected GOAWAY ENHANCE_YOUR_CALM or a closed connection, got 0x{result:x}");
    }

    private const string CrLf = "\r\n";

    private const uint ConnectionEnded = uint.MaxValue;

    private static byte[] H2Frame(byte type, byte flags, int streamId, byte[] payload)
    {
        byte[] f = new byte[9 + payload.Length];
        f[0] = (byte)(payload.Length >> 16); f[1] = (byte)(payload.Length >> 8); f[2] = (byte)payload.Length;
        f[3] = type; f[4] = flags;
        f[5] = (byte)((streamId >> 24) & 0x7F); f[6] = (byte)(streamId >> 16); f[7] = (byte)(streamId >> 8); f[8] = (byte)streamId;
        payload.CopyTo(f, 9);
        return f;
    }

    private static async Task<bool> ReadExactAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int read = 0;
        while (read < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(read), ct);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    // ---- HAR import: UTF-16 files (Windows PowerShell 5.1's default) load as they did in v2.0.0 ----

    [Theory]
    [InlineData("utf-16le")]
    [InlineData("utf-16be")]
    [InlineData("utf-8-bom")]
    [InlineData("utf-8")]
    public void Har_files_load_in_utf16_and_utf8(string encodingName)
    {
        var entry = new HarEntry
        {
            StartedDateTime = DateTimeOffset.UtcNow,
            Request = new HarRequest { Method = "GET", Url = "https://example.test/café" },
            Response = new HarResponse { Status = 200, StatusText = "OK" }
        };
        string json = HarWriter.Write(new[] { entry }, "2.1.2");
        Encoding encoding = encodingName switch
        {
            "utf-16le" => new UnicodeEncoding(bigEndian: false, byteOrderMark: true),
            "utf-16be" => new UnicodeEncoding(bigEndian: true, byteOrderMark: true),
            "utf-8-bom" => new UTF8Encoding(encoderShouldEmitUTF8Identifier: true),
            _ => new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        string path = Path.Combine(Path.GetTempPath(), $"certapi-har-{Guid.NewGuid():N}.har");
        try
        {
            File.WriteAllText(path, json, encoding);
            var har = HarReader.ParseFile(path);
            Assert.Equal("https://example.test/café", Assert.Single(har.Log.Entries).Request.Url);
        }
        finally { File.Delete(path); }
    }

    // ---- --debug / --log-file: every credential header is masked, not only Authorization ----

    [Fact]
    public async Task Debug_log_masks_every_credential_header()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string log = Path.Combine(dir, "run.log");
        string ws = Path.Combine(dir, "ws.json");
        new AppState().SaveTo(ws);
        try
        {
            var so = new StringWriter();
            var se = new StringWriter();
            int code = await Task.Run(() => ApiTester.Cli.CliApp.Run(new[]
            {
                "--debug", "--log-file", log, "send", $"{srv.BaseUrl}ok", "--workspace", ws,
                "-H", "X-Api-Key: APIKEYSECRET222", "-H", "Cookie: sid=COOKIESECRET333", "-H", "Accept: text/plain"
            }, so, se));
            string text = File.ReadAllText(log);
            Assert.Contains("header: X-Api-Key:", text);
            Assert.Contains("header: Accept: text/plain", text);
            Assert.DoesNotContain("APIKEYSECRET222", text);
            Assert.DoesNotContain("COOKIESECRET333", text);
            Assert.DoesNotContain("APIKEYSECRET222", se.ToString());
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Url_redaction_covers_presigned_cloud_urls_and_gateway_keys()
    {
        string url = "https://bucket.s3.amazonaws.com/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA1/s3&X-Amz-Security-Token=TOK2" +
                     "&X-Amz-Signature=AMZ000&X-Goog-Signature=GOOG1&X-Goog-Credential=GC2&subscription-key=APIM3";
        string redacted = MarkdownSecrets.RedactUrl(url);
        foreach (var secret in new[] { "AKIA1", "TOK2", "AMZ000", "GOOG1", "GC2", "APIM3" })
            Assert.DoesNotContain(secret, redacted);
        Assert.Contains("X-Amz-Algorithm=AWS4-HMAC-SHA256", redacted);
    }

    // ---- send --capture: saving the capture does not undo what another process saved meanwhile ----

    [Fact]
    public async Task Send_capture_keeps_changes_another_process_saved_during_the_request()
    {
        var scenario = MockScenario.Parse(System.Text.Json.JsonSerializer.Serialize(new
        {
            routes = new object[] { new { match = new { path = "/slow" }, respond = new { status = 200, body = "{\"t\":\"captured-value\"}", delayMs = 1500 } } }
        }));
        await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string ws = Path.Combine(dir, "ws.json");
        try
        {
            new AppState().SaveTo(ws);
            var send = Task.Run(() => ApiTester.Cli.CliApp.Run(
                new[] { "send", $"{srv.BaseUrl}slow", "--workspace", ws, "--capture", "tok=t" }, new StringWriter(), new StringWriter()));

            await Task.Delay(600);   // the send has loaded the workspace and is waiting on the server
            var other = AppState.LoadFrom(ws);
            other.Environments.Add(new ApiEnvironment { Name = "Saved meanwhile" });
            other.SaveTo(ws);

            Assert.Equal(0, await send);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == "Saved meanwhile");
            Assert.Contains(after.Environments.SelectMany(e => e.Variables), v => v.Key == "tok" && v.Value == "captured-value");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    // ---- WAL: a frame orphaned by a crash is recovered even when an append comes first ----

    [Fact]
    public void Wal_recovers_an_orphaned_frame_followed_by_a_later_append()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var wal = WorkspaceWal.ForWorkspace(Path.Combine(dir, "state.json"));
            HistoryEntry Entry(int i) => new() { Timestamp = new DateTime(2026, 1, 1, 0, 0, i, DateTimeKind.Utc), Method = "GET", Url = $"https://api.example/{i}", StatusCode = 200 };
            for (int i = 0; i < 4; i++) wal.Append(Entry(i), new PassThroughProtector());
            var first = wal.ReadIndex()[0];

            // A crash between the WAL write and the index write: a whole frame, never indexed.
            byte[] walBytes = File.ReadAllBytes(wal.WalPath);
            using (var fs = new FileStream(wal.WalPath, FileMode.Append, FileAccess.Write))
                fs.Write(walBytes, (int)first.WalOffset, first.WalLength);

            wal.Append(Entry(9), new PassThroughProtector());

            Assert.Equal(6, wal.ReadIndex().Count);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    private sealed class PassThroughProtector : ISecretProtector
    {
        public bool IsAvailable => true;
        public string? Protect(string plaintext) => plaintext;
        public string? Unprotect(string stored) => stored;
    }

    // ---- Second pass: the cases the first fixes missed ----

    [Theory]
    [InlineData("Cookie", "sid=FIRST_COOKIE_111; theme=dark", "FIRST_COOKIE_111")]
    [InlineData("X-Custom-Token", "TOKEN_PART_222 extra", "TOKEN_PART_222")]
    [InlineData("Authorization", "Bearer BEARER_VALUE_333_LONG", "BEARER_VALUE_333_LONG")]
    [InlineData("Cookie", "theme=dark; pin=4321", "4321")]
    [InlineData("Authorization", "sk_live_SECRETSECRETSECRET ", "SECRETSECRETSECRET")]
    [InlineData("Cookie", "theme=dark; sid=ABCD1234", "ABCD1234")]
    public void Header_masking_hides_every_part_of_a_credential_value(string name, string value, string secret)
    {
        string shown = SecretHeaders.MaskValue(name, value);
        Assert.DoesNotContain(secret, shown);
        Assert.Equal("text/plain", SecretHeaders.MaskValue("Accept", "text/plain"));
        if (value.StartsWith("Bearer ")) Assert.StartsWith("Bearer ", shown);
    }

    [Fact]
    public async Task Debug_log_and_dry_run_mask_a_cookie_header_that_carries_several_cookies()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string log = Path.Combine(dir, "run.log");
        string ws = Path.Combine(dir, "ws.json");
        new AppState().SaveTo(ws);
        try
        {
            var so = new StringWriter();
            var se = new StringWriter();
            await Task.Run(() => ApiTester.Cli.CliApp.Run(new[]
            {
                "--debug", "--log-file", log, "send", $"{srv.BaseUrl}ok", "--workspace", ws,
                "-H", "Cookie: sid=MULTI_COOKIE_444; theme=dark"
            }, so, se));
            Assert.DoesNotContain("MULTI_COOKIE_444", File.ReadAllText(log));

            var dry = new StringWriter();
            ApiTester.Cli.CliApp.Run(new[]
            {
                "send", $"{srv.BaseUrl}ok", "--workspace", ws, "--dry-run",
                "-H", "Cookie: sid=DRY_COOKIE_555; theme=dark", "-H", "X-Api-Key: DRY_KEY_666"
            }, dry, new StringWriter());
            Assert.Contains("Cookie", dry.ToString());
            Assert.DoesNotContain("DRY_COOKIE_555", dry.ToString());
            Assert.DoesNotContain("DRY_KEY_666", dry.ToString());
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Export_strip_covers_history_params_proxy_addresses_and_saved_base_urls_and_keeps_variables()
    {
        var state = new AppState
        {
            LastBaseUrl = "https://alice:LAST_PASS_111@api.internal",
            SavedBaseUrls = { "https://bob:SAVED_PASS_222@api.internal", "https://plain.internal" }
        };
        var history = new HistoryEntry { Method = "GET", BaseUrl = "https://api.internal", Url = "/h" };
        history.Params.Add(new ParamRow { Key = "access_token", Value = "HIST_PARAM_333" });
        history.Transport.ProxyUrl = "http://carol:HIST_PROXY_444@proxy.internal:8080";
        state.History.Add(history);
        var tab = new RequestModel { Method = "GET", BaseUrl = "https://api.internal", Path = "/items?api_key={{my_key}}&page=1" };
        tab.Transport.ProxyUrl = "http://dave:TAB_PROXY_555@proxy.internal:8080";
        state.Tabs.Add(tab);
        var saved = new RequestModel { Method = "GET", BaseUrl = "https://api.internal", Path = "/c" };
        saved.Transport.ProxyUrl = "http://erin:NODE_PROXY_666@proxy.internal:8080";
        state.Collections.Add(new CollectionNode
        {
            Name = "folder", DefaultBaseUrl = "https://frank:FOLDER_PASS_777@api.internal",
            Children = { new CollectionNode { Name = "GET /c", Request = saved } }
        });

        StateSecrets.Strip(state);
        string json = state.ToJson();

        foreach (var secret in new[] { "LAST_PASS_111", "SAVED_PASS_222", "HIST_PARAM_333", "HIST_PROXY_444",
                                       "TAB_PROXY_555", "NODE_PROXY_666", "FOLDER_PASS_777" })
            Assert.DoesNotContain(secret, json);
        Assert.Contains("proxy.internal:8080", json);
        Assert.Contains("https://plain.internal", json);
        Assert.Equal("/items?api_key={{my_key}}&page=1", state.Tabs[0].Path);   // a reference, not the secret
    }

    [Fact]
    public void Export_strip_covers_request_bodies_and_a_cookie_typed_beside_a_variable()
    {
        var state = new AppState();
        var login = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/login", ContentType = "application/json",
                                       Body = "{\"user\":\"alice\",\"password\":\"BODY_PASS_111\",\"otp\":\"{{otp}}\"}" };
        login.Headers.Add(new HeaderRow { Name = "Cookie", Value = "sid=MIXED_COOKIE_222; theme={{theme}}" });
        login.Headers.Add(new HeaderRow { Name = "Authorization", Value = "Bearer {{token}}" });
        state.Tabs.Add(login);
        var form = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/token",
                                      ContentType = "application/x-www-form-urlencoded", Body = "grant_type=client_credentials&client_secret=FORM_SECRET_333" };
        state.Collections.Add(new CollectionNode { Name = "token", Request = form });
        var history = new HistoryEntry { Method = "POST", BaseUrl = "https://api.internal", Url = "/upload", IsMultipart = true };
        history.FormParts.Add(new FormPart { Name = "password", Value = "PART_PASS_444" });
        history.FormParts.Add(new FormPart { Name = "note", Value = "hello" });
        state.History.Add(history);

        StateSecrets.Strip(state);
        string json = state.ToJson();

        foreach (var secret in new[] { "BODY_PASS_111", "MIXED_COOKIE_222", "FORM_SECRET_333", "PART_PASS_444" })
            Assert.DoesNotContain(secret, json);
        Assert.Contains("alice", state.Tabs[0].Body);
        Assert.Contains("{{otp}}", state.Tabs[0].Body);
        Assert.Contains("grant_type=client_credentials", state.Collections[0].Request!.Body);
        Assert.Equal("Bearer {{token}}", state.Tabs[0].Headers[1].Value);
        Assert.Equal("hello", state.History[0].FormParts[1].Value);
    }

    [Fact]
    public void Export_strip_handles_bodies_that_are_not_valid_json_and_history_bodies_and_tab_form_parts()
    {
        var state = new AppState();
        var dup = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/a", ContentType = "application/json",
                                     Body = "{\"a\":1,\"a\":2,\"password\":\"DUP_PASS_111\"}" };
        var unquoted = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/b", ContentType = "application/json",
                                          Body = "{\"user\":\"alice\",\"password\":\"UNQ_PASS_222\",\"count\":{{n}},\"token\":\"{{t}}\"}" };
        var form = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/c", IsMultipart = true };
        form.FormParts.Add(new FormPart { Name = "api_key", Value = "TAB_PART_333" });
        state.Tabs.Add(dup);
        state.Tabs.Add(unquoted);
        state.Tabs.Add(form);
        state.History.Add(new HistoryEntry { Method = "POST", BaseUrl = "https://api.internal", Url = "/login", ContentType = "application/json",
                                             Body = "{\"password\":\"HIST_BODY_444\"}" });

        var formUnderJsonDefault = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/d",
                                                      Body = "grant_type=client_credentials&client_secret=DEFAULT_CT_555&scope=" };
        var flags = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/e", ContentType = "application/json",
                                       Body = "{\"password\":\"A_666\",\"password\":\"B_777\",\"require_password\":true}" };
        var parsedFlags = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/f", ContentType = "application/json",
                                             Body = "{\"password\":\"C_888\",\"require_password\":true}" };
        state.Tabs.Add(formUnderJsonDefault);
        state.Tabs.Add(flags);
        state.Tabs.Add(parsedFlags);

        StateSecrets.Strip(state);   // a repeated key used to throw here and fail the export
        string json = state.ToJson();

        foreach (var secret in new[] { "DEFAULT_CT_555", "A_666", "B_777", "C_888" })
            Assert.DoesNotContain(secret, json);
        Assert.Equal("grant_type=client_credentials&client_secret=REDACTED&scope=", state.Tabs[3].Body);
        Assert.Contains("\"require_password\":true", state.Tabs[4].Body);
        Assert.Contains("\"require_password\": true", state.Tabs[5].Body);   // re-indented, still a flag

        foreach (var secret in new[] { "DUP_PASS_111", "UNQ_PASS_222", "TAB_PART_333", "HIST_BODY_444" })
            Assert.DoesNotContain(secret, json);
        Assert.Equal("{\"user\":\"alice\",\"password\":\"REDACTED\",\"count\":{{n}},\"token\":\"{{t}}\"}", state.Tabs[1].Body);
    }

    [Theory]
    [InlineData("Bearer {{token}}", true)]
    [InlineData("Basic {{b64}}", true)]
    [InlineData("{{user}}:{{pass}}", true)]
    [InlineData("Api-Key {{k}}", true)]
    [InlineData("Client-ID {{id}}", true)]
    [InlineData("OAuth2 {{t}}", true)]
    [InlineData("Bearer {{a}}.{{b}}", true)]
    [InlineData("Bearer {{t}} ", true)]
    [InlineData("LETTERSONLYSECRET{{x}}", false)]
    [InlineData("{{x}}hunterpassword", false)]
    [InlineData("{{}}SECRETXYZ", false)]
    [InlineData("sid=LITERAL; theme={{theme}}", false)]
    [InlineData("Bearer SECRET {{x}}", false)]
    [InlineData("sid={{sid}}", true)]
    [InlineData("AWS4-HMAC-SHA256 {{sig}}", true)]
    [InlineData("foo{{a}}bar", false)]
    [InlineData("{{t}} MYSECRET", false)]
    [InlineData("session=RTJFX0I2NF9DT09LSUU=; csrf={{csrf}}", false)]
    [InlineData("key=value={{x}}", false)]
    [InlineData("sk_live_abc123 {{suffix}}", false)]
    [InlineData("{{}}", false)]
    [InlineData("SECRETWORD {{", false)]
    [InlineData("sid={{sid}}; theme={{theme}}", true)]
    public void Export_strip_keeps_a_value_only_when_it_is_made_of_variable_references(string value, bool kept)
    {
        var state = new AppState();
        var tab = new RequestModel { Method = "GET", BaseUrl = "https://api.internal", Path = "/" };
        tab.Headers.Add(new HeaderRow { Name = "X-Api-Key", Value = value });
        state.Tabs.Add(tab);

        StateSecrets.Strip(state);

        Assert.Equal(kept ? value : "", state.Tabs[0].Headers[0].Value);
    }

    [Fact]
    public async Task Grpc_debug_and_dry_run_json_mask_credential_headers()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string log = Path.Combine(dir, "grpc.log");
        string ws = Path.Combine(dir, "ws.json");
        new AppState().SaveTo(ws);
        try
        {
            // Nothing listens on the port: the metadata is logged before the connection is tried.
            await Task.Run(() => ApiTester.Cli.CliApp.Run(new[]
            {
                "--debug", "--log-file", log, "grpc", "list", $"http://127.0.0.1:{FreePort()}", "--workspace", ws, "--timeout", "2",
                "-H", "x-api-key: GRPC_KEY_111", "-H", "cookie: sid=GRPC_COOKIE_222; theme=dark"
            }, new StringWriter(), new StringWriter()));
            string text = File.ReadAllText(log);
            Assert.Contains("metadata: x-api-key:", text);
            Assert.DoesNotContain("GRPC_KEY_111", text);
            Assert.DoesNotContain("GRPC_COOKIE_222", text);

            var dry = new StringWriter();
            ApiTester.Cli.CliApp.Run(new[]
            {
                "send", "http://127.0.0.1:9/ok", "--workspace", ws, "--dry-run", "--json",
                "-H", "Cookie: sid=JSON_COOKIE_333; theme=dark"
            }, dry, new StringWriter());
            Assert.Contains("\"dryRun\"", dry.ToString());
            Assert.DoesNotContain("JSON_COOKIE_333", dry.ToString());

            var dryUrl = new StringWriter();
            ApiTester.Cli.CliApp.Run(new[] { "send", "http://127.0.0.1:9/ok?api_key=DRY_URL_444", "--workspace", ws, "--dry-run" },
                                     dryUrl, new StringWriter());
            Assert.Contains("api_key=REDACTED", dryUrl.ToString());

            var dryJsonUrl = new StringWriter();
            ApiTester.Cli.CliApp.Run(new[] { "send", "http://127.0.0.1:9/ok?api_key=DRY_URL_555", "--workspace", ws, "--dry-run", "--json" },
                                     dryJsonUrl, new StringWriter());
            Assert.Contains("\"dryRun\"", dryJsonUrl.ToString());
            Assert.DoesNotContain("DRY_URL_555", dryJsonUrl.ToString());
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

#if !CERTAPI_PORTABLE
    [Fact]
    public void Redirect_rows_in_the_network_view_mask_credential_headers()
    {
        var request = new ApiRequest
        {
            Method = HttpMethod.Get, Url = "https://a.example/",
            Headers = new[] { new KeyValuePair<string, string>("Cookie", "sid=REDIRECT_COOKIE_111; theme=dark") }
        };
        var response = new ApiResponse { Redirects = [new RedirectHop(302, "https://a.example/", "https://b.example/", false, false)] };

        var row = Assert.Single(ApiTester.App.TransportDiagnostics.RedirectEntries(request, response));

        Assert.DoesNotContain(row.RequestHeaders, h => h.Value.Contains("REDIRECT_COOKIE_111"));
    }
#endif

    [Fact]
    public void Wal_gap_scan_finds_a_frame_whose_marker_straddles_two_read_chunks()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var wal = WorkspaceWal.ForWorkspace(Path.Combine(dir, "state.json"));
            HistoryEntry Entry(int i) => new() { Timestamp = new DateTime(2026, 1, 1, 0, 0, i, DateTimeKind.Utc), Method = "GET", Url = $"https://api.example/{i}", StatusCode = 200 };
            wal.Append(Entry(1), new PassThroughProtector());
            var first = wal.ReadIndex()[0];
            byte[] walBytes = File.ReadAllBytes(wal.WalPath);
            // Torn bytes up to two bytes before the 64 KiB read boundary, then a whole frame that
            // was never indexed, then a later append: the frame's marker spans the boundary.
            using (var fs = new FileStream(wal.WalPath, FileMode.Append, FileAccess.Write))
            {
                fs.Write(new byte[64 * 1024 - 2]);
                fs.Write(walBytes, (int)first.WalOffset, first.WalLength);
            }
            wal.Append(Entry(2), new PassThroughProtector());

            Assert.Equal(3, wal.ReadIndex().Count);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData("{\n // a 12\" pipe\n \"password\": \"CMT_SECRET\",\n \"n\": {{n}}\n}", "CMT_SECRET")]
    [InlineData("{\n /* \"quoted\" note */ \"password\": \"BLOCK_SECRET\", \"n\": {{n}}\n}", "BLOCK_SECRET")]
    [InlineData("{\"pass\\u0077ord\":\"ESCAPED_KEY_SECRET\",\"n\":{{n}}}", "ESCAPED_KEY_SECRET")]
    public void Body_redaction_reads_comments_and_escaped_keys_in_json_that_does_not_parse(string body, string secret)
    {
        string redacted = MarkdownSecrets.RedactBody(body, "application/json");
        Assert.DoesNotContain(secret, redacted);
        Assert.Contains("{{n}}", redacted);
    }

    [Theory]
    [InlineData("{\"password\":\"\",\"n\":{{n}}}", "application/json")]
    [InlineData("grant_type=client_credentials&client_secret=", "application/x-www-form-urlencoded")]
    public void Body_redaction_leaves_an_empty_secret_value_empty(string body, string contentType) =>
        Assert.Equal(body, MarkdownSecrets.RedactBody(body, contentType));

    [Theory]
    [InlineData("grant_type=client_credentials&client_secret=TRAIL_NL\n", "application/json", "grant_type=client_credentials&client_secret=REDACTED\n")]
    [InlineData("client_secret=TRAIL_SP ", null, "client_secret=REDACTED ")]
    [InlineData("https://api.example.com/secret-docs?page=1", "application/json", "https://api.example.com/secret-docs?page=1")]
    public void Body_redaction_reads_a_form_with_a_trailing_line_break_and_leaves_an_address_alone(string body, string? contentType, string expected) =>
        Assert.Equal(expected, MarkdownSecrets.RedactBody(body, contentType));

    [Theory]
    [InlineData("username=bob smith&password=SPACE_PASS", "application/json", "username=bob smith&password=REDACTED")]
    [InlineData("grant_type=x&flag&client_secret=FLAG_SECRET", "", "grant_type=x&flag&client_secret=REDACTED")]
    [InlineData("password=X_FORM_NONE", "(none)", "password=REDACTED")]
    [InlineData("\"password=abc\"", "application/json", "\"password=abc\"")]
    [InlineData("{\"a\":1,\"a\":2,\"password\":11112222}", "application/json", "{\"a\":1,\"a\":2,\"password\":\"REDACTED\"}")]
    [InlineData("this is a=b sentence", null, "this is a=b sentence")]
    public void Body_redaction_reads_forms_with_spaces_none_type_and_numbers_in_unparseable_json(string body, string? contentType, string expected) =>
        Assert.Equal(expected, MarkdownSecrets.RedactBody(body, contentType));

    [Fact]
    public void Export_strip_reads_a_form_body_typed_by_a_header_row()
    {
        var state = new AppState();
        var tab = new RequestModel { Method = "POST", BaseUrl = "https://api.internal", Path = "/login", ContentType = "(none)",
                                     Body = "username=bob&password=HEADER_ROW_PASS" };
        tab.Headers.Add(new HeaderRow { Name = "Content-Type", Value = "application/x-www-form-urlencoded" });
        state.Tabs.Add(tab);

        StateSecrets.Strip(state);

        Assert.Equal("username=bob&password=REDACTED", state.Tabs[0].Body);
    }

    [Fact]
    public void Header_masking_accepts_null_names_and_values()
    {
        Assert.Equal("", SecretHeaders.MaskValue("Cookie", null));
        Assert.Equal("", SecretHeaders.MaskValue("Authorization", null));
        Assert.Equal("plain", SecretHeaders.MaskValue(null, "plain"));
        Assert.Single(SecretHeaders.MaskAll(new[] { new KeyValuePair<string, string>(null!, null!) }));
    }

    [Fact]
    public void Markdown_export_redacts_a_folder_name_that_carries_a_query_secret()
    {
        var state = new AppState();
        state.Collections.Add(new CollectionNode
        {
            Name = "GET /x?api_key=FOLDER_SECRET_555", IsFolder = true,
            Children = { new CollectionNode { Name = "child", Request = new RequestModel { Method = "GET", BaseUrl = "https://api.internal", Path = "/x" } } }
        });

        var files = MarkdownExport.Build(state, new MarkdownExportOptions());

        Assert.DoesNotContain(files, f => f.RelativePath.Contains("FOLDER_SECRET_555") || f.Content.Contains("FOLDER_SECRET_555"));
        Assert.Contains(files, f => f.RelativePath.Contains("child"));
    }

    [Theory]
    [InlineData("https://app.internal/#/callback?access_token=SPA_SECRET_111&state=1", "https://app.internal/#/callback?access_token=REDACTED&state=1")]
    [InlineData("https://app.internal/#?access_token=SPA_SECRET_222&state=1", "https://app.internal/#?access_token=REDACTED&state=1")]
    [InlineData("https://api.internal/items?api_key={{my_key}}&page=1", "https://api.internal/items?api_key={{my_key}}&page=1")]
    [InlineData("https://app/#access_token=FRAG_A&next=/home?tab=1", "https://app/#access_token=REDACTED&next=/home?tab=1")]
    [InlineData("https://app/#id_token=FRAG_B&state=https://app/cb?x=1", "https://app/#id_token=REDACTED&state=https://app/cb?x=1")]
    [InlineData("https://app/docs#what?", "https://app/docs#what?")]
    public void Url_redaction_covers_hash_routes_and_keeps_variable_references(string url, string expected) =>
        Assert.Equal(expected, MarkdownSecrets.RedactUrl(url));

    [Fact]
    public void Wal_index_reads_stay_fast_when_a_gap_holds_torn_bytes()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var wal = WorkspaceWal.ForWorkspace(Path.Combine(dir, "state.json"));
            HistoryEntry Entry(int i) => new() { Timestamp = new DateTime(2026, 1, 1, 0, 0, i, DateTimeKind.Utc), Method = "GET", Url = $"https://api.example/{i}", StatusCode = 200 };
            wal.Append(Entry(1), new PassThroughProtector());
            // A torn write left 4 MiB of bytes that are not a frame; a later append comes after it.
            using (var fs = new FileStream(wal.WalPath, FileMode.Append, FileAccess.Write))
                fs.Write(new byte[4 * 1024 * 1024]);
            wal.Append(Entry(2), new PassThroughProtector());

            Assert.Equal(2, wal.ReadIndex().Count);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(2, wal.ReadIndex().Count);
            Assert.True(sw.ElapsedMilliseconds < 2000, $"ReadIndex took {sw.ElapsedMilliseconds} ms");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    // ---- Built assemblies do not carry the folder they were built in ----
    // Release builds only (CI and the release script build Release); Debug keeps real paths.
#if !DEBUG
    [Fact]
    public void Built_assemblies_do_not_embed_the_build_folder()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ApiTester.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        string root = dir!.FullName.TrimEnd(Path.DirectorySeparatorChar);

        foreach (var asm in new[] { typeof(AppState).Assembly, typeof(ApiTester.Cli.CliApp).Assembly })
        {
            byte[] bytes = File.ReadAllBytes(asm.Location);
            Assert.False(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(root)) >= 0, $"{Path.GetFileName(asm.Location)} contains {root}");
            Assert.False(bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(root)) >= 0, $"{Path.GetFileName(asm.Location)} contains {root} (UTF-16)");
        }
    }
#endif

    // ---- Helpers ----

    internal static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    internal static async Task<string> SendRawHttp11Async(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var s = tcp.GetStream();
        await s.WriteAsync(Encoding.ASCII.GetBytes(rawRequest));
        await s.FlushAsync();
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while ((n = await s.ReadAsync(buf, cts.Token)) > 0) ms.Write(buf, 0, n);
        return Encoding.ASCII.GetString(ms.ToArray());
    }
}
