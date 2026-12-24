using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The local PKI when several processes use it, what the intercepting proxy passes through,
/// and the MCP server over HTTP with more than one client.</summary>
public static class ToolsTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    // ---------------------------------------------------------------- pki

    public sealed class Pki : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "certapi-pki-turns-" + Guid.NewGuid().ToString("N")[..8]);

        public Pki() => LocalPki.Init(_dir);

        public void Dispose()
        {
            LocalPki.LockWait = TimeSpan.FromSeconds(30);
            if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
        }

        private Process StartCertapi(params string[] args)
        {
            var start = new ProcessStartInfo
            {
                FileName = Environment.ProcessPath is { } self && Path.GetFileNameWithoutExtension(self) == "dotnet" ? self : "dotnet",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "certapi.dll"));
            start.ArgumentList.Add("--no-config");
            foreach (string a in args) start.ArgumentList.Add(a);
            start.Environment["APPDATA"] = start.Environment["LOCALAPPDATA"] = Path.Combine(_dir, "home");
            return Process.Start(start)!;
        }

        private FileStream HoldDirectory() =>
            new(Path.Combine(_dir, "pki.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

        [Trait("Category", "WindowsOnly")]
        [Fact]
        public async Task Certificates_issued_by_processes_at_the_same_time_are_all_in_the_ledger_and_can_be_revoked()
        {
            await using var server = new LocalPkiServer(_dir);
            server.Start();
            using var stop = new CancellationTokenSource();
            using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = Limit };
            // `pki serve` reads the files all the while.
            var downloads = Task.Run(async () =>
            {
                var answers = new List<HttpStatusCode>();
                while (!stop.IsCancellationRequested)
                    foreach (string path in new[] { "/health", "/crl.der" })
                        answers.Add((await http.GetAsync(server.BaseUrl + path)).StatusCode);
                return answers;
            });

            var issuing = Enumerable.Range(0, 8).Select(i => StartCertapi("pki", "issue", "--dir", _dir, "--cn", $"svc{i}", "--json")).ToList();
            var serials = new List<string>();
            foreach (var p in issuing)
                using (p)
                {
                    var err = p.StandardError.ReadToEndAsync();
                    string json = await p.StandardOutput.ReadToEndAsync();
                    await p.WaitForExitAsync().WaitAsync(Limit);
                    Assert.True(p.ExitCode == 0, await err);
                    serials.Add(JsonNode.Parse(json)!["serialHex"]!.GetValue<string>());
                }
            stop.Cancel();

            Assert.All(await downloads, status => Assert.Equal(HttpStatusCode.OK, status));
            Assert.Equal(serials.Order(), LocalPki.LoadLedger(_dir).Issued.Select(c => c.SerialHex).Order());
            await Task.WhenAll(serials.Select(s => Task.Run(() => LocalPki.Revoke(_dir, s))));
            Assert.All(LocalPki.LoadLedger(_dir).Issued, c => Assert.True(c.Revoked));
            Assert.False(File.Exists(Path.Combine(_dir, "pki.lock")));
        }

        [Fact]
        public async Task Issuing_waits_for_the_process_that_is_changing_the_directory_and_keeps_its_change()
        {
            Task<PkiCertRecord> issue;
            using (HoldDirectory())
            {
                issue = Task.Run(() => LocalPki.Issue(_dir, "second"));
                await Task.WhenAny(issue, Task.Delay(700));
                Assert.False(issue.IsCompleted, "the certificate was issued while another process held the directory");
                var ledger = LocalPki.LoadLedger(_dir);
                ledger.Issued.Add(new PkiCertRecord { SerialHex = "0A", CommonName = "first" });
                File.WriteAllText(Path.Combine(_dir, "pki.json"), LocalPki.SerializeJson(ledger));
            }
            await issue.WaitAsync(Limit);
            Assert.Equal(new[] { "first", "second" }, LocalPki.LoadLedger(_dir).Issued.Select(c => c.CommonName));
        }

        [Fact]
        public void A_directory_that_stays_in_use_is_reported_by_name_and_nothing_is_changed()
        {
            LocalPki.LockWait = TimeSpan.FromMilliseconds(200);
            var stderr = new StringWriter();
            using (HoldDirectory())
                Assert.NotEqual(ExitCodes.Ok, CliApp.Run(["pki", "issue", "--dir", _dir, "--cn", "late"], new StringWriter(), stderr, Stream.Null));
            Assert.Contains(_dir, stderr.ToString());
            Assert.Contains("in use by another certapi process", stderr.ToString());
            Assert.Empty(LocalPki.LoadLedger(_dir).Issued);
            Assert.False(Directory.Exists(Path.Combine(_dir, "issued")));
        }

        [Fact]
        public void A_lock_file_that_nobody_holds_open_stops_nobody()
        {
            File.WriteAllText(Path.Combine(_dir, "pki.lock"), "");
            LocalPki.Issue(_dir, "after-a-crash");
            Assert.Single(LocalPki.LoadLedger(_dir).Issued);
        }

        [Fact]
        public void A_certificate_that_cannot_be_entered_in_the_ledger_is_not_left_behind()
        {
            if (!OperatingSystem.IsWindows()) return;   // an open file can be replaced elsewhere
            using (new FileStream(Path.Combine(_dir, "pki.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
                Assert.ThrowsAny<Exception>(() => LocalPki.Issue(_dir, "unlisted"));
            Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "issued")));
            Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
        }

        [Fact]
        public async Task A_program_reading_the_ledger_for_a_moment_does_not_fail_the_issue()
        {
            Task<PkiCertRecord> issue;
            using (new FileStream(Path.Combine(_dir, "pki.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                issue = Task.Run(() => LocalPki.Issue(_dir, "patient"));
                await Task.WhenAny(issue, Task.Delay(700));
            }
            await issue.WaitAsync(Limit);
            Assert.Single(LocalPki.LoadLedger(_dir).Issued);
        }

        [Fact]
        public async Task Proxies_started_together_on_an_empty_directory_share_one_authority()
        {
            string dir = Path.Combine(_dir, "shared");
            await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => LocalPki.EnsureInitialized(dir, "Root", "Issuing"))));
            using var issuing = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "intermediate.pem"));
            Assert.Equal(issuing.Thumbprint, LocalPki.LoadLedger(dir).IntermediateThumbprint);
        }
    }

    // ---------------------------------------------------------------- mitm

    public sealed class Mitm
    {
        /// <summary>A server that hands each connection, with the request head already read, to the test.</summary>
        private sealed class Upstream : IAsyncDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly CancellationTokenSource _stop = new();
            private readonly Task _loop;
            public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
            public string LastHead = "";
            public Exception? Failure;

            public Upstream(Func<Stream, string, CancellationToken, Task> answer, X509Certificate2? tls = null)
            {
                _listener.Start();
                _loop = Task.Run(async () =>
                {
                    while (!_stop.IsCancellationRequested)
                    {
                        TcpClient tcp;
                        try { tcp = await _listener.AcceptTcpClientAsync(_stop.Token); } catch { return; }
                        _ = Task.Run(async () =>
                        {
                            using (tcp)
                                try
                                {
                                    tcp.NoDelay = true;
                                    Stream s = tcp.GetStream();
                                    if (tls is not null)
                                    {
                                        var ssl = new SslStream(s);
                                        await ssl.AuthenticateAsServerAsync(tls);
                                        s = ssl;
                                    }
                                    string head = await ReadHeadAsync(s, _stop.Token);
                                    LastHead = head;
                                    await answer(s, head, _stop.Token);
                                }
                                catch (Exception ex) { Failure = ex; }
                        });
                    }
                });
            }

            public async ValueTask DisposeAsync() { _stop.Cancel(); _listener.Stop(); await _loop; }
        }

        private static async Task<string> ReadHeadAsync(Stream s, CancellationToken ct)
        {
            var head = new List<byte>();
            byte[] one = new byte[1];
            while (head.Count < 4 || !head.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray()))
            {
                if (await s.ReadAsync(one, ct) == 0) break;
                head.Add(one[0]);
            }
            return Encoding.ASCII.GetString(head.ToArray());
        }

        private static ValueTask Send(Stream s, string text, CancellationToken ct) => s.WriteAsync(Encoding.UTF8.GetBytes(text), ct);

        private static HttpClient Through(MitmProxy proxy, TimeSpan? limit = null) => new(new SocketsHttpHandler
        {
            Proxy = new WebProxy(proxy.ProxyUrl),
            UseProxy = true,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
        }) { Timeout = limit ?? Limit };

        private static MitmProxy Start(MitmOptions? options, out Task<MitmExchange> recorded, TimeSpan? limit = null)
        {
            var done = new TaskCompletionSource<MitmExchange>(TaskCreationOptions.RunContinuationsAsynchronously);
            var proxy = new MitmProxy(options, e => done.TrySetResult(e));
            proxy.Start();
            recorded = done.Task.WaitAsync(limit ?? Limit);
            return proxy;
        }

        private static JsonElement ContentOf(MitmProxy proxy) =>
            JsonDocument.Parse(proxy.ExportHarJson()).RootElement.GetProperty("log").GetProperty("entries")[0].GetProperty("response").GetProperty("content");

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task An_event_stream_reaches_the_client_as_it_arrives_however_long_it_is_silent(bool chunked)
        {
            var firstArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string Event(string text) => chunked ? $"{text.Length:x}\r\n{text}\r\n" : text;
            await using var upstream = new Upstream(async (s, _, ct) =>
            {
                await Send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" + (chunked ? "Transfer-Encoding: chunked\r\n\r\n" : "\r\n"), ct);
                await Send(s, Event("data: one\n\n"), ct);
                await firstArrived.Task.WaitAsync(ct);
                await Task.Delay(600, ct);   // longer than the proxy waits for a client's request
                await Send(s, Event("data: two\n\n") + (chunked ? "0\r\n\r\n" : ""), ct);
            });
            await using var proxy = Start(new MitmOptions(IdleReadTimeout: TimeSpan.FromMilliseconds(200)), out var recorded);
            using var http = Through(proxy);

            using var response = await http.GetAsync($"http://127.0.0.1:{upstream.Port}/events", HttpCompletionOption.ResponseHeadersRead);
            using var events = new StreamReader(await response.Content.ReadAsStreamAsync());
            Assert.Equal("data: one", await events.ReadLineAsync().WaitAsync(Limit));
            firstArrived.SetResult();
            Assert.Equal("\ndata: two\n\n", await events.ReadToEndAsync().WaitAsync(Limit));

            var exchange = await recorded;
            Assert.Equal("data: one\n\ndata: two\n\n", exchange.ResponseBodyPreview);
            Assert.False(ContentOf(proxy).TryGetProperty("comment", out _));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task A_download_larger_than_the_recording_limit_arrives_whole_and_the_recording_says_it_is_cut(bool chunked)
        {
            const int Pieces = 33;
            byte[] piece = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("0123456789abcdef", 65536)));
            await using var upstream = new Upstream(async (s, _, ct) =>
            {
                await Send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
                    (chunked ? "Transfer-Encoding: chunked\r\n\r\n" : $"Content-Length: {(long)Pieces * piece.Length}\r\n\r\n"), ct);
                for (int i = 0; i < Pieces; i++)
                {
                    if (chunked) await Send(s, $"{piece.Length:X};note=1\r\n", ct);
                    await s.WriteAsync(piece, ct);
                    if (chunked) await Send(s, "\r\n", ct);
                }
                if (chunked) await Send(s, "0\r\n\r\n", ct);
            });
            await using var proxy = Start(new MitmOptions(MaxBodyCaptureBytes: 1000), out var recorded);
            using var http = Through(proxy);

            using var response = await http.GetAsync($"http://127.0.0.1:{upstream.Port}/big", HttpCompletionOption.ResponseHeadersRead);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(chunked ? null : (long)Pieces * piece.Length, response.Content.Headers.ContentLength);
            using var whole = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (int i = 0; i < Pieces; i++) whole.AppendData(piece);
            Assert.Equal(whole.GetHashAndReset(), await SHA256.HashDataAsync(await response.Content.ReadAsStreamAsync()));

            Assert.Equal((long)Pieces * piece.Length, (await recorded).ResponseBytes);
            var content = ContentOf(proxy);
            Assert.Equal((long)Pieces * piece.Length, content.GetProperty("size").GetInt64());
            Assert.Equal(1000, content.GetProperty("text").GetString()!.Length);
            Assert.Contains("is cut", content.GetProperty("comment").GetString());
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task An_upload_larger_than_the_proxy_holds_arrives_whole(bool chunked)
        {
            byte[] body = new byte[33 * 1024 * 1024 + 7];
            Random.Shared.NextBytes(body);
            byte[] expected = SHA256.HashData(body);
            // The size is what matters here, not how long a busy machine takes over it.
            var limit = TimeSpan.FromMinutes(2);
            using var listener = new HttpListener();
            int port = Cli.ServeFixture.FreePort();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            listener.Start();
            var served = Task.Run(async () =>
            {
                var ctx = await listener.GetContextAsync().WaitAsync(limit);
                // In large pieces: each read of an HttpListener is a call to the system.
                using var upload = new BufferedStream(ctx.Request.InputStream, 1024 * 1024);
                byte[] hash = await SHA256.HashDataAsync(upload);
                await ctx.Response.OutputStream.WriteAsync(hash);
                ctx.Response.Close();
            });
            await using var proxy = Start(null, out var recorded, limit);
            using var http = Through(proxy, limit);

            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{port}/upload") { Content = new ByteArrayContent(body) };
            request.Headers.TransferEncodingChunked = chunked;
            using var response = await http.SendAsync(request);
            Assert.Equal(expected, await response.Content.ReadAsByteArrayAsync());
            await served;
            Assert.Equal(body.Length, (await recorded).RequestBytes);
        }

        /// <summary>Completes a WebSocket handshake, sends a first message with it, and echoes the rest.</summary>
        private static async Task EchoAsync(Stream s, string head, CancellationToken ct)
        {
            string key = head.Split("\r\n").First(l => l.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase)).Split(':', 2)[1].Trim();
            string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            byte[] answer = Encoding.ASCII.GetBytes($"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
            await s.WriteAsync((byte[])[.. answer, 0x81, 0x05, .. "hello"u8], ct);
            using var socket = WebSocket.CreateFromStream(s, isServer: true, subProtocol: null, Timeout.InfiniteTimeSpan);
            byte[] buffer = new byte[1024];
            while (true)
            {
                var got = await socket.ReceiveAsync(buffer, ct);
                if (got.MessageType == WebSocketMessageType.Close) { await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", ct); return; }
                await socket.SendAsync(buffer.AsMemory(0, got.Count), got.MessageType, got.EndOfMessage, ct);
            }
        }

        private static async Task<string> ReceiveTextAsync(WebSocket socket)
        {
            byte[] buffer = new byte[1024];
            var got = await socket.ReceiveAsync(buffer, CancellationToken.None).WaitAsync(Limit);
            return Encoding.UTF8.GetString(buffer, 0, got.Count);
        }

        /// <summary>.NET, like a browser, opens a tunnel for both ws:// and wss://.</summary>
        [Theory]
        [InlineData("ws")]
        [InlineData("wss")]
        public async Task A_WebSocket_passes_both_ways_until_one_side_closes_and_its_handshake_is_recorded(string scheme)
        {
            using var tls = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("localhost", ["localhost"], [IPAddress.Loopback]);
            await using var upstream = new Upstream(EchoAsync, scheme == "wss" ? tls : null);
            await using var proxy = Start(new MitmOptions(IgnoreUpstreamCertificateErrors: true, IdleReadTimeout: TimeSpan.FromMilliseconds(300)), out var recorded);
            using var socket = new ClientWebSocket();
            socket.Options.Proxy = new WebProxy(proxy.ProxyUrl);
            socket.Options.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            await socket.ConnectAsync(new Uri($"{scheme}://127.0.0.1:{upstream.Port}/chat"), CancellationToken.None).WaitAsync(Limit);

            Assert.Equal("hello", await ReceiveTextAsync(socket));
            await Task.Delay(500);   // a quiet connection stays open
            for (int i = 0; i < 3; i++)
            {
                await socket.SendAsync(Encoding.UTF8.GetBytes("message " + i), WebSocketMessageType.Text, true, CancellationToken.None);
                Assert.Equal("message " + i, await ReceiveTextAsync(socket));
            }
            await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "done", CancellationToken.None).WaitAsync(Limit);
            Assert.Equal("bye", socket.CloseStatusDescription);

            var exchange = await recorded;
            Assert.Equal(101, exchange.StatusCode);
            Assert.Equal($"{(scheme == "ws" ? "http" : "https")}://127.0.0.1:{upstream.Port}/chat", exchange.Url);
            Assert.Contains("not recorded", ContentOf(proxy).GetProperty("comment").GetString());
        }

        [Fact]
        public async Task A_WebSocket_asked_for_without_a_tunnel_passes_and_the_server_hears_when_the_client_leaves()
        {
            var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var upstream = new Upstream(async (s, _, ct) =>
            {
                await Send(s, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", ct);
                byte[] b = new byte[100];
                int n;
                while ((n = await s.ReadAsync(b, ct)) > 0) await Send(s, "echo " + Encoding.ASCII.GetString(b, 0, n), ct);
                ended.SetResult();
            });
            await using var proxy = Start(null, out _);
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(IPAddress.Loopback, proxy.Port);
                var s = tcp.GetStream();
                await Send(s, $"GET http://127.0.0.1:{upstream.Port}/ws HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", default);
                string head = await ReadHeadAsync(s, default).WaitAsync(Limit);
                Assert.StartsWith("HTTP/1.1 101", head);
                Assert.Contains("\r\nConnection: Upgrade\r\n", head);
                Assert.Contains("\r\nConnection: Upgrade\r\n", upstream.LastHead);
                await Send(s, "ping", default);
                byte[] b = new byte[100];
                Assert.Equal("echo ping", Encoding.ASCII.GetString(b, 0, await s.ReadAsync(b).AsTask().WaitAsync(Limit)));
            }
            await ended.Task.WaitAsync(Limit);
        }

        [Fact]
        public async Task An_upgrade_to_HTTP_2_is_not_passed_on_so_the_exchange_is_recorded()
        {
            await using var upstream = new Upstream((s, _, ct) => Send(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", ct).AsTask());
            await using var proxy = Start(null, out var recorded);
            using var http = Through(proxy);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{upstream.Port}/");
            request.Headers.Connection.Add("Upgrade");
            request.Headers.Upgrade.Add(new ProductHeaderValue("h2c"));
            Assert.Equal("ok", await (await http.SendAsync(request)).Content.ReadAsStringAsync());
            Assert.Contains("\r\nConnection: close\r\n", upstream.LastHead);
            Assert.Equal(200, (await recorded).StatusCode);
        }

        [Fact]
        public async Task A_stream_that_is_still_open_is_in_the_export_without_its_credentials()
        {
            await using var upstream = new Upstream(async (s, _, ct) =>
            {
                await Send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n" +
                    "data: Accept: */*\n\ndata: {\"access_token\":\"SECRET_ONE\",\"n\":1}\n\ndata: {\"n\":2,\"access_token\":\"SECRET_TW", ct);
                await Task.Delay(Timeout.Infinite, ct);
            });
            await using var proxy = Start(null, out var recorded);
            using var http = Through(proxy);
            using (var response = await http.GetAsync($"http://127.0.0.1:{upstream.Port}/events", HttpCompletionOption.ResponseHeadersRead))
            {
                var body = await response.Content.ReadAsStreamAsync();
                byte[] b = new byte[4096];
                string seen = "";
                while (!seen.EndsWith("SECRET_TW")) seen += Encoding.UTF8.GetString(b, 0, await body.ReadAsync(b).AsTask().WaitAsync(Limit));

                var content = ContentOf(proxy);
                Assert.Equal(1, proxy.InterceptedCount);
                Assert.Contains("still arriving", content.GetProperty("comment").GetString());
                string text = content.GetProperty("text").GetString()!;
                Assert.Contains("\"n\":1", text);
                Assert.Contains("\"n\":2", text);
                Assert.DoesNotContain("SECRET", text);
                Assert.Empty(proxy.GetCapturedExchanges());
            }
            await proxy.DisposeAsync();
            Assert.Contains("before the response was complete", (await recorded).BodyNote);
            Assert.Single(proxy.GetCapturedExchanges());
        }

        [Theory]
        [InlineData("Content-Length: 100\r\n\r\nonly this")]
        [InlineData("Transfer-Encoding: chunked\r\n\r\n9\r\nonly this\r\n")]
        public async Task A_response_that_breaks_off_is_broken_for_the_client_too_and_the_recording_says_so(string rest)
        {
            await using var upstream = new Upstream((s, _, ct) => Send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + rest, ct).AsTask());
            await using var proxy = Start(null, out var recorded);
            using var http = Through(proxy);
            await Assert.ThrowsAsync<HttpRequestException>(() => http.GetStringAsync($"http://127.0.0.1:{upstream.Port}/"));
            Assert.Equal("only this", (await recorded).ResponseBodyPreview);
            Assert.Contains("before the response was complete; 9 bytes", ContentOf(proxy).GetProperty("comment").GetString());
        }

        [Fact]
        public async Task A_compressed_stream_that_breaks_off_is_recorded_as_far_as_it_can_be_read()
        {
            using var packed = new MemoryStream();
            await using var upstream = new Upstream(async (s, _, ct) =>
            {
                using (var gz = new GZipStream(packed, CompressionLevel.Fastest, leaveOpen: true))
                {
                    gz.Write("first part "u8);
                    gz.Flush();
                    byte[] start = packed.ToArray();
                    await Send(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 5000\r\n\r\n", ct);
                    await s.WriteAsync(start, ct);
                }
            });
            await using var proxy = Start(null, out var recorded);
            using var http = Through(proxy);
            await Assert.ThrowsAsync<HttpRequestException>(() => http.GetStringAsync($"http://127.0.0.1:{upstream.Port}/"));
            Assert.Equal("first part ", (await recorded).ResponseBodyPreview);
        }

        [Fact]
        public async Task An_HTTP_1_0_client_gets_a_response_without_chunks()
        {
            await using var upstream = new Upstream((s, _, ct) => Send(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", ct).AsTask());
            await using var proxy = Start(null, out _);
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, proxy.Port);
            await Send(tcp.GetStream(), $"GET http://127.0.0.1:{upstream.Port}/ HTTP/1.0\r\n\r\n", default);
            string all = await new StreamReader(tcp.GetStream()).ReadToEndAsync().WaitAsync(Limit);
            Assert.EndsWith("\r\n\r\nok", all);
            Assert.DoesNotContain("chunked", all);
        }

        [Fact]
        public async Task A_tunnel_that_is_not_intercepted_delivers_an_answer_sent_after_the_client_has_finished()
        {
            await using var upstream = new Upstream(async (s, _, ct) =>
            {
                byte[] b = new byte[100];
                while (await s.ReadAsync(b, ct) > 0) { }
                await Task.Delay(300, ct);
                await Send(s, "the answer", ct);
            });
            await using var proxy = Start(new MitmOptions(InterceptHostPatterns: ["*.example.test"]), out _);
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, proxy.Port);
            var stream = tcp.GetStream();
            await Send(stream, $"CONNECT 127.0.0.1:{upstream.Port} HTTP/1.1\r\n\r\n", default);
            Assert.StartsWith("HTTP/1.1 200", await ReadHeadAsync(stream, default).WaitAsync(Limit));
            await Send(stream, "question\r\n\r\n", default);
            tcp.Client.Shutdown(SocketShutdown.Send);
            Assert.Equal("the answer", await new StreamReader(stream).ReadToEndAsync().WaitAsync(Limit));
        }
    }

    // ---------------------------------------------------------------- mcp --http

    public sealed class McpHttp : IAsyncDisposable
    {
        private const string Token = "side-by-side-token";
        private readonly McpHttpServer _http;
        private readonly HttpClient _client;
        private readonly SemaphoreSlim _entered = new(0);
        private readonly ManualResetEventSlim _release = new();
        private readonly TaskCompletionSource<string> _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _running, _most, _served;

        public McpHttp()
        {
            var schema = JsonNode.Parse("""{"type":"object"}""")!;
            // Runs until it is released or cancelled.
            var slow = new ToolDef("slow", "slow", schema, _ =>
            {
                int now = Interlocked.Increment(ref _running);
                Interlocked.Increment(ref _served);
                _most = Math.Max(_most, now);
                _entered.Release();
                try
                {
                    _release.Wait(Limit, McpServer.CurrentCallCancellation!.Value);
                    _ended.TrySetResult("finished");
                    return new ToolResult("""{"slow":"done"}""", false);
                }
                catch (OperationCanceledException) { _ended.TrySetResult("cancelled"); throw; }
                finally { Interlocked.Decrement(ref _running); }
            });
            var quick = new ToolDef("quick", "quick", schema, _ => new ToolResult("""{"quick":"done"}""", false));
            _http = new McpHttpServer(new McpServer([slow, quick], "test"), 0, Token);
            _http.Start();
            _client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{_http.Port}"), Timeout = Limit };
        }

        public async ValueTask DisposeAsync()
        {
            _release.Set();
            _client.Dispose();
            await _http.DisposeAsync();
        }

        private async Task<(HttpStatusCode Status, string Body)> Post(string json, string program = "one", CancellationToken ct = default)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp") { Content = new StringContent(json, Encoding.UTF8, "application/json") };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue(program, "1.0"));
            using var response = await _client.SendAsync(request, ct);
            return (response.StatusCode, await response.Content.ReadAsStringAsync(ct));
        }

        private Task<(HttpStatusCode Status, string Body)> Call(int id, string tool = "slow", string program = "one", CancellationToken ct = default) =>
            Post($$$"""{"jsonrpc":"2.0","id":{{{id}}},"method":"tools/call","params":{"name":"{{{tool}}}"}}""", program, ct);

        private Task<(HttpStatusCode Status, string Body)> Cancel(int id, string program = "one") =>
            Post($$$"""{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":{{{id}}}}}""", program);

        private async Task Entered() => Assert.True(await _entered.WaitAsync(Limit));

        [Fact]
        public async Task Ping_and_listings_are_answered_while_a_tool_runs()
        {
            var slow = Call(1);
            await Entered();
            foreach (string method in new[] { "ping", "tools/list", "initialize" })
            {
                var (status, body) = await Post($$"""{"jsonrpc":"2.0","id":7,"method":"{{method}}"}""", "two").WaitAsync(TimeSpan.FromSeconds(10));
                Assert.Equal(HttpStatusCode.OK, status);
                Assert.Contains("\"result\"", body);
            }
            Assert.False(slow.IsCompleted);
            _release.Set();
            Assert.Contains("done", (await slow).Body);
        }

        [Fact]
        public async Task Cancelling_a_running_call_ends_it_and_lets_the_next_one_run()
        {
            var slow = Call(1);
            await Entered();
            var next = Call(2, "quick", "two");
            Assert.Equal(HttpStatusCode.Accepted, (await Cancel(1).WaitAsync(TimeSpan.FromSeconds(10))).Status);
            Assert.Equal("cancelled", await _ended.Task.WaitAsync(Limit));
            var (status, body) = await slow;
            Assert.Equal(HttpStatusCode.OK, status);
            Assert.Contains("cancelled while it was running", JsonNode.Parse(body)!["error"]!["message"]!.GetValue<string>());
            Assert.Equal(1, JsonNode.Parse(body)!["id"]!.GetValue<int>());
            Assert.Contains("quick", (await next).Body);
        }

        [Fact]
        public async Task A_call_that_is_cancelled_while_it_waits_never_runs()
        {
            var running = Call(1);
            await Entered();
            var waiting = Call(2);
            // The answer to a later message on another connection does not prove the call is in line.
            for (int i = 0; i < 100 && !waiting.IsCompleted; i++)
            {
                await Cancel(2);
                await Task.WhenAny(waiting, Task.Delay(50));
            }
            Assert.Contains("cancelled before it started", (await waiting).Body);
            _release.Set();
            Assert.Contains("done", (await running).Body);
            Assert.Equal(1, _served);
        }

        [Fact]
        public async Task A_client_that_disconnects_ends_its_own_call()
        {
            using var leaving = new CancellationTokenSource();
            var slow = Call(1, ct: leaving.Token);
            await Entered();
            leaving.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slow);
            Assert.Equal("cancelled", await _ended.Task.WaitAsync(Limit));
            Assert.Contains("quick", (await Call(2, "quick", "two")).Body);
        }

        [Fact]
        public async Task Another_program_s_request_with_the_same_id_is_left_alone()
        {
            var slow = Call(1, program: "one");
            await Entered();
            Assert.Equal(HttpStatusCode.Accepted, (await Cancel(1, "two").WaitAsync(TimeSpan.FromSeconds(10))).Status);
            _release.Set();
            Assert.Contains("done", (await slow).Body);
            Assert.Equal("finished", await _ended.Task);
        }

        [Fact]
        public async Task Tool_calls_still_take_turns()
        {
            var calls = Enumerable.Range(1, 5).Select(i => Call(i)).ToList();
            await Entered();
            await Task.Delay(200);
            _release.Set();
            Assert.All(await Task.WhenAll(calls), r => Assert.Contains("done", r.Body));
            Assert.Equal((1, 5), (_most, _served));
        }
    }
}
