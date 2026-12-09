using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseEightTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p8-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var stream = tcp.GetStream();
        byte[] bytes = Encoding.ASCII.GetBytes(rawRequest);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = await stream.ReadAsync(buf)) > 0)
            ms.Write(buf, 0, n);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static async Task<(HttpClient Client, string CsrfToken)> AuthenticateAsync(LocalUiServer server)
    {
        var cookies = new CookieContainer();
        var handler = new HttpClientHandler
        {
            CookieContainer = cookies,
            UseCookies = true,
            UseProxy = false
        };
        var http = new HttpClient(handler) { BaseAddress = new Uri(server.BaseUrl) };

        using var authResp = await http.PostAsync("/api/auth/session",
            new StringContent(JsonSerializer.Serialize(new { token = server.BootstrapToken }), Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);
        using var doc = JsonDocument.Parse(await authResp.Content.ReadAsStringAsync());
        string csrf = doc.RootElement.GetProperty("csrfToken").GetString()!;
        Assert.False(string.IsNullOrWhiteSpace(csrf));
        return (http, csrf);
    }

    [Fact]
    public async Task LocalUiServer_blocks_dns_rebinding_cross_origin_cors_preflight_malformed_http_and_token_reuse()
    {
        string dir = NewTempDir();
        try
        {
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                ListCertificates = _ => Array.Empty<CertificateInfo>(),
                BaseDirectory = dir
            });

            // 1. DNS rebinding: evil Host header -> 403
            string badHost = await SendRawHttpAsync(server.Port,
                "GET / HTTP/1.1\r\nHost: attacker.evil.example\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", badHost);

            // 2. Cross-origin Origin header -> 403, zero CORS headers
            string badOrigin = await SendRawHttpAsync(server.Port,
                $"POST /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", badOrigin);
            Assert.DoesNotContain("Access-Control-Allow-", badOrigin, StringComparison.OrdinalIgnoreCase);

            // 3. OPTIONS preflight -> 403, zero CORS/PNA headers
            string preflight = await SendRawHttpAsync(server.Port,
                $"OPTIONS /api/send HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Private-Network: true\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", preflight);
            Assert.DoesNotContain("Access-Control-Allow-", preflight, StringComparison.OrdinalIgnoreCase);

            // 4. Cross-site & same-site (cross-port) Sec-Fetch-Site on /api/* -> 403
            string crossSite = await SendRawHttpAsync(server.Port,
                $"GET /api/certs HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", crossSite);
            string sameSite = await SendRawHttpAsync(server.Port,
                $"GET /api/certs HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nSec-Fetch-Site: same-site\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", sameSite);

            // 5. Malformed percent-encoding in query, Transfer-Encoding, bare LF, missing colon, oversized body/headers
            string badQuery = await SendRawHttpAsync(server.Port,
                $"GET /api/pki/list?dir=%ZZ HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 400 Bad Request", badQuery);

            string badTe = await SendRawHttpAsync(server.Port,
                $"POST /api/send HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 400 Bad Request", badTe);

            string bareLf = await SendRawHttpAsync(server.Port,
                $"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nX-Pad: a\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 400 Bad Request", bareLf);

            string badHeader = await SendRawHttpAsync(server.Port,
                $"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nNotAHeader\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 400 Bad Request", badHeader);

            string tooLargeBody = await SendRawHttpAsync(server.Port,
                $"POST /api/send HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 413 Payload Too Large", tooLargeBody);

            string hugeHeader = "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + server.Port + "\r\nX-Big: " + new string('A', 35000) + "\r\n\r\n";
            string tooLargeHdr = await SendRawHttpAsync(server.Port, hugeHeader);
            Assert.StartsWith("HTTP/1.1 431 Request Header Fields Too Large", tooLargeHdr);

            // 6. Unauthenticated /api/certs -> 401
            string unauth = await SendRawHttpAsync(server.Port,
                $"GET /api/certs HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 401 Unauthorized", unauth);

            // 7. Wrong bootstrap token -> 401
            string wrongTokBody = "{\"token\":\"wrong-token\"}";
            string wrongTok = await SendRawHttpAsync(server.Port,
                $"POST /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nContent-Length: {wrongTokBody.Length}\r\nConnection: close\r\n\r\n{wrongTokBody}");
            Assert.StartsWith("HTTP/1.1 401 Unauthorized", wrongTok);

            // 8. Port-scoped cookie without X-Certapi-Token -> 403; stale cookie before valid cookie still works
            string missingCsrf = await SendRawHttpAsync(server.Port,
                $"GET /api/certs HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nCookie: {server.SessionCookieName}={server.SessionCookieValue}\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", missingCsrf);

            string multiCookieOk = await SendRawHttpAsync(server.Port,
                $"GET /api/certs HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nCookie: {server.SessionCookieName}=stale; {server.SessionCookieName}={server.SessionCookieValue}\r\nX-Certapi-Token: {server.CsrfTokenValue}\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200 OK", multiCookieOk);

            // 9. One-time bootstrap token: first exchange succeeds, second exchange returns 401
            var (http, _) = await AuthenticateAsync(server);
            using (http)
            {
                using var replayResp = await http.PostAsync("/api/auth/session",
                    new StringContent(JsonSerializer.Serialize(new { token = server.BootstrapToken }), Encoding.UTF8, "application/json"));
                Assert.Equal(HttpStatusCode.Unauthorized, replayResp.StatusCode);
            }

            // 10. Strict security headers on index HTML
            string home = await SendRawHttpAsync(server.Port,
                $"GET / HTTP/1.1\r\nHost: 127.0.0.1:{server.Port}\r\nConnection: close\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200 OK", home);
            Assert.Contains("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'", home);
            Assert.Contains("X-Frame-Options: DENY", home);
            Assert.Contains("X-Content-Type-Options: nosniff", home);
            Assert.Contains("Referrer-Policy: no-referrer", home);
            Assert.Contains("Cache-Control: no-store", home);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LocalUiServer_serves_all_embedded_cyclorama_dawn_assets()
    {
        string dir = NewTempDir();
        try
        {
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                ListCertificates = _ => Array.Empty<CertificateInfo>(),
                BaseDirectory = dir
            });

            using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(server.BaseUrl)
            };

            string[] paths =
            {
                "/", "/app.css", "/app.js", "/rfs.css", "/rfs-components.css",
                "/rfs-icons.svg", "/icon.svg",
                "/fonts/albert-sans-latin.woff2",
                "/fonts/albert-sans-latin-ext.woff2",
                "/fonts/azeret-mono-latin.woff2",
                "/fonts/azeret-mono-latin-ext.woff2",
                "/fonts/big-shoulders-stencil-latin.woff2",
                "/fonts/big-shoulders-stencil-latin-ext.woff2"
            };

            foreach (var p in paths)
            {
                using var resp = await http.GetAsync(p);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                byte[] bytes = await resp.Content.ReadAsByteArrayAsync();
                Assert.True(bytes.Length > 100, $"Expected non-empty embedded asset at {p}");
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LocalUiServer_api_certs_send_workspace_redaction_doctor_audit_bench_and_pki_work_end_to_end()
    {
        string dir = NewTempDir();
        string wsPath = Path.Combine(dir, "state.json");
        using var rsa = RSA.Create(2048);
        var certReq = new CertificateRequest("CN=UI Test Client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var testCert = certReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        try
        {
            // Pre-populate workspace with sensitive DPAPI-protected values to verify /api/workspace masks them all
            var seed = new AppState();
            seed.Environments.Add(new ApiEnvironment
            {
                Name = "Prod",
                Variables = { new Variable { Key = "API_SECRET", Value = "TOP_SECRET_ENV_VALUE_999", Secret = true } }
            });
            seed.SessionTokens.Add(new SessionToken { Origin = "https://api.corp", Token = "TOP_SECRET_BEARER_888" });
            seed.History.Add(new HistoryEntry
            {
                Method = "GET",
                Url = "https://api.corp/items?api_key=SUPER_SECRET_QUERY_777&page=1",
                AuthType = "Bearer",
                AuthSecret = "TOP_SECRET_AUTH_666",
                StatusCode = 200
            });
            seed.SaveTo(wsPath);

            await using var mock = MockServer.Start(0, MockTlsMode.Http);
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => new[]
                {
                    new CertificateInfo
                    {
                        Subject = testCert.Subject,
                        Issuer = testCert.Issuer,
                        Thumbprint = testCert.Thumbprint,
                        NotBefore = testCert.NotBefore,
                        NotAfter = testCert.NotAfter,
                        HasClientAuthEku = true,
                        Certificate = X509CertificateLoader.LoadCertificate(testCert.RawData)
                    }
                },
                BaseDirectory = dir
            });

            // Verify ParseHttpVersion handles UI option "http11"
            Assert.Equal(HttpVersionMode.Http11, LocalUiServer.ParseHttpVersion("http11"));
            Assert.Equal(HttpVersionMode.Http2, LocalUiServer.ParseHttpVersion("http2"));
            Assert.Equal(HttpVersionMode.Http3, LocalUiServer.ParseHttpVersion("http3"));

            // Verify ValidatePkiDirectory rejects mixed-slash UNC and Windows dir but allows C:\WindowsBackup
            Assert.Throws<ArgumentException>(() => server.ValidatePkiDirectory(@"\/evil-server\share\pki"));
            Assert.Throws<ArgumentException>(() => server.ValidatePkiDirectory(@"/\evil-server/share/pki"));
            Assert.Throws<ArgumentException>(() => server.ValidatePkiDirectory(@"\??\UNC\evil-server\share"));
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(winDir))
            {
                Assert.Throws<ArgumentException>(() => server.ValidatePkiDirectory(winDir));
                string sibling = winDir.TrimEnd('\\', '/') + "Backup";
                Assert.Equal(Path.GetFullPath(sibling), server.ValidatePkiDirectory(sibling));
            }

            var (http, csrf) = await AuthenticateAsync(server);
            using (http)
            {
                http.DefaultRequestHeaders.Add("X-Certapi-Token", csrf);

                // GET /api/auth/session with active HttpOnly cookie works on reload
                using (var reload = await http.GetAsync("/api/auth/session"))
                    Assert.Equal(HttpStatusCode.OK, reload.StatusCode);

                // GET /api/certs returns injected cert cleanly
                using (var certsDoc = JsonDocument.Parse(await http.GetStringAsync("/api/certs")))
                {
                    var arr = certsDoc.RootElement.GetProperty("certificates");
                    Assert.Equal(1, arr.GetArrayLength());
                    Assert.Equal(testCert.Thumbprint, arr[0].GetProperty("thumbprint").GetString());
                }

                // GET /api/workspace must redact query secret & omit all DPAPI secrets
                string wsRaw = await http.GetStringAsync("/api/workspace");
                Assert.DoesNotContain("TOP_SECRET_ENV_VALUE_999", wsRaw);
                Assert.DoesNotContain("TOP_SECRET_BEARER_888", wsRaw);
                Assert.DoesNotContain("TOP_SECRET_AUTH_666", wsRaw);
                Assert.DoesNotContain("SUPER_SECRET_QUERY_777", wsRaw);
                Assert.Contains("api_key=REDACTED", wsRaw);

                // POST /api/send with UI value "http11" returns status 200 and clean httpVersion "1.1"
                using (var sendResp = await http.PostAsync("/api/send",
                    new StringContent(JsonSerializer.Serialize(new
                    {
                        method = "GET",
                        url = mock.BaseUrl.TrimEnd('/') + "/ok",
                        httpVersion = "http11",
                        noProxy = true
                    }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, sendResp.StatusCode);
                    using var doc = JsonDocument.Parse(await sendResp.Content.ReadAsStringAsync());
                    Assert.Equal(200, doc.RootElement.GetProperty("statusCode").GetInt32());
                    Assert.Equal("1.1", doc.RootElement.GetProperty("httpVersion").GetString());
                }

                // DELETE /api/workspace/history clears history cleanly
                using (var delResp = await http.DeleteAsync("/api/workspace/history"))
                    Assert.Equal(HttpStatusCode.OK, delResp.StatusCode);
                using (var wsAfter = JsonDocument.Parse(await http.GetStringAsync("/api/workspace")))
                    Assert.Equal(0, wsAfter.RootElement.GetProperty("history").GetArrayLength());

                // POST /api/doctor against local MockServer
                using (var docResp = await http.PostAsync("/api/doctor",
                    new StringContent(JsonSerializer.Serialize(new { url = mock.BaseUrl.TrimEnd('/') + "/ok" }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, docResp.StatusCode);
                    using var doc = JsonDocument.Parse(await docResp.Content.ReadAsStringAsync());
                    Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                }

                // POST /api/audit against local MockServer
                using (var audResp = await http.PostAsync("/api/audit",
                    new StringContent(JsonSerializer.Serialize(new { url = mock.BaseUrl.TrimEnd('/') + "/ok", probePq = false }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, audResp.StatusCode);
                    using var doc = JsonDocument.Parse(await audResp.Content.ReadAsStringAsync());
                    Assert.True(doc.RootElement.GetProperty("score").GetInt32() <= 100);
                    Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("grade").GetString()));
                }

                // POST /api/bench against local MockServer
                using (var benchResp = await http.PostAsync("/api/bench",
                    new StringContent(JsonSerializer.Serialize(new
                    {
                        url = mock.BaseUrl.TrimEnd('/') + "/ok",
                        count = 10,
                        concurrency = 2,
                        streams = 1,
                        rawEngine = true
                    }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, benchResp.StatusCode);
                    using var doc = JsonDocument.Parse(await benchResp.Content.ReadAsStringAsync());
                    Assert.Equal(10, doc.RootElement.GetProperty("sent").GetInt32());
                    Assert.Equal(10, doc.RootElement.GetProperty("succeeded").GetInt32());
                }

                // PKI lifecycle + UNC & mixed-slash rejection
                string pkiDir = Path.Combine(dir, "ui-pki");
                using (var badPki = await http.PostAsync("/api/pki/init",
                    new StringContent(JsonSerializer.Serialize(new { directory = @"\/evil-server\share\pki" }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.BadRequest, badPki.StatusCode);
                }
                using (var initResp = await http.PostAsync("/api/pki/init",
                    new StringContent(JsonSerializer.Serialize(new { directory = pkiDir }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, initResp.StatusCode);
                }
                using (var issueResp = await http.PostAsync("/api/pki/issue",
                    new StringContent(JsonSerializer.Serialize(new { directory = pkiDir, commonName = "ui.local", dnsSans = new[] { "ui.local" }, clientAuth = true }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, issueResp.StatusCode);
                }
                string serial;
                using (var listDoc = JsonDocument.Parse(await http.GetStringAsync($"/api/pki/list?dir={Uri.EscapeDataString(pkiDir)}")))
                {
                    var issued = listDoc.RootElement.GetProperty("issued");
                    Assert.Equal(1, issued.GetArrayLength());
                    serial = issued[0].GetProperty("serialHex").GetString()!;
                    Assert.False(issued[0].GetProperty("revoked").GetBoolean());
                }
                using (var revResp = await http.PostAsync("/api/pki/revoke",
                    new StringContent(JsonSerializer.Serialize(new { directory = pkiDir, serialHex = serial }), Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, revResp.StatusCode);
                }
                using (var listDoc2 = JsonDocument.Parse(await http.GetStringAsync($"/api/pki/list?dir={Uri.EscapeDataString(pkiDir)}")))
                {
                    Assert.True(listDoc2.RootElement.GetProperty("issued")[0].GetProperty("revoked").GetBoolean());
                }
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LocalUiServer_never_clobbers_unreadable_workspace_on_send_or_clear()
    {
        string dir = NewTempDir();
        string wsPath = Path.Combine(dir, "state.json");
        const string corruptSentinel = "{ INVALID JSON - DO NOT OVERWRITE MY WORKSPACE";
        File.WriteAllText(wsPath, corruptSentinel);
        try
        {
            await using var mock = MockServer.Start(0, MockTlsMode.Http);
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => Array.Empty<CertificateInfo>(),
                BaseDirectory = dir
            });

            var (http, csrf) = await AuthenticateAsync(server);
            using (http)
            {
                http.DefaultRequestHeaders.Add("X-Certapi-Token", csrf);

                // Send succeeds, but MUST NOT overwrite the corrupt workspace file
                using (var sendResp = await http.PostAsync("/api/send",
                    new StringContent(JsonSerializer.Serialize(new { method = "GET", url = mock.BaseUrl.TrimEnd('/') + "/ok", noProxy = true }),
                        Encoding.UTF8, "application/json")))
                {
                    Assert.Equal(HttpStatusCode.OK, sendResp.StatusCode);
                }
                Assert.Equal(corruptSentinel, File.ReadAllText(wsPath));

                // Clear history fails rather than overwriting the unreadable workspace file or clearing WAL
                var wal = WorkspaceWal.ForWorkspace(wsPath);
                Assert.True(File.Exists(wal.WalPath));
                using (var delResp = await http.DeleteAsync("/api/workspace/history"))
                {
                    Assert.False(delResp.IsSuccessStatusCode);
                }
                Assert.Equal(corruptSentinel, File.ReadAllText(wsPath));
                Assert.True(File.Exists(wal.WalPath));
                Assert.NotEmpty(wal.ReadRecentIndex(10));
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task AppState_RunWithStateLock_throws_on_timeout_and_SaveTo_concurrent_writers_stay_clean()
    {
        string dir = NewTempDir();
        string path = Path.Combine(dir, "concurrent-state.json");
        try
        {
            // Verify lock timeout throws TimeoutException instead of proceeding unlocked
            using var held = new ManualResetEventSlim(false);
            using var release = new ManualResetEventSlim(false);
            var holder = Task.Run(() =>
            {
                using var m = new Mutex(false, AppState.StateLockMutexName(path));
                m.WaitOne();
                try
                {
                    held.Set();
                    release.Wait(TimeSpan.FromSeconds(5));
                }
                finally { m.ReleaseMutex(); }
            });
            Assert.True(held.Wait(TimeSpan.FromSeconds(3)));
            Assert.Throws<TimeoutException>(() => AppState.RunWithStateLock(path, () => { }, TimeSpan.FromMilliseconds(50)));
            release.Set();
            await holder;

            // Verify concurrent saves produce valid JSON with zero leftover .tmp files
            var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
            {
                for (int j = 0; j < 5; j++)
                {
                    var state = new AppState { LastBaseUrl = $"https://node-{i}-{j}.local" };
                    state.SaveTo(path);
                }
            })).ToArray();

            await Task.WhenAll(tasks);

            var loaded = AppState.LoadFrom(path);
            Assert.StartsWith("https://node-", loaded.LastBaseUrl);
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void UiCommand_validates_flags_runs_and_supports_multicall()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int badPort = CliApp.Run(new[] { "ui", "--port", "70000" }, stdout, stderr);
        Assert.Equal(ExitCodes.Usage, badPort);

        int emptyWs = CliApp.Run(new[] { "ui", "--workspace", "" }, stdout, stderr);
        Assert.Equal(ExitCodes.Usage, emptyWs);

        int conflict = CliApp.Run(new[] { "ui", "--no-browser", "--webview" }, stdout, stderr);
        Assert.Equal(ExitCodes.Usage, conflict);

        string[] multi = CliApp.ResolveMultiCallArgs(@"C:\tools\certapi-ui.exe", new[] { "--no-browser" });
        Assert.Equal(new[] { "ui", "--no-browser" }, multi);

        string dir = NewTempDir();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
            var outW = new StringWriter();
            var errW = new StringWriter();
            var services = new CliServices
            {
                Cancel = cts.Token,
                LiveStatePath = Path.Combine(dir, "state.json"),
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            };
            int rc = CliApp.Run(new[] { "ui", "--port", "0", "--no-browser" }, outW, errW, services: services);
            Assert.Equal(ExitCodes.Ok, rc);
            string text = outW.ToString();
            Assert.Contains("[ok] certapi ui listening on http://127.0.0.1:", text);
            Assert.Contains("/#token=", text);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
