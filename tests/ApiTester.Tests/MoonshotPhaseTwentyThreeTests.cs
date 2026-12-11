using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

public sealed class MoonshotPhaseTwentyThreeTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p23-" + Guid.NewGuid().ToString("n")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static async Task<(HttpClient Client, string CsrfToken, string CookiePair)> AuthenticateAsync(LocalUiServer server)
    {
        var handler = new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false };
        var http = new HttpClient(handler) { BaseAddress = new Uri(server.BaseUrl) };
        using var bootReq = new HttpRequestMessage(HttpMethod.Post, "/api/auth/session")
        {
            Content = new StringContent(JsonSerializer.Serialize(new { token = server.BootstrapToken }), Encoding.UTF8, "application/json")
        };
        using var bootResp = await http.SendAsync(bootReq);
        Assert.Equal(HttpStatusCode.OK, bootResp.StatusCode);
        string setCookie = Assert.Single(bootResp.Headers.GetValues("Set-Cookie"));
        string cookiePair = setCookie.Split(';', 2)[0].Trim();
        using var doc = JsonDocument.Parse(await bootResp.Content.ReadAsStringAsync());
        string csrf = doc.RootElement.GetProperty("csrfToken").GetString()!;
        return (http, csrf, cookiePair);
    }

    private static HttpRequestMessage Authed(HttpMethod method, string path, string csrf, string cookie, object? body = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add("Cookie", cookie);
        req.Headers.Add("X-Certapi-Token", csrf);
        if (body is not null)
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        return req;
    }

    private sealed class SimpleLoopbackHttp : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private readonly Func<string, string, Dictionary<string, string>, string, (int Status, string ContentType, string Body)> _handler;

        public int Port { get; }
        public string BaseUrl => $"http://127.0.0.1:{Port}";

        public SimpleLoopbackHttp(Func<string, string, Dictionary<string, string>, string, (int Status, string ContentType, string Body)> handler)
        {
            _handler = handler;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(LoopAsync);
        }

        private async Task LoopAsync()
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
                            using var ms = new MemoryStream();
                            var buf = new byte[4096];
                            int hdrEnd = -1;
                            while (hdrEnd < 0)
                            {
                                int n = await s.ReadAsync(buf, _cts.Token);
                                if (n == 0) return;
                                ms.Write(buf, 0, n);
                                byte[] arr = ms.GetBuffer();
                                int len = (int)ms.Length;
                                for (int i = 0; i <= len - 4; i++)
                                {
                                    if (arr[i] == '\r' && arr[i + 1] == '\n' && arr[i + 2] == '\r' && arr[i + 3] == '\n')
                                    {
                                        hdrEnd = i;
                                        break;
                                    }
                                }
                            }
                            string hdrText = Encoding.ASCII.GetString(ms.GetBuffer(), 0, hdrEnd);
                            string[] lines = hdrText.Split("\r\n");
                            string[] reqLine = lines[0].Split(' ');
                            string method = reqLine[0];
                            string path = reqLine[1];
                            var hdrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                            for (int i = 1; i < lines.Length; i++)
                            {
                                int c = lines[i].IndexOf(':');
                                if (c > 0) hdrs[lines[i][..c].Trim()] = lines[i][(c + 1)..].Trim();
                            }
                            int cl = hdrs.TryGetValue("Content-Length", out var clv) && int.TryParse(clv, out int parsed) ? parsed : 0;
                            int bodyStart = hdrEnd + 4;
                            var bodyBytes = new byte[cl];
                            int already = Math.Min(cl, (int)ms.Length - bodyStart);
                            if (already > 0) Buffer.BlockCopy(ms.GetBuffer(), bodyStart, bodyBytes, 0, already);
                            int off = already;
                            while (off < cl)
                            {
                                int n = await s.ReadAsync(bodyBytes.AsMemory(off, cl - off), _cts.Token);
                                if (n == 0) break;
                                off += n;
                            }
                            string reqBody = Encoding.UTF8.GetString(bodyBytes, 0, off);
                            var (status, ct, respBody) = _handler(method, path, hdrs, reqBody);
                            byte[] outBytes = Encoding.UTF8.GetBytes(respBody);
                            string reason = status == 200 ? "OK" : status == 400 ? "Bad Request" : "Error";
                            string respHdr = $"HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {outBytes.Length}\r\nConnection: close\r\n\r\n";
                            await s.WriteAsync(Encoding.ASCII.GetBytes(respHdr), _cts.Token);
                            await s.WriteAsync(outBytes, _cts.Token);
                            await s.FlushAsync(_cts.Token);
                        }
                        catch { }
                    }
                });
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { await _loop; } catch { }
            _cts.Dispose();
        }
    }

    [Fact]
    public async Task WorkspaceWal_SearchIndex_and_Studio_history_endpoint_paginate_filter_and_redact()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "state.json");
            var wal = WorkspaceWal.ForWorkspace(wsPath);
            var prot = new UnavailableSecretProtector();
            var t0 = new DateTime(2026, 12, 11, 1, 0, 0, DateTimeKind.Utc);
            for (int i = 0; i < 6; i++)
            {
                wal.Append(new HistoryEntry
                {
                    Timestamp = t0.AddSeconds(i),
                    Method = i % 2 == 0 ? "GET" : "POST",
                    Url = $"https://api.example.test/v1/items/{i}?api_key=supersecret{i}",
                    StatusCode = i == 5 ? 500 : 200,
                    Response = new HistorySnapshot { StatusCode = i == 5 ? 500 : 200, ElapsedMs = 10 + i }
                }, prot);
            }

            // Direct WAL paginated search (newest first)
            var (page1, totalAll) = wal.SearchIndex(null, offset: 0, limit: 2);
            Assert.Equal(6, totalAll);
            Assert.Equal(2, page1.Count);
            Assert.Contains("/items/5", page1[0].Url);
            Assert.DoesNotContain("supersecret", page1[0].Url);

            var (onlyPost, totalPost) = wal.SearchIndex("POST", offset: 1, limit: 2);
            Assert.Equal(3, totalPost);
            Assert.Equal(2, onlyPost.Count);
            Assert.All(onlyPost, e => Assert.Equal("POST", e.Method));

            // Studio GET /api/workspace/history?q=&offset=&limit=
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                using var r1 = await http.SendAsync(Authed(HttpMethod.Get, "/api/workspace/history?q=items&offset=2&limit=2", csrf, cookie));
                Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
                using var d1 = JsonDocument.Parse(await r1.Content.ReadAsStringAsync());
                Assert.Equal(6, d1.RootElement.GetProperty("total").GetInt32());
                Assert.Equal(2, d1.RootElement.GetProperty("offset").GetInt32());
                var items = d1.RootElement.GetProperty("items");
                Assert.Equal(2, items.GetArrayLength());
                Assert.Contains("/items/3", items[0].GetProperty("url").GetString());
                Assert.DoesNotContain("supersecret", items[0].GetProperty("url").GetString());

                using var badOff = await http.SendAsync(Authed(HttpMethod.Get, "/api/workspace/history?offset=-1", csrf, cookie));
                Assert.Equal(HttpStatusCode.BadRequest, badOff.StatusCode);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_doctor_emits_csp_clean_seal_and_report_html_returns_json_never_text_html()
    {
        string dir = NewTempDir();
        try
        {
            await using var mock = new SimpleLoopbackHttp((m, p, h, b) => (200, "application/json", "{\"ok\":true}"));
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                using var docResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/doctor", csrf, cookie,
                    new { url = mock.BaseUrl + "/health?api_key=leak123", includeJa4 = false, http3 = false, insecure = false }));
                Assert.Equal(HttpStatusCode.OK, docResp.StatusCode);
                using var doc = JsonDocument.Parse(await docResp.Content.ReadAsStringAsync());
                Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
                string sealDark = doc.RootElement.GetProperty("sealSvgDark").GetString()!;
                string sealLight = doc.RootElement.GetProperty("sealSvgLight").GetString()!;
                string reportId = doc.RootElement.GetProperty("reportId").GetString()!;
                Assert.StartsWith("<svg ", sealDark);
                Assert.StartsWith("<svg ", sealLight);
                Assert.DoesNotContain("<style", sealDark, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("style=", sealDark, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("<script", sealDark, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("leak123", sealDark, StringComparison.OrdinalIgnoreCase);

                // POST /api/report/html MUST return application/json, NEVER text/html same-origin
                using var repResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/report/html", csrf, cookie, new { reportId }));
                Assert.Equal(HttpStatusCode.OK, repResp.StatusCode);
                Assert.Equal("application/json", repResp.Content.Headers.ContentType?.MediaType);
                using var rep = JsonDocument.Parse(await repResp.Content.ReadAsStringAsync());
                string html = rep.RootElement.GetProperty("html").GetString()!;
                Assert.Contains("<!DOCTYPE html>", html, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("Content-Security-Policy", html);
                Assert.DoesNotContain("leak123", html);

                // Row DoS cap on custom report
                var tooManyRows = Enumerable.Range(0, 201).Select(i => new { passed = true, cells = new[] { $"r{i}" } }).ToList();
                using var capResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/report/html", csrf, cookie,
                    new { kind = "custom", title = "Too Big", rows = tooManyRows }));
                Assert.Equal(HttpStatusCode.BadRequest, capResp.StatusCode);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_chains_list_run_redact_and_safe_mode_blocks_mutating_chain()
    {
        string dir = NewTempDir();
        try
        {
            int postHits = 0;
            await using var mock = new SimpleLoopbackHttp((m, p, h, b) =>
            {
                if (m == "POST") Interlocked.Increment(ref postHits);
                if (p.StartsWith("/step1", StringComparison.Ordinal))
                    return (200, "application/json", "{\"sessionToken\":\"tok-secret-999\",\"id\":\"42\"}");
                if (p.StartsWith("/step2/42", StringComparison.Ordinal))
                    return (200, "application/json", "{\"ok\":true,\"password\":\"my-secret-pw\"}");
                return (404, "text/plain", "not found");
            });

            string wsPath = Path.Combine(dir, "state.json");
            var req1 = new CollectionNode
            {
                Name = "Get ID",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = mock.BaseUrl,
                    Path = "/step1?api_key=hidden_key",
                }
            };
            req1.Request.Captures.Add(new CaptureRule { Variable = "itemId", Source = CaptureSource.Body, Path = "id" });
            var req2 = new CollectionNode
            {
                Name = "Fetch Item",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = mock.BaseUrl,
                    Path = "/step2/{{itemId}}"
                }
            };
            var reqMut = new CollectionNode
            {
                Name = "Delete Item",
                Request = new RequestModel
                {
                    Method = "POST",
                    BaseUrl = mock.BaseUrl,
                    Path = "/mutate"
                }
            };

            var state = new AppState();
            state.Collections.Add(req1);
            state.Collections.Add(req2);
            state.Collections.Add(reqMut);
            state.Chains.Add(new RequestChain
            {
                Name = "ReadFlow",
                EnvironmentName = "Dev",
                Steps = { new ChainStep { RequestId = req1.Id }, new ChainStep { RequestId = req2.Id } }
            });
            state.Chains.Add(new RequestChain
            {
                Name = "WriteFlow",
                Steps = { new ChainStep { RequestId = req1.Id }, new ChainStep { RequestId = reqMut.Id } }
            });
            WorkspaceStore.SaveTo(state, wsPath);

            // 1. Normal mode: list chains (redacted) + run ReadFlow
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                using var listResp = await http.SendAsync(Authed(HttpMethod.Get, "/api/chains", csrf, cookie));
                Assert.Equal(HttpStatusCode.OK, listResp.StatusCode);
                string listJson = await listResp.Content.ReadAsStringAsync();
                Assert.Contains("ReadFlow", listJson);
                Assert.DoesNotContain("hidden_key", listJson);

                using var runResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", csrf, cookie, new { name = "ReadFlow" }));
                Assert.Equal(HttpStatusCode.OK, runResp.StatusCode);
                string runJson = await runResp.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(runJson);
                Assert.Equal(2, doc.RootElement.GetProperty("passed").GetInt32());
                Assert.Equal(0, doc.RootElement.GetProperty("failed").GetInt32());
                Assert.DoesNotContain("hidden_key", runJson);
                Assert.DoesNotContain("my-secret-pw", runJson);
                Assert.DoesNotContain("tok-secret-999", runJson);
            }

            // 2. Safe mode: blocks WriteFlow with 403 BEFORE making any network call
            await using var safeServer = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                SafeMode = true,
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (sHttp, sCsrf, sCookie) = await AuthenticateAsync(safeServer);
            using (sHttp)
            {
                using var blocked = await sHttp.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", sCsrf, sCookie, new { name = "WriteFlow" }));
                Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
                Assert.Equal(0, postHits);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_inspect_decodes_jwt_and_x509_offline_and_enforces_size_cap()
    {
        string dir = NewTempDir();
        try
        {
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                SafeMode = true,
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                string hdr = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"typ\":\"JWT\"}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                string pay = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"sub\":\"studio-user\",\"iss\":\"https://idp.example\"}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                string jwt = $"{hdr}.{pay}.sig";

                using var jwtResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/inspect", csrf, cookie, new { text = jwt, type = "auto" }));
                Assert.Equal(HttpStatusCode.OK, jwtResp.StatusCode);
                using var jDoc = JsonDocument.Parse(await jwtResp.Content.ReadAsStringAsync());
                Assert.Equal("jwt", jDoc.RootElement.GetProperty("kind").GetString());

                using var cert = SelfSignedCertificateFactory.CreateCertificateAuthority("studio.local");
                string pem = cert.ExportCertificatePem();
                using var pemResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/inspect", csrf, cookie, new { text = pem, type = "x509" }));
                Assert.Equal(HttpStatusCode.OK, pemResp.StatusCode);
                using var pDoc = JsonDocument.Parse(await pemResp.Content.ReadAsStringAsync());
                Assert.Equal("x509", pDoc.RootElement.GetProperty("kind").GetString());

                // Oversized input rejected with 400
                string huge = new string('A', AuthTokenInspector.MaxCompressedSamlBytes + 10);
                using var capResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/inspect", csrf, cookie, new { text = huge }));
                Assert.Equal(HttpStatusCode.BadRequest, capResp.StatusCode);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_certs_health_audits_store_and_enforces_url_and_file_caps()
    {
        string dir = NewTempDir();
        try
        {
            using var storeCert = SelfSignedCertificateFactory.CreateCertificateAuthority("client.studio.local");
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                SafeMode = true,
                ListCertificates = _ => new[]
                {
                    new CertificateInfo
                    {
                        Subject = storeCert.Subject,
                        Issuer = storeCert.Issuer,
                        Thumbprint = storeCert.Thumbprint,
                        NotBefore = storeCert.NotBefore,
                        NotAfter = storeCert.NotAfter,
                        HasClientAuthEku = true,
                        Certificate = X509CertificateLoader.LoadCertificate(storeCert.RawData)
                    }
                }
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                using var okResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/certs/health", csrf, cookie,
                    new { urls = Array.Empty<string>(), includeStore = true, warnDays = 30, failDays = 14 }));
                Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
                using var doc = JsonDocument.Parse(await okResp.Content.ReadAsStringAsync());
                Assert.True(doc.RootElement.GetProperty("okCount").GetInt32() >= 1);
                Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("reportId").GetString()));

                // Reject @file host-filesystem reads
                using var fileResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/certs/health", csrf, cookie,
                    new { urls = new[] { "@C:\\Windows\\win.ini" } }));
                Assert.Equal(HttpStatusCode.BadRequest, fileResp.StatusCode);

                // Reject > 50 URLs DoS cap
                var tooMany = Enumerable.Range(0, 51).Select(i => $"https://host{i}.example/").ToList();
                using var capResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/certs/health", csrf, cookie, new { urls = tooMany }));
                Assert.Equal(HttpStatusCode.BadRequest, capResp.StatusCode);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_graphql_introspect_query_and_safe_mode_mutation_block()
    {
        string dir = NewTempDir();
        try
        {
            int mutationHits = 0;
            await using var gqlMock = new SimpleLoopbackHttp((m, p, h, body) =>
            {
                if (body.Contains("__schema", StringComparison.Ordinal))
                {
                    return (200, "application/json", """
                        {"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"subscriptionType":null,"types":[
                          {"kind":"OBJECT","name":"Query","fields":[{"name":"ping","args":[],"type":{"kind":"SCALAR","name":"String"}}]},
                          {"kind":"OBJECT","name":"Mutation","fields":[{"name":"reset","args":[],"type":{"kind":"SCALAR","name":"Boolean"}}]}
                        ]}}}
                        """);
                }
                if (body.Contains("mutation", StringComparison.Ordinal))
                {
                    Interlocked.Increment(ref mutationHits);
                    return (200, "application/json", "{\"data\":{\"reset\":true}}");
                }
                return (200, "application/json", "{\"data\":{\"ping\":\"pong\"}}");
            });

            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                SafeMode = true,
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                // Introspect allowed under safe-mode
                using var intro = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/introspect", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", noProxy = true }));
                Assert.Equal(HttpStatusCode.OK, intro.StatusCode);
                using var iDoc = JsonDocument.Parse(await intro.Content.ReadAsStringAsync());
                Assert.Contains("type Query", iDoc.RootElement.GetProperty("sdl").GetString());

                // Read-only query allowed under safe-mode
                using var qResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/query", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", query = "query { ping }", noProxy = true }));
                Assert.Equal(HttpStatusCode.OK, qResp.StatusCode);
                using var qDoc = JsonDocument.Parse(await qResp.Content.ReadAsStringAsync());
                Assert.Contains("pong", qDoc.RootElement.GetProperty("body").GetString());
                Assert.False(qDoc.RootElement.GetProperty("hasGraphQlErrors").GetBoolean());

                // Mutation blocked under safe-mode -> 403 and zero hits
                using var mResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/query", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", query = "mutation { reset }", noProxy = true }));
                Assert.Equal(HttpStatusCode.Forbidden, mResp.StatusCode);
                Assert.Equal(0, mutationHits);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_diff_env_detects_drift_strips_cross_origin_secrets_and_enforces_caps()
    {
        string dir = NewTempDir();
        try
        {
            string? capturedAuthOnRight = null;
            string? capturedQueryOnRight = null;
            await using var leftMock = new SimpleLoopbackHttp((m, p, h, b) =>
                (200, "application/json", "{\"id\":1,\"status\":\"active\",\"extra\":\"ok\"}"));
            await using var rightMock = new SimpleLoopbackHttp((m, p, h, b) =>
            {
                if (h.TryGetValue("Authorization", out var a)) capturedAuthOnRight = a;
                capturedQueryOnRight = p;
                return (200, "application/json", "{\"id\":\"1\"}");
            });

            string wsPath = Path.Combine(dir, "state.json");
            var state = new AppState();
            var env = new ApiEnvironment { Name = "Staging" };
            env.Variables.Add(new Variable { Key = "api_token", Value = "super-secret-env-token", Secret = true });
            state.Environments.Add(env);
            var node = new CollectionNode
            {
                Name = "Orders",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = leftMock.BaseUrl,
                    Path = "/orders?api_key=inline_secret&view=summary",
                    AuthType = "Bearer",
                    AuthSecret = "saved-bearer-secret"
                }
            };
            node.Request.Headers.Add(new HeaderRow { Name = "Authorization", Value = "Bearer {{api_token}}", Enabled = true });
            state.Collections.Add(node);
            WorkspaceStore.SaveTo(state, wsPath);

            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                SafeMode = true,
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                // 1. Safe-mode blocks includeMutations
                using var mutResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftBaseUrl = leftMock.BaseUrl, rightBaseUrl = rightMock.BaseUrl, paths = new[] { "/orders" }, includeMutations = true }));
                Assert.Equal(HttpStatusCode.Forbidden, mutResp.StatusCode);

                // 2. Cap > 50 paths rejected
                var tooMany = Enumerable.Range(0, 51).Select(i => $"/p/{i}").ToList();
                using var capResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftBaseUrl = leftMock.BaseUrl, rightBaseUrl = rightMock.BaseUrl, paths = tooMany }));
                Assert.Equal(HttpStatusCode.BadRequest, capResp.StatusCode);

                // 3. Cross-origin override from workspace MUST strip Authorization, secret env var, and inline api_key
                using var wsDiff = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftEnv = "Staging", leftBaseUrl = leftMock.BaseUrl, rightEnv = "Staging", rightBaseUrl = rightMock.BaseUrl }));
                Assert.Equal(HttpStatusCode.OK, wsDiff.StatusCode);
                using var doc = JsonDocument.Parse(await wsDiff.Content.ReadAsStringAsync());
                Assert.True(doc.RootElement.GetProperty("breakingCount").GetInt32() > 0);
                Assert.Null(capturedAuthOnRight);
                Assert.DoesNotContain("inline_secret", capturedQueryOnRight ?? "");
                Assert.DoesNotContain("super-secret-env-token", capturedQueryOnRight ?? "");
                Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("reportId").GetString()));
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_bench_supports_pipelineDepth_returns_hdr_buckets_and_rejects_pipeline_plus_h2()
    {
        string dir = NewTempDir();
        try
        {
            await using var mock = new SimpleLoopbackHttp((m, p, h, b) => (200, "text/plain", "ok"));
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                using var bad = await http.SendAsync(Authed(HttpMethod.Post, "/api/bench", csrf, cookie,
                    new { url = mock.BaseUrl + "/ok", count = 5, concurrency = 1, pipelineDepth = 4, streams = 2 }));
                Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

                using var ok = await http.SendAsync(Authed(HttpMethod.Post, "/api/bench", csrf, cookie,
                    new { url = mock.BaseUrl + "/ok", count = 12, concurrency = 2, pipelineDepth = 2, rawEngine = true }));
                Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
                using var doc = JsonDocument.Parse(await ok.Content.ReadAsStringAsync());
                Assert.Equal(12, doc.RootElement.GetProperty("sent").GetInt32());
                Assert.True(doc.RootElement.GetProperty("buckets").GetArrayLength() > 0);
                Assert.True(doc.RootElement.TryGetProperty("p95Ms", out _));
                Assert.True(doc.RootElement.TryGetProperty("p999Ms", out _));
                Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("reportId").GetString()));
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_all_new_endpoints_enforce_auth_csrf_origin_and_sec_fetch_site()
    {
        string dir = NewTempDir();
        try
        {
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = Path.Combine(dir, "state.json"),
                ListCertificates = _ => Array.Empty<CertificateInfo>()
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                (HttpMethod Method, string Path)[] endpoints =
                {
                    (HttpMethod.Get, "/api/workspace/history"),
                    (HttpMethod.Post, "/api/report/html"),
                    (HttpMethod.Get, "/api/chains"),
                    (HttpMethod.Post, "/api/chains/run"),
                    (HttpMethod.Post, "/api/inspect"),
                    (HttpMethod.Post, "/api/certs/health"),
                    (HttpMethod.Post, "/api/graphql/introspect"),
                    (HttpMethod.Post, "/api/graphql/query"),
                    (HttpMethod.Post, "/api/diff-env")
                };

                foreach (var (method, path) in endpoints)
                {
                    // No cookie -> 401
                    using var unauth = await http.SendAsync(new HttpRequestMessage(method, path));
                    Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

                    // Cookie without CSRF -> 403
                    var noCsrfReq = new HttpRequestMessage(method, path);
                    noCsrfReq.Headers.Add("Cookie", cookie);
                    using var noCsrf = await http.SendAsync(noCsrfReq);
                    Assert.Equal(HttpStatusCode.Forbidden, noCsrf.StatusCode);

                    // Cross-origin Origin header -> 403
                    var badOriginReq = Authed(method, path, csrf, cookie);
                    badOriginReq.Headers.Add("Origin", "https://attacker.invalid");
                    using var badOrigin = await http.SendAsync(badOriginReq);
                    Assert.Equal(HttpStatusCode.Forbidden, badOrigin.StatusCode);

                    // Sec-Fetch-Site: cross-site -> 403
                    var sfsReq = Authed(method, path, csrf, cookie);
                    sfsReq.Headers.Add("Sec-Fetch-Site", "cross-site");
                    using var sfs = await http.SendAsync(sfsReq);
                    Assert.Equal(HttpStatusCode.Forbidden, sfs.StatusCode);
                }
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Studio_embedded_spa_and_packager_meet_brand_csp_and_shim_invariants()
    {
        var asm = typeof(LocalUiServer).Assembly;
        static string ReadRes(System.Reflection.Assembly a, string name)
        {
            using var s = a.GetManifestResourceStream(name);
            Assert.NotNull(s);
            using var r = new StreamReader(s!, Encoding.UTF8);
            return r.ReadToEnd();
        }

        string html = ReadRes(asm, "ApiTester.Core.Ui.index.html");
        string css = ReadRes(asm, "ApiTester.Core.Ui.app.css");
        string js = ReadRes(asm, "ApiTester.Core.Ui.app.js");

        // Brand & CSP invariants
        Assert.Contains("<meta name=\"color-scheme\" content=\"dark\">", html);
        Assert.Contains("rfs-dialog is-destructive", html);
        Assert.DoesNotContain("<style", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("style=\"", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("in oklch", css, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("in oklab", css, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("window.alert", js, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("window.confirm", js, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("window.prompt", js, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(".innerHTML", js, StringComparison.Ordinal);

        // Verify scripts/package-release.ps1 emits certapi-studio.cmd outside $aliases and all new shims
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? repoRoot = null;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "scripts", "package-release.ps1")))
            {
                repoRoot = dir.FullName;
                break;
            }
            dir = dir.Parent;
        }
        if (repoRoot is not null)
        {
            string pkg = File.ReadAllText(Path.Combine(repoRoot, "scripts", "package-release.ps1"));
            Assert.Contains("certapi-studio.cmd", pkg);
            Assert.Contains("ui --webview %*", pkg);
            foreach (string cmd in new[] { "inspect", "workspace", "cassette", "diff-env", "graphql" })
                Assert.Contains($"\"{cmd}\"", pkg);
        }
    }
}
