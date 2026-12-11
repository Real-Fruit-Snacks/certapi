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

            // limit: 0 still returns accurate TotalMatched
            var (countOnly, totalCountOnly) = wal.SearchIndex("items", offset: 0, limit: 0);
            Assert.Empty(countOnly);
            Assert.Equal(6, totalCountOnly);

            // Seed legacy state.History entry to verify merged WAL + legacy history search
            var legacyState = new AppState();
            legacyState.History.Add(new HistoryEntry
            {
                Timestamp = t0.AddSeconds(10),
                Method = "GET",
                Url = "https://api.example.test/v1/items/legacy?token=legacy_secret_99",
                StatusCode = 201,
                Response = new HistorySnapshot { StatusCode = 201, ElapsedMs = 5 }
            });
            WorkspaceStore.SaveTo(legacyState, wsPath);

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
                using var r1 = await http.SendAsync(Authed(HttpMethod.Get, "/api/workspace/history?q=items&offset=0&limit=3", csrf, cookie));
                Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
                string r1Json = await r1.Content.ReadAsStringAsync();
                Assert.DoesNotContain("supersecret", r1Json);
                Assert.DoesNotContain("legacy_secret_99", r1Json);
                using var d1 = JsonDocument.Parse(r1Json);
                Assert.Equal(7, d1.RootElement.GetProperty("total").GetInt32());
                Assert.Equal(0, d1.RootElement.GetProperty("offset").GetInt32());
                var items = d1.RootElement.GetProperty("items");
                Assert.Equal(3, items.GetArrayLength());
                Assert.Contains("/items/legacy", items[0].GetProperty("url").GetString());
                Assert.Contains("/items/5", items[1].GetProperty("url").GetString());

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
                string docJson = await docResp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("leak123", docJson, StringComparison.OrdinalIgnoreCase);
                using var doc = JsonDocument.Parse(docJson);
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

                // Combining http3 + includeJa4 must be rejected with 400
                using var badCombo = await http.SendAsync(Authed(HttpMethod.Post, "/api/doctor", csrf, cookie,
                    new { url = mock.BaseUrl + "/health", includeJa4 = true, http3 = true }));
                Assert.Equal(HttpStatusCode.BadRequest, badCombo.StatusCode);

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
                if (body.Contains("mutation", StringComparison.Ordinal) &&
                    !body.Contains("\"operationName\":\"ReadOp\"", StringComparison.Ordinal))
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

                // Subscription blocked under safe-mode -> 403
                using var subResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/query", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", query = "subscription { ticks }", noProxy = true }));
                Assert.Equal(HttpStatusCode.Forbidden, subResp.StatusCode);

                // Malformed/unknown document blocked under safe-mode -> 403
                using var badDocResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/query", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", query = "not_valid_graphql {", noProxy = true }));
                Assert.Equal(HttpStatusCode.Forbidden, badDocResp.StatusCode);

                // Multi-operation document: selecting mutation blocked (403), selecting query allowed (200)
                string multiDoc = "query ReadOp { ping } mutation WriteOp { reset }";
                using var multiMut = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/query", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", query = multiDoc, operationName = "WriteOp", noProxy = true }));
                Assert.Equal(HttpStatusCode.Forbidden, multiMut.StatusCode);
                using var multiQ = await http.SendAsync(Authed(HttpMethod.Post, "/api/graphql/query", csrf, cookie,
                    new { url = gqlMock.BaseUrl + "/graphql", query = multiDoc, operationName = "ReadOp", noProxy = true }));
                Assert.Equal(HttpStatusCode.OK, multiQ.StatusCode);
                Assert.Equal(0, mutationHits);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_diff_env_detects_drift_strips_cross_origin_secrets_and_enforces_caps()
    {
        string dir = NewTempDir();
        const string envProbeName = "CERTAPI_P23_HOST_ENV_PROBE";
        const string envProbeVal = "host-env-secret-should-not-leak";
        Environment.SetEnvironmentVariable(envProbeName, envProbeVal);
        try
        {
            string? capturedAuthOnLeft = null;
            string? capturedAuthOnRight = null;
            string? capturedQueryOnRight = null;
            string? capturedTenantOnRight = null;
            string? capturedTenantCodeOnRight = null;
            string? capturedSameSecretOnLeft = null;
            string? capturedExplicitEnvPath = null;
            await using var leftMock = new SimpleLoopbackHttp((m, p, h, b) =>
            {
                if (h.TryGetValue("Authorization", out var a)) capturedAuthOnLeft = a;
                if (h.TryGetValue("X-Tenant-Code", out var s)) capturedSameSecretOnLeft = s;
                return (200, "application/json", "{\"id\":1,\"status\":\"active\",\"extra\":\"ok\"}");
            });
            await using var rightMock = new SimpleLoopbackHttp((m, p, h, b) =>
            {
                if (h.TryGetValue("Authorization", out var a)) capturedAuthOnRight = a;
                if (h.TryGetValue("X-Tenant", out var t)) capturedTenantOnRight = t;
                if (h.TryGetValue("X-Tenant-Code", out var tc)) capturedTenantCodeOnRight = tc;
                if (p.StartsWith("/probe", StringComparison.Ordinal)) capturedExplicitEnvPath = p;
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
                    Path = "/orders?api%5Fkey=enc_secret_9&api_key=inline_secret&view=summary",
                    AuthType = "Bearer",
                    AuthSecret = "saved-bearer-secret"
                }
            };
            node.Request.QueryParams.Add(new ParamRow { Key = "api%5Fkey", Value = "enc_param_secret", Enabled = true });
            node.Request.Headers.Add(new HeaderRow { Name = "Authorization", Value = "Bearer {{api_token}}", Enabled = true });
            node.Request.Headers.Add(new HeaderRow { Name = "X-Tenant-Code", Value = "{{api_token}}", Enabled = true });
            node.Request.Headers.Add(new HeaderRow { Name = "X-Tenant", Value = $"{{{{env:{envProbeName}}}}}", Enabled = true });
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
                // 0. Empty submission must be rejected (400) rather than self-comparing
                using var emptyResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie, new { }));
                Assert.Equal(HttpStatusCode.BadRequest, emptyResp.StatusCode);

                // 1. Safe-mode blocks includeMutations
                using var mutResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftBaseUrl = leftMock.BaseUrl, rightBaseUrl = rightMock.BaseUrl, paths = new[] { "/orders" }, includeMutations = true }));
                Assert.Equal(HttpStatusCode.Forbidden, mutResp.StatusCode);

                // 2. Cap > 50 paths rejected
                var tooMany = Enumerable.Range(0, 51).Select(i => $"/p/{i}").ToList();
                using var capResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftBaseUrl = leftMock.BaseUrl, rightBaseUrl = rightMock.BaseUrl, paths = tooMany }));
                Assert.Equal(HttpStatusCode.BadRequest, capResp.StatusCode);

                // 3. Explicit paths MUST NOT expand host {{env:...}} variables
                using var expResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftBaseUrl = leftMock.BaseUrl, rightBaseUrl = rightMock.BaseUrl, paths = new[] { $"/probe?x={{{{env:{envProbeName}}}}}" } }));
                Assert.Equal(HttpStatusCode.OK, expResp.StatusCode);
                Assert.DoesNotContain(envProbeVal, capturedExplicitEnvPath ?? "");

                // 4. Cross-origin override strips Authorization, secret env vars, percent-encoded & plain api_key, and host {{env:...}},
                //    while same-origin left side preserves Staging's secret env variable.
                using var wsDiff = await http.SendAsync(Authed(HttpMethod.Post, "/api/diff-env", csrf, cookie,
                    new { leftEnv = "Staging", leftBaseUrl = leftMock.BaseUrl, rightEnv = "Staging", rightBaseUrl = rightMock.BaseUrl }));
                Assert.Equal(HttpStatusCode.OK, wsDiff.StatusCode);
                using var doc = JsonDocument.Parse(await wsDiff.Content.ReadAsStringAsync());
                Assert.True(doc.RootElement.GetProperty("breakingCount").GetInt32() > 0);
                Assert.Equal("Bearer saved-bearer-secret", capturedAuthOnLeft);
                Assert.Equal("super-secret-env-token", capturedSameSecretOnLeft);
                Assert.Null(capturedAuthOnRight);
                Assert.DoesNotContain("inline_secret", capturedQueryOnRight ?? "");
                Assert.DoesNotContain("enc_secret_9", capturedQueryOnRight ?? "");
                Assert.DoesNotContain("enc_param_secret", capturedQueryOnRight ?? "");
                Assert.DoesNotContain("super-secret-env-token", capturedQueryOnRight ?? "");
                Assert.DoesNotContain("super-secret-env-token", capturedTenantCodeOnRight ?? "");
                Assert.DoesNotContain(envProbeVal, capturedTenantOnRight ?? "");
                Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("reportId").GetString()));
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable(envProbeName, null);
            try { Directory.Delete(dir, true); } catch { }
        }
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

    [Fact]
    public async Task Studio_chains_preserve_captures_across_env_override_unpinned_chains_and_dispose_step_certs()
    {
        string dir = NewTempDir();
        try
        {
            var seenPaths = new System.Collections.Concurrent.ConcurrentQueue<string>();
            await using var mock = new SimpleLoopbackHttp((m, p, h, b) =>
            {
                seenPaths.Enqueue(p);
                if (p.StartsWith("/step1", StringComparison.Ordinal))
                    return (200, "application/json", "{\"id\":\"42\"}");
                if (p.StartsWith("/step2/42", StringComparison.Ordinal))
                    return (200, "application/json", "{\"ok\":true}");
                return (404, "text/plain", "missing");
            });

            string wsPath = Path.Combine(dir, "state.json");
            using var templateCert = SelfSignedCertificateFactory.CreateCertificateAuthority("chain-step.local");
            string stepThumb = templateCert.Thumbprint;
            var issuedHandles = new List<X509Certificate2>();

            var req1 = new CollectionNode
            {
                Name = "https://api.test/step1?api_key=name_secret_77",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = mock.BaseUrl,
                    Path = "/step1",
                    CertThumbprint = stepThumb
                }
            };
            req1.Request.Captures.Add(new CaptureRule { Variable = "itemId", Source = CaptureSource.Body, Path = "id" });
            var req2 = new CollectionNode
            {
                Name = "Fetch Captured",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = mock.BaseUrl,
                    Path = "/step2/{{itemId}}/{{envTag}}"
                }
            };

            var reqFail = new CollectionNode
            {
                Name = "Fail Step",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = mock.BaseUrl,
                    Path = "/fail-404"
                }
            };
            var reqSkipped = new CollectionNode
            {
                Name = "https://api.test/later?api_key=skipped_secret_88",
                Request = new RequestModel
                {
                    Method = "GET",
                    BaseUrl = mock.BaseUrl,
                    Path = "/step2/42/dev"
                }
            };
            var reqMutNamed = new CollectionNode
            {
                Name = "https://api.test/write?api_key=safemode_secret_99",
                Request = new RequestModel
                {
                    Method = "POST",
                    BaseUrl = mock.BaseUrl,
                    Path = "/mutate"
                }
            };

            var devEnv = new ApiEnvironment { Name = "Dev" };
            devEnv.Variables.Add(new Variable { Key = "envTag", Value = "dev" });
            var stagingEnv = new ApiEnvironment { Name = "Staging" };
            stagingEnv.Variables.Add(new Variable { Key = "envTag", Value = "staging" });

            var state = new AppState { ActiveEnvironmentId = devEnv.Id };
            state.Environments.Add(devEnv);
            state.Environments.Add(stagingEnv);
            state.Collections.Add(req1);
            state.Collections.Add(req2);
            state.Collections.Add(reqFail);
            state.Collections.Add(reqSkipped);
            state.Collections.Add(reqMutNamed);
            state.Chains.Add(new RequestChain
            {
                Name = "PinnedDev",
                EnvironmentName = "Dev",
                Steps = { new ChainStep { RequestId = req1.Id }, new ChainStep { RequestId = req2.Id } }
            });
            state.Chains.Add(new RequestChain
            {
                Name = "Unpinned",
                EnvironmentName = null,
                Steps = { new ChainStep { RequestId = req1.Id }, new ChainStep { RequestId = req2.Id } }
            });
            state.Chains.Add(new RequestChain
            {
                Name = "StopAndSkip",
                Steps = { new ChainStep { RequestId = reqFail.Id, StopOnFailure = true }, new ChainStep { RequestId = reqSkipped.Id } }
            });
            state.Chains.Add(new RequestChain
            {
                Name = "MutatingNamed",
                Steps = { new ChainStep { RequestId = reqMutNamed.Id } }
            });
            WorkspaceStore.SaveTo(state, wsPath);

            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => Array.Empty<CertificateInfo>(),
                FindCertificate = q =>
                {
                    if (!string.Equals(q, stepThumb, StringComparison.OrdinalIgnoreCase)) return null;
                    var clone = X509CertificateLoader.LoadCertificate(templateCert.RawData);
                    issuedHandles.Add(clone);
                    return clone;
                }
            });
            var (http, csrf, cookie) = await AuthenticateAsync(server);
            using (http)
            {
                // 0a. GET /api/workspace must redact CollectionNames containing query secrets
                using var wsResp = await http.SendAsync(Authed(HttpMethod.Get, "/api/workspace", csrf, cookie));
                Assert.Equal(HttpStatusCode.OK, wsResp.StatusCode);
                string wsJson = await wsResp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("name_secret_77", wsJson);
                Assert.DoesNotContain("skipped_secret_88", wsJson);
                Assert.DoesNotContain("safemode_secret_99", wsJson);

                // 0b. Request name with query secret must be redacted in /api/chains
                using var listResp = await http.SendAsync(Authed(HttpMethod.Get, "/api/chains", csrf, cookie));
                string listJson = await listResp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("name_secret_77", listJson);
                Assert.DoesNotContain("skipped_secret_88", listJson);

                // 0c. Skipped step labels in /api/chains/run must be redacted
                using var skipResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", csrf, cookie,
                    new { name = "StopAndSkip" }));
                Assert.Equal(HttpStatusCode.OK, skipResp.StatusCode);
                string skipJson = await skipResp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("skipped_secret_88", skipJson);
                using (var sDoc = JsonDocument.Parse(skipJson))
                    Assert.Single(sDoc.RootElement.GetProperty("skipped").EnumerateArray());

                // 1. Environment override (Staging overriding PinnedDev) preserves step 1 capture AND Staging vars
                using var overrideResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", csrf, cookie,
                    new { name = "PinnedDev", environmentName = "Staging" }));
                Assert.Equal(HttpStatusCode.OK, overrideResp.StatusCode);
                string overrideJson = await overrideResp.Content.ReadAsStringAsync();
                Assert.DoesNotContain("name_secret_77", overrideJson);
                using (var doc = JsonDocument.Parse(overrideJson))
                {
                    Assert.Equal(2, doc.RootElement.GetProperty("passed").GetInt32());
                    Assert.Equal(0, doc.RootElement.GetProperty("failed").GetInt32());
                }
                Assert.Contains("/step2/42/staging", seenPaths.ToArray());

                // 2. Unpinned chain (no chain.EnvironmentName, no override) preserves step 1 capture
                using var unpinnedResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", csrf, cookie,
                    new { name = "Unpinned" }));
                Assert.Equal(HttpStatusCode.OK, unpinnedResp.StatusCode);
                using (var doc = JsonDocument.Parse(await unpinnedResp.Content.ReadAsStringAsync()))
                {
                    Assert.Equal(2, doc.RootElement.GetProperty("passed").GetInt32());
                    Assert.Equal(0, doc.RootElement.GetProperty("failed").GetInt32());
                }

                // 3. Unknown environment override returns 404
                using var unknownEnv = await http.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", csrf, cookie,
                    new { name = "PinnedDev", environmentName = "DoesNotExist" }));
                Assert.Equal(HttpStatusCode.NotFound, unknownEnv.StatusCode);

                // 4. All per-step X509Certificate2 instances resolved via FindCertificate were disposed
                Assert.NotEmpty(issuedHandles);
                foreach (var handle in issuedHandles)
                    Assert.ThrowsAny<Exception>(() => _ = handle.Thumbprint);
            }

            // 5. Safe-mode 403 error on /api/chains/run must redact step labels containing secrets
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
                using var blocked = await sHttp.SendAsync(Authed(HttpMethod.Post, "/api/chains/run", sCsrf, sCookie,
                    new { name = "MutatingNamed" }));
                Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
                string blockedJson = await blocked.Content.ReadAsStringAsync();
                Assert.DoesNotContain("safemode_secret_99", blockedJson);
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Studio_doctor_safe_mode_skips_active_pq_probe_and_bench_gate_returns_429_on_overlap()
    {
        string dir = NewTempDir();
        try
        {
            // 1. Safe-mode doctor with includeJa4: true skips the active secondary PQ socket probe
            int tlsConnections = 0;
            using var serverCert = SelfSignedCertificateFactory.CreateCertificateAuthority("127.0.0.1");
            var tlsListener = new TcpListener(IPAddress.Loopback, 0);
            tlsListener.Start();
            int tlsPort = ((IPEndPoint)tlsListener.LocalEndpoint).Port;
            using var tlsCts = new CancellationTokenSource();
            var tlsLoop = Task.Run(async () =>
            {
                while (!tlsCts.IsCancellationRequested)
                {
                    TcpClient client;
                    try { client = await tlsListener.AcceptTcpClientAsync(tlsCts.Token); }
                    catch { break; }
                    Interlocked.Increment(ref tlsConnections);
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (var ssl = new System.Net.Security.SslStream(client.GetStream(), false))
                        {
                            try
                            {
                                await ssl.AuthenticateAsServerAsync(serverCert, clientCertificateRequired: false, checkCertificateRevocation: false);
                                var buf = new byte[2048];
                                _ = await ssl.ReadAsync(buf, tlsCts.Token);
                                byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                                await ssl.WriteAsync(resp, tlsCts.Token);
                                await ssl.FlushAsync(tlsCts.Token);
                            }
                            catch { }
                        }
                    });
                }
            });

            // 2. Slow loopback target to test _benchGate 429 overlap
            using var releaseSlow = new ManualResetEventSlim(false);
            using var slowEntered = new ManualResetEventSlim(false);
            await using var slowMock = new SimpleLoopbackHttp((m, p, h, b) =>
            {
                slowEntered.Set();
                releaseSlow.Wait(TimeSpan.FromSeconds(5));
                return (200, "text/plain", "ok");
            });

            try
            {
                string folderWs = Path.Combine(dir, "folder-ws");
                FolderWorkspace.Init(folderWs);

                await using var server = new LocalUiServer(new LocalUiServerOptions
                {
                    Port = 0,
                    WorkspacePath = folderWs,
                    SafeMode = true,
                    ListCertificates = _ => Array.Empty<CertificateInfo>()
                });
                var (http, csrf, cookie) = await AuthenticateAsync(server);
                using (http)
                {
                    // Folder workspace works cleanly with Studio /api/workspace & /api/workspace/history
                    using var wsResp = await http.SendAsync(Authed(HttpMethod.Get, "/api/workspace", csrf, cookie));
                    Assert.Equal(HttpStatusCode.OK, wsResp.StatusCode);
                    using var histResp = await http.SendAsync(Authed(HttpMethod.Get, "/api/workspace/history", csrf, cookie));
                    Assert.Equal(HttpStatusCode.OK, histResp.StatusCode);

                    // Safe-mode Doctor with includeJa4: true opens ONLY 1 TLS connection (no active PQ probe socket)
                    using var docResp = await http.SendAsync(Authed(HttpMethod.Post, "/api/doctor", csrf, cookie,
                        new { url = $"https://127.0.0.1:{tlsPort}/ok", includeJa4 = true, insecure = true }));
                    Assert.Equal(HttpStatusCode.OK, docResp.StatusCode);
                    string docJson = await docResp.Content.ReadAsStringAsync();
                    Assert.Contains("skipped (active probe disabled in safe mode)", docJson);
                    Assert.Equal(1, Volatile.Read(ref tlsConnections));

                    // Concurrency gate returns 429 on overlapping /api/bench request
                    var firstBench = http.SendAsync(Authed(HttpMethod.Post, "/api/bench", csrf, cookie,
                        new { url = slowMock.BaseUrl + "/slow", count = 1, concurrency = 1, rawEngine = false }));
                    Assert.True(slowEntered.Wait(TimeSpan.FromSeconds(5)));
                    using var secondBench = await http.SendAsync(Authed(HttpMethod.Post, "/api/bench", csrf, cookie,
                        new { url = slowMock.BaseUrl + "/slow", count = 1, concurrency = 1, rawEngine = false }));
                    Assert.Equal(HttpStatusCode.TooManyRequests, secondBench.StatusCode);
                    releaseSlow.Set();
                    using var doneFirst = await firstBench;
                    Assert.Equal(HttpStatusCode.OK, doneFirst.StatusCode);
                }
            }
            finally
            {
                tlsCts.Cancel();
                try { tlsListener.Stop(); } catch { }
                try { await tlsLoop; } catch { }
            }
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void HdrHistogram_ToLinearBuckets_collapses_zero_span_to_single_bucket()
    {
        var hist = new HdrHistogram();
        for (int i = 0; i < 5; i++) hist.RecordMs(12.0);
        var buckets = hist.ToLinearBuckets(12);
        var single = Assert.Single(buckets);
        Assert.Equal(5, single.Count);
        Assert.Equal(single.LowerMs, single.UpperMs);
    }
}
