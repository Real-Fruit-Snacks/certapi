using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>End-to-end and unit tests for Phase 4 moonshots: transparent mTLS CONNECT MITM
/// interceptor (#15), autonomous portal reverse engineer (#16), multi-call binary dispatch (#17),
/// and cross-platform hardware PKI provider registry (#19).</summary>
public class MoonshotPhaseFourTests
{
    private static (int Code, string Out, string Err, string Body) RunCli(CliServices? services, params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        using var body = new MemoryStream();
        int code = CliApp.Run(args, stdout, stderr, body, services);
        return (code, stdout.ToString(), stderr.ToString(), Encoding.UTF8.GetString(body.ToArray()));
    }

    // ---- #15: Transparent mTLS & Protocol Interceptor ----

    [Fact]
    public async Task MitmProxy_intercepts_https_connect_injects_mtls_redacts_secrets_and_exports_artifacts()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("MitmTestUpstreamCA");
        using var upCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var clientCert = SelfSignedCertificateFactory.CreateSignedCertificate("MitmClient", ca, false, true);
        await using var upstream = await LoopbackMtlsServer.StartAsync(upCert, clientCert.Thumbprint!);
        var upUri = new Uri(upstream.BaseUrl);

        // Start MITM proxy with pinned mTLS client cert for upstream and dynamic leaf cert for client.
        var mitmOpts = new MitmOptions(
            Port: 0,
            ClientCertificate: clientCert,
            IgnoreUpstreamCertificateErrors: true,
            IncludeSecrets: false);
        await using var proxy = new MitmProxy(mitmOpts);
        proxy.Start();

        // Client trusts ONLY proxy.CaCertificate (proving dynamic per-host leaf minting works).
        using var handler = new SocketsHttpHandler
        {
            Proxy = new WebProxy(proxy.ProxyUrl),
            UseProxy = true,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null) return false;
                    using var leaf = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(proxy.CaCertificate);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(leaf);
                }
            }
        };
        using var http = new HttpClient(handler);
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{upUri.Port}/orders/42?api_key=TOPSECRET");
        req.Headers.Add("Authorization", "Bearer MY_SECRET_JWT");
        using var resp = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var captured = proxy.GetCapturedExchanges();
        Assert.Single(captured);
        Assert.Equal(1, proxy.InterceptedCount);
        Assert.Equal(clientCert.Thumbprint, captured[0].ClientCertThumbprint);
        Assert.DoesNotContain("TOPSECRET", captured[0].Url);
        Assert.Contains(captured[0].RequestHeaders, h => h.Key == "Authorization" && h.Value == "[REDACTED]");

        // Verify HAR 1.2, OpenAPI 3.1, and collection exports.
        string har = proxy.ExportHarJson();
        Assert.DoesNotContain("TOPSECRET", har);
        Assert.DoesNotContain("MY_SECRET_JWT", har);
        using var harDoc = JsonDocument.Parse(har);
        Assert.Equal("1.2", harDoc.RootElement.GetProperty("log").GetProperty("version").GetString());
        Assert.Equal(1, harDoc.RootElement.GetProperty("log").GetProperty("entries").GetArrayLength());

        string openApi = proxy.ExportOpenApiJson();
        using var oaDoc = JsonDocument.Parse(openApi);
        Assert.Equal("3.1.0", oaDoc.RootElement.GetProperty("openapi").GetString());
        Assert.True(oaDoc.RootElement.GetProperty("paths").TryGetProperty("/orders/{id}", out _));

        string coll = proxy.ExportCollectionJson();
        Assert.Contains("/orders/{id}", coll);
    }

    [Fact]
    public async Task MitmProxy_tunnels_non_matching_hosts_transparently_and_matches_ca_hints()
    {
        using var caA = SelfSignedCertificateFactory.CreateCertificateAuthority("CorpCA-Alpha");
        using var caB = SelfSignedCertificateFactory.CreateCertificateAuthority("CorpCA-Beta");
        using var certA = SelfSignedCertificateFactory.CreateSignedCertificate("UserA", caA, false, true);
        using var certB = SelfSignedCertificateFactory.CreateSignedCertificate("UserB", caB, false, true);

        // CA-hint matching picks certB when server asks for CorpCA-Beta.
        var picked = MitmProxy.MatchClientCertificateByCaHints(
            pinnedCert: null,
            candidates: new[] { certA, certB },
            acceptableIssuers: new[] { caB.Subject },
            autoMatch: true,
            out string? matchedHint);
        Assert.NotNull(picked);
        Assert.Equal(certB.Thumbprint, picked!.Thumbprint);
        Assert.Equal(caB.Subject, matchedHint);

        // Passthrough tunneling when InterceptHostPatterns does not include localhost:
        // end-to-end client mTLS certificate passes untouched straight to upstream!
        using var upCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", caA, true, false, new[] { "localhost" });
        await using var mock = await LoopbackMtlsServer.StartAsync(upCert, certA.Thumbprint!);
        await using var proxy = new MitmProxy(new MitmOptions(
            Port: 0,
            InterceptHostPatterns: new[] { "*.only-this-corp.local" }));
        proxy.Start();

        using var handler = new SocketsHttpHandler
        {
            Proxy = new WebProxy(proxy.ProxyUrl),
            UseProxy = true,
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = new X509CertificateCollection { certA },
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            }
        };
        using var http = new HttpClient(handler);
        using var resp = await http.GetAsync(mock.BaseUrl + "/passthrough");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(1, proxy.TunneledCount);
        Assert.Equal(0, proxy.InterceptedCount);

        // CLI validation checks.
        Assert.Equal(ExitCodes.Ok, RunCli(null, "mitm", "--check", "--host", "*.corp.local").Code);
        Assert.Equal(ExitCodes.Usage, RunCli(null, "mitm", "--port", "99999").Code);
        Assert.Equal(ExitCodes.Usage, RunCli(null, "mitm", "--cert", "A", "--cert-file", "B").Code);
    }

    // ---- #16: Autonomous Legacy-Portal Reverse Engineer ----

    [Fact]
    public async Task PortalMapper_crawls_extracts_js_endpoints_infers_openapi31_and_exports_suite_and_docs()
    {
        using var listener = new HttpListener();
        int port = FreePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serveTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    var ctx = await listener.GetContextAsync().WaitAsync(cts.Token);
                    string path = ctx.Request.Url?.AbsolutePath ?? "/";
                    string ct = "text/html";
                    string body;
                    if (path == "/")
                    {
                        body = """
                        <html><body>
                          <a href="/dashboard">Dash</a>
                          <a href="https://thirdparty.invalid/secret">External</a>
                          <form action="/api/submit" method="POST"></form>
                          <script src="/app.js"></script>
                          <script>
                            fetch('/api/orders/101');
                            new WebSocket('ws://127.0.0.1/ws/live');
                          </script>
                        </body></html>
                        """;
                    }
                    else if (path == "/dashboard")
                    {
                        body = "<html><body><script>fetch('/api/orders/202');</script></body></html>";
                    }
                    else if (path == "/app.js")
                    {
                        ct = "application/javascript";
                        body = """
                        axios.post('/graphql', {});
                        xhr.open('DELETE', '/api/orders/303');
                        new signalR.HubConnectionBuilder().withUrl('/hubs/notify').build();
                        """;
                    }
                    else if (path == "/api/orders/101")
                    {
                        ct = "application/json";
                        ctx.Response.Headers["Access-Control-Allow-Origin"] = $"http://127.0.0.1:{port}";
                        body = "{\"id\":\"00000000-0000-4000-8000-000000000001\",\"email\":\"alice@corp.local\",\"note\":\"urgent\"}";
                    }
                    else
                    {
                        ct = "application/json";
                        body = "{\"id\":\"00000000-0000-4000-8000-000000000002\",\"email\":\"bob@corp.local\",\"note\":null}";
                    }
                    byte[] bytes = Encoding.UTF8.GetBytes(body);
                    ctx.Response.ContentType = ct;
                    ctx.Response.ContentLength64 = bytes.Length;
                    await ctx.Response.OutputStream.WriteAsync(bytes, cts.Token);
                    ctx.Response.Close();
                }
            }
            catch { }
        });

        string tmpDir = Path.Combine(Path.GetTempPath(), "certapi-map-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmpDir);
        string oaFile = Path.Combine(tmpDir, "openapi.json");
        string colFile = Path.Combine(tmpDir, "suite.json");
        string docFile = Path.Combine(tmpDir, "map.md");

        try
        {
            var services = new CliServices { LiveStatePath = Path.Combine(tmpDir, "state.json") };
            var res = RunCli(services, "map", $"http://127.0.0.1:{port}/",
                "--openapi", oaFile,
                "--collection", colFile,
                "--docs", docFile,
                "--json");
            Assert.Equal(ExitCodes.Ok, res.Code);

            using var mapDoc = JsonDocument.Parse(res.Out);
            var eps = mapDoc.RootElement.GetProperty("endpoints").EnumerateArray().ToList();
            Assert.Contains(eps, e => e.GetProperty("method").GetString() == "GET" && e.GetProperty("pathTemplate").GetString() == "/api/orders/{id}");
            Assert.Contains(eps, e => e.GetProperty("method").GetString() == "POST" && e.GetProperty("pathTemplate").GetString() == "/api/submit");
            Assert.Contains(eps, e => e.GetProperty("protocol").GetString() == "graphql" && e.GetProperty("pathTemplate").GetString() == "/graphql");
            Assert.Contains(eps, e => e.GetProperty("protocol").GetString() == "websocket" && e.GetProperty("pathTemplate").GetString() == "/ws/live");
            Assert.Contains(eps, e => e.GetProperty("protocol").GetString() == "signalr" && e.GetProperty("pathTemplate").GetString() == "/hubs/notify");

            // OpenAPI 3.1 schema inference check (including uuid/email format & nullable merge).
            string oaJson = await File.ReadAllTextAsync(oaFile);
            using var oa = JsonDocument.Parse(oaJson);
            Assert.Equal("3.1.0", oa.RootElement.GetProperty("openapi").GetString());
            Assert.Contains("email", oaJson);
            Assert.Contains("uuid", oaJson);

            // Collection & Obsidian Markdown checks.
            string colJson = await File.ReadAllTextAsync(colFile);
            Assert.Contains("\"collections\"", colJson);
            string md = await File.ReadAllTextAsync(docFile);
            Assert.Contains("```mermaid", md);
            Assert.Contains("/api/orders/{id}", md);

            // Nullable OpenAPI 3.1 schema merge check directly.
            var mergedSchema = PortalMapper.InferSchemaFromSamples(new[]
            {
                "{\"note\":\"hi\",\"count\":1}",
                "{\"note\":null,\"count\":2.5}"
            });
            Assert.NotNull(mergedSchema);
            string mergedStr = mergedSchema!.ToJsonString();
            Assert.Contains("[\"string\",\"null\"]", mergedStr);
            Assert.Contains("\"number\"", mergedStr);

            // CLI validation errors.
            Assert.Equal(ExitCodes.Usage, RunCli(null, "map", "ftp://bad.example").Code);
            Assert.Equal(ExitCodes.Usage, RunCli(null, "map", $"http://127.0.0.1:{port}/", "--depth", "9").Code);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serveTask;
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }

    // ---- #17: Multi-Call Binary Dispatch ----

    [Fact]
    public void MultiCall_dispatch_resolves_certapi_subcommand_aliases_without_duplication()
    {
        Assert.Equal(new[] { "mitm", "--check" }, CliApp.ResolveMultiCallArgs(@"C:\tools\certapi-mitm.exe", new[] { "--check" }));
        Assert.Equal(new[] { "daemon", "status" }, CliApp.ResolveMultiCallArgs("/usr/local/bin/certapi-daemon", new[] { "status" }));
        Assert.Equal(new[] { "mitm", "--check" }, CliApp.ResolveMultiCallArgs("certapi-mitm.exe", new[] { "mitm", "--check" }));
        Assert.Equal(new[] { "send", "https://a" }, CliApp.ResolveMultiCallArgs("certapi.exe", new[] { "send", "https://a" }));
        Assert.Equal(new[] { "--help" }, CliApp.ResolveMultiCallArgs("certapi-unknown.exe", new[] { "--help" }));
    }

    // ---- #19: Cross-Platform Hardware PKI Provider Registry ----

    [Fact]
    public void CertificateProviderRegistry_probes_providers_and_cli_certs_providers_emits_json()
    {
        var registry = new CertificateProviderRegistry();
        var probed = registry.ProbeAll();
        Assert.Equal(4, probed.Count);
        Assert.Contains(probed, p => p.Id == "windows-store" && p.Available == OperatingSystem.IsWindows());
        Assert.Contains(probed, p => p.Id == "pkcs11");
        Assert.Contains(probed, p => p.Id == "macos-keychain" && p.Available == OperatingSystem.IsMacOS());
        Assert.Contains(probed, p => p.Id == "tpm2");

        // Relative or nonexistent PKCS#11 path must never load or throw.
        var badPkcs = new Pkcs11CertificateProvider("relative-untrusted.dll");
        Assert.False(badPkcs.IsAvailable);
        Assert.Null(badPkcs.ResolvedModulePath);

        var cliJson = RunCli(null, "certs", "--providers", "--json");
        Assert.Equal(ExitCodes.Ok, cliJson.Code);
        using var doc = JsonDocument.Parse(cliJson.Out);
        Assert.Equal(4, doc.RootElement.GetArrayLength());

        var cliText = RunCli(null, "certs", "--providers");
        Assert.Equal(ExitCodes.Ok, cliText.Code);
        Assert.Contains("windows-store", cliText.Out);
        Assert.Contains("pkcs11", cliText.Out);
    }

    private static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }
}
