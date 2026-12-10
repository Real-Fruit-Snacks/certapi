using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ApiTester.Cli;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

public sealed class MoonshotPhaseSixteenTests
{
    private static CliServices CreateServices(ApiClient? client = null) => new()
    {
        Client = client ?? new ApiClient(),
        WorkingDirectory = Path.GetTempPath(),
        UserConfigPath = null,
        LiveStatePath = Path.Combine(Path.GetTempPath(), "certapi-p16-" + Guid.NewGuid().ToString("N") + ".json"),
        ListCertificates = _ => [],
        FindCertificate = _ => null,
        IsGuiRunning = () => false
    };

    [Theory]
    [InlineData(0, false)]
    [InlineData(2, false)]
    [InlineData(5, true)]
    [InlineData(6, false)]
    [InlineData(8, true)]
    public void DoctorSealSvg_renders_valid_presentation_only_svg_for_any_stage_count(int stageCount, bool lightTheme)
    {
        string[] names = ["url", "proxy", "dns", "tcp", "tunnel", "tls", "http", "cors"];
        var stages = new List<DoctorStage>();
        for (int i = 0; i < stageCount; i++)
        {
            bool ok = !(stageCount == 2 && i == 1);
            var details = names[i] == "tls"
                ? new[] { "client certificate presented: CN=svc-prod" }
                : new[] { "ok detail" };
            string summary = names[i] == "http" ? "HTTP 200 OK" : $"{names[i]} ok";
            stages.Add(ok
                ? DoctorStage.Pass(names[i], summary, TimeSpan.FromMilliseconds(10 + i * 5), details)
                : DoctorStage.Fail(names[i], "connection refused", TimeSpan.FromMilliseconds(15), details, "check firewall"));
        }

        var report = new DoctorReport("https://user:secretpw@api.example.com/v1?api_key=TOPSECRET", stages);
        string svg = DoctorSealSvg.Render(report, lightTheme);

        // Must parse cleanly as strict XML
        var doc = XDocument.Parse(svg);
        Assert.Equal("svg", doc.Root?.Name.LocalName);

        // Zero <style> blocks and zero inline style="..." attributes (strict CSP compatibility)
        Assert.DoesNotContain("<style", svg, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("style=", svg, StringComparison.OrdinalIgnoreCase);

        // Theme palette check
        Assert.Contains(lightTheme ? "#F5F7F9" : "#050507", svg);

        // Secret redaction check
        Assert.DoesNotContain("secretpw", svg);
        Assert.DoesNotContain("TOPSECRET", svg);

        // Client cert indicator when TLS stage reports a client cert
        if (stageCount >= 6)
            Assert.Contains("MTLS", svg);
    }

    [Fact]
    public async Task DoctorSealSvg_does_not_stamp_mtls_on_plain_https_and_stamps_err_on_timeout()
    {
        // Real plain HTTPS handshake with NO client certificate must NEVER stamp MTLS
        using var serverCert = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("localhost");
        await using var httpsMock = MockServer.Start(0, MockTlsMode.Https, serverCert);
        var realReport = await ConnectionDoctor.RunAsync(
            $"{httpsMock.BaseUrl}ok",
            clientCertificate: null,
            storeCertificates: [],
            options: new TransportOptions { IgnoreServerCertificateErrors = true });

        string realSvg = DoctorSealSvg.Render(realReport, lightTheme: false);
        Assert.DoesNotContain(">MTLS<", realSvg);
        Assert.Contains(">200<", realSvg);

        // Timeout summary containing "100 s" must stamp ERR, not "100"
        var timeoutReport = new DoctorReport("https://api.example.com/slow",
            [DoctorStage.Fail("http", "request failed — no HTTP answer within 100 s", TimeSpan.FromSeconds(100))]);
        string timeoutSvg = DoctorSealSvg.Render(timeoutReport, lightTheme: false);
        Assert.Contains(">ERR<", timeoutSvg);
        Assert.DoesNotContain(">100<", timeoutSvg);

        // HTTP/3 status without reason phrase and QUIC client cert detection
        var h3Report = new DoctorReport("https://api.example.com/h3",
            [
                DoctorStage.Pass("quic", "handshake succeeded (Tls13, alpn h3)", TimeSpan.FromMilliseconds(22), ["client certificate: CN=h3-client"]),
                DoctorStage.Pass("http", "HTTP/3 200", TimeSpan.FromMilliseconds(12))
            ]);
        string h3Svg = DoctorSealSvg.Render(h3Report, lightTheme: true);
        Assert.Contains(">200<", h3Svg);
        Assert.Contains(">MTLS<", h3Svg);
    }

    [Fact]
    public void HtmlReportBuilder_redacts_alg_none_jwts_headers_non_http_urls_json_secrets_and_sanitizes_custom_tones()
    {
        const string algNoneJwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyMTIzIn0.";
        string customHtml = HtmlReportBuilder.RenderCustom(
            title: "Custom Report",
            subtitle: "wss://bob:wsPass99@stream.test/ws?token=WSTOK88",
            cards: [("Risk", "Cookie: sid=COOKIE_SECRET_77", "\" onclick=\"alert(1)")],
            columns: ["Status", "Item", "Evidence"],
            rows:
            [
                new HtmlReportRow("[x]", false, "fail", ["X-Api-Key: API_KEY_555", $"alg-none={algNoneJwt}"],
                    "socks5://proxyu:proxyPass44@proxy.corp:1080\n{\"client_secret\": \"CSEC_333\"}\npassword=PW_222")
            ]);

        Assert.DoesNotContain("onclick=", customHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("wsPass99", customHtml);
        Assert.DoesNotContain("WSTOK88", customHtml);
        Assert.DoesNotContain("COOKIE_SECRET_77", customHtml);
        Assert.DoesNotContain("API_KEY_555", customHtml);
        Assert.DoesNotContain("eyJzdWIiOiJ1c2VyMTIzIn0", customHtml);
        Assert.DoesNotContain("proxyPass44", customHtml);
        Assert.DoesNotContain("CSEC_333", customHtml);
        Assert.DoesNotContain("PW_222", customHtml);

        // Audit Low-severity finding goes into filter bucket "fail" so "Issues / Fail" reveals it
        var lowAudit = new SecurityAuditReport("https://api.test", DateTime.UtcNow, 200, "Tls13", null,
            [new AuditFinding("CERTAPI-HDR-002", "Missing X-Content-Type-Options", AuditSeverity.Low, "detail", "fix", "https://api.test")]);
        string auditHtml = HtmlReportBuilder.RenderAudit(lowAudit);
        Assert.Contains("data-bucket=\"fail\"", auditHtml);
    }

    [Fact]
    public void HtmlReportBuilder_enforces_exact_csp_hashes_xss_neutralization_and_secret_redaction()
    {
        const string xssPayload = "</script><img src=x onerror=alert(1)>";
        const string fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        var doctor = new DoctorReport(
            Url: "javascript:alert(1)",
            Stages:
            [
                DoctorStage.Fail(
                    "url",
                    $"Bad target {xssPayload}",
                    TimeSpan.FromMilliseconds(4),
                    [
                        $"Authorization: Bearer super-secret-bearer-token-999",
                        $"Token leak: {fakeJwt}",
                        "Redirect https://alice:myPass123@api.corp.test/cb?api_key=APIKEY_XYZ&token=TOK_ABC"
                    ],
                    $"Fix {xssPayload}")
            ]);

        string html = HtmlReportBuilder.RenderDoctor(doctor, new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero), "3.0.0");

        // 1. Exact SHA-256 CSP hash verification
        var cspMatch = Regex.Match(html, @"<meta http-equiv=""Content-Security-Policy"" content=""([^""]+)"">");
        Assert.True(cspMatch.Success, "CSP meta tag missing");
        string csp = System.Net.WebUtility.HtmlDecode(cspMatch.Groups[1].Value);

        var styleHashMatch = Regex.Match(csp, @"style-src 'sha256-([^']+)'");
        var scriptHashMatch = Regex.Match(csp, @"script-src 'sha256-([^']+)'");
        Assert.True(styleHashMatch.Success);
        Assert.True(scriptHashMatch.Success);

        var styleContent = Regex.Match(html, @"<style>([\s\S]*?)</style>").Groups[1].Value;
        var scriptContent = Regex.Match(html, @"<script>([\s\S]*?)</script>").Groups[1].Value;
        Assert.Equal(styleHashMatch.Groups[1].Value, Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(styleContent))));
        Assert.Equal(scriptHashMatch.Groups[1].Value, Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(scriptContent))));

        // 2. XSS neutralization & http(s)-only href guard
        Assert.DoesNotContain(xssPayload, html, StringComparison.Ordinal);
        Assert.DoesNotContain("<img src=x", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("href=\"javascript:", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onclick=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("style=\"", html, StringComparison.OrdinalIgnoreCase);

        // 3. Secret redaction
        Assert.DoesNotContain("super-secret-bearer-token-999", html, StringComparison.Ordinal);
        Assert.DoesNotContain("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", html, StringComparison.Ordinal);
        Assert.DoesNotContain("myPass123", html, StringComparison.Ordinal);
        Assert.DoesNotContain("APIKEY_XYZ", html, StringComparison.Ordinal);
        Assert.DoesNotContain("TOK_ABC", html, StringComparison.Ordinal);

        // 4. Cyclorama Dawn v2.3.2 & zero-CDN invariants
        Assert.Contains("data-theme=\"dark\"", html);
        Assert.Contains("content=\"dark\"", html);
        Assert.Contains("[data-theme=\"light\"]", html);
        Assert.DoesNotContain("in oklch", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("window.alert", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("window.confirm", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("window.prompt", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("https://fonts.", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/fonts/", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Cli_doctor_run_bench_and_audit_emit_html_reports()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        using var client = new ApiClient();
        string tempDir = Path.Combine(Path.GetTempPath(), "certapi-p16-cli-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            // 1. doctor --html-report
            string doctorHtml = Path.Combine(tempDir, "doctor.html");
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["doctor", $"{mock.BaseUrl}ok?api_key=SECRET_DOC", "--html-report", doctorHtml],
                    stdout, stderr, services: CreateServices(client));
                Assert.Equal(ExitCodes.Ok, exit);
                Assert.True(File.Exists(doctorHtml));
                string content = File.ReadAllText(doctorHtml);
                Assert.Contains("Doctor Diagnostic Report", content);
                Assert.Contains("data:image/svg+xml;base64,", content);
                Assert.DoesNotContain("SECRET_DOC", content);
            }

            // 2. run --html-report
            string wsPath = Path.Combine(tempDir, "suite.json");
            var st = new AppState();
            st.Collections.Add(new CollectionNode
            {
                Name = "smoke",
                IsFolder = true,
                Children =
                {
                    new CollectionNode
                    {
                        Name = "Health",
                        IsFolder = false,
                        Request = new RequestModel { Method = "GET", BaseUrl = mock.BaseUrl, Path = "ok?token=SECRET_RUN" }
                    }
                }
            });
            st.SaveTo(wsPath);

            string runHtml = Path.Combine(tempDir, "run.html");
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["run", "--all", "--workspace", wsPath, "--no-record", "--html-report", runHtml],
                    stdout, stderr, services: CreateServices(client));
                Assert.Equal(ExitCodes.Ok, exit);
                Assert.True(File.Exists(runHtml));
                string content = File.ReadAllText(runHtml);
                Assert.Contains("Suite Run Report", content);
                Assert.Contains("smoke/Health", content);
                Assert.DoesNotContain("SECRET_RUN", content);
            }

            // 3. bench --html-report
            string benchHtml = Path.Combine(tempDir, "bench.html");
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["bench", $"{mock.BaseUrl}ok?api_key=SECRET_BENCH", "-n", "4", "-c", "2", "--html-report", benchHtml],
                    stdout, stderr, services: CreateServices(client));
                Assert.Equal(ExitCodes.Ok, exit);
                Assert.True(File.Exists(benchHtml));
                string content = File.ReadAllText(benchHtml);
                Assert.Contains("Benchmark Latency Report", content);
                Assert.Contains("data:image/svg+xml;base64,", content);
                Assert.DoesNotContain("SECRET_BENCH", content);
            }

            // 4. audit --html-report
            string auditHtml = Path.Combine(tempDir, "audit.html");
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["audit", $"{mock.BaseUrl}ok?token=SECRET_AUDIT", "--no-legacy-tls-probe", "--html-report", auditHtml],
                    stdout, stderr, services: CreateServices(client));
                Assert.Equal(ExitCodes.Ok, exit);
                Assert.True(File.Exists(auditHtml));
                string content = File.ReadAllText(auditHtml);
                Assert.Contains("Security Audit Report", content);
                Assert.Contains("CERTAPI-TLS-001", content);
                Assert.DoesNotContain("SECRET_AUDIT", content);
            }
        }
        finally { try { Directory.Delete(tempDir, true); } catch { } }
    }
}
