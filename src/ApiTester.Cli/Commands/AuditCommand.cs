using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi audit</c>: one-command CI security scanner for mTLS APIs checking TLS
/// posture, certificate expiry, mTLS enforcement, TRACE/CORS/JWT integrity, and BOLA/IDOR
/// identity-swap diffs, outputting human reports, JSON, or SARIF 2.1.0.</summary>
public static class AuditCommand
{
    public const string Help = """
        Usage: certapi audit <url> [options]

        Audits an API endpoint for TLS/mTLS, security header, CORS, JWT, and BOLA/IDOR posture,
        emitting human-readable output, JSON (--json), or GitHub Code Scanning SARIF 2.1.0 (--sarif).

          <url>                    Target URL to audit
          -X, --method <METHOD>    HTTP method (default: GET)
          -H, --header <K: V>      Extra request header (repeatable)
          --cert <thumb|subject>   Client certificate from the Windows store
          --store <location>       CurrentUser (default) or LocalMachine
          --cert-file <path>       Client certificate from a file (.pfx/.pem)
          --cert-password <pw>     Password for --cert-file
          --insecure               Ignore upstream server certificate errors
          --origin <origin>        Test CORS reflection / wildcard-with-credentials for this Origin
          --token <jwt>            Bearer JWT to inspect (and test with --probe-jwt)
          --probe-jwt              Actively probe alg=none and stripped-signature JWT acceptance
          --swap-token <jwt>       BOLA/IDOR diff: replay with this second bearer token
          --swap-cert <sel>        BOLA/IDOR diff: replay with this second client certificate
          --cert-warn-days <n>     Flag server certificates expiring within N days (default: 30)
          --no-legacy-tls-probe    Skip active TLS 1.0/1.1 downgrade probe
          --probe-pq               Actively probe TLS 1.3 Post-Quantum X25519MLKEM768 (0x11ec) support
          --sarif <file>           Write SARIF 2.1.0 report to this file
          --html-report <file>     Write a self-contained offline Cyclorama Dawn HTML5 security report
          --fail-on <severity>     Exit non-zero if any finding is at or above: info, low, medium, high, critical
          --json                   Print machine-readable JSON report to stdout

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi audit https://api.example.com/v1/orders --cert "CN=svc" --sarif audit.sarif --fail-on high
          certapi audit https://api.example.com/v1/profile --token "$JWT_A" --swap-token "$JWT_B"
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string method = (args.Value("-X", "--method") ?? "GET").ToUpperInvariant();
        var rawHeaders = args.Values("-H", "--header");
        string? certSelector = args.Value("--cert");
        string store = args.Value("--store") ?? "CurrentUser";
        string? certFile = args.Value("--cert-file");
        string? certPass = args.Value("--cert-password");
        bool insecure = args.Flag("--insecure");
        string? origin = args.Value("--origin");
        string? token = args.Value("--token");
        bool probeJwt = args.Flag("--probe-jwt");
        string? swapToken = args.Value("--swap-token");
        string? swapCertSel = args.Value("--swap-cert");
        string? warnDaysRaw = args.Value("--cert-warn-days");
        bool skipLegacyProbe = args.Flag("--no-legacy-tls-probe");
        bool probePq = args.Flag("--probe-pq");
        string? sarifPath = args.Value("--sarif");
        string? htmlReport = args.Value("--html-report");
        string? failOnRaw = args.Value("--fail-on");
        bool json = args.Flag("--json");

        var positionals = args.Positionals();
        if (positionals.Count != 1)
            throw new CliUsageException("audit expects exactly one target <url>.\n" + Help);

        if (services.SafeMode)
        {
            if (SafeModePolicy.DescribeHttpBlock(method) is { } safeBlock)
                throw new CliUsageException(safeBlock);
            if (probeJwt)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("audit --probe-jwt"));
            if (!string.IsNullOrWhiteSpace(swapToken))
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("audit --swap-token"));
            if (!string.IsNullOrWhiteSpace(swapCertSel))
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("audit --swap-cert"));
            if (probePq)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("audit --probe-pq"));
        }

        int warnDays = 30;
        if (warnDaysRaw is not null && (!int.TryParse(warnDaysRaw, out warnDays) || warnDays < 0))
            throw new CliUsageException($"--cert-warn-days expects a non-negative integer, got '{warnDaysRaw}'.");

        AuditSeverity? failOn = null;
        if (failOnRaw is not null)
        {
            failOn = failOnRaw.Trim().ToLowerInvariant() switch
            {
                "info" => AuditSeverity.Info,
                "low" => AuditSeverity.Low,
                "medium" => AuditSeverity.Medium,
                "high" => AuditSeverity.High,
                "critical" => AuditSeverity.Critical,
                _ => throw new CliUsageException($"--fail-on expects info, low, medium, high, or critical, got '{failOnRaw}'.")
            };
        }

        if (!store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase) &&
            !store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException($"--store expects CurrentUser or LocalMachine, got '{store}'.");

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var raw in rawHeaders)
        {
            int idx = raw.IndexOf(':');
            if (idx <= 0) throw new CliUsageException($"Malformed header '{raw}' (expected 'Name: Value').");
            headers.Add(new(raw[..idx].Trim(), raw[(idx + 1)..].Trim()));
        }

        if (!string.IsNullOrWhiteSpace(certFile) && !string.IsNullOrWhiteSpace(certSelector))
            throw new CliUsageException("Pass either --cert or --cert-file, not both.");

        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(certFile))
        {
            try { cert = services.Own(CertificateFileLoader.Load(certFile, certPass, keyPath: null)); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
        }
        else if (!string.IsNullOrWhiteSpace(certSelector))
            cert = services.Own(ResolveStoreCertRequired(certSelector, "--cert", store, services));

        X509Certificate2? swapCert = !string.IsNullOrWhiteSpace(swapCertSel)
            ? services.Own(ResolveStoreCertRequired(swapCertSel, "--swap-cert", store, services))
            : null;

        var state = CliWorkspace.Load(null, services.LiveStatePath);
        var trust = new TrustPredicates(state).For(TokenService.HostOf(positionals[0]));
        var req = new ApiRequest { Method = new HttpMethod(method), Url = positionals[0], Headers = headers };
        var transport = new TransportOptions { IgnoreServerCertificateErrors = insecure, Retries = 0 };
        var auditOpts = new SecurityAuditOptions(
            Origin: origin,
            BearerToken: token,
            ProbeJwtBypass: probeJwt,
            SwapBearerToken: swapToken,
            SwapClientCert: swapCert,
            CertExpiryWarnDays: warnDays,
            ProbeLegacyTls: !skipLegacyProbe && !services.SafeMode,
            ProbePostQuantum: probePq && !services.SafeMode,
            SafeMode: services.SafeMode);

        var report = SecurityAudit.RunAsync(services.Client, req, cert, transport, auditOpts, trust, services.Cancel)
            .GetAwaiter().GetResult();

        if (!string.IsNullOrWhiteSpace(sarifPath))
        {
            string version = CliApp.ProductVersion;
            File.WriteAllText(sarifPath, SarifWriter.Write(report, version));
            stderr.WriteLine($"SARIF 2.1.0 report written to {sarifPath}");
        }
        if (!string.IsNullOrWhiteSpace(htmlReport))
            HtmlReportOutput.Write(htmlReport, HtmlReportBuilder.RenderAudit(report, DateTimeOffset.UtcNow, CliApp.ProductVersion), stderr);

        if (json)
        {
            stdout.WriteLine(SecurityAudit.SerializeJson(report));
        }
        else
        {
            stdout.WriteLine($"Security Audit: {report.TargetUrl} (HTTP {report.BaselineStatus?.ToString() ?? "ERR"}, TLS {report.TlsProtocol ?? "none"})");
            if (report.Findings.Count == 0)
            {
                stdout.WriteLine("  No findings.");
            }
            else
            {
                foreach (var f in report.Findings)
                {
                    stdout.WriteLine($"  [{f.Severity.ToString().ToUpperInvariant(),-8}] {f.RuleId} — {f.Title}");
                    stdout.WriteLine($"             {f.Detail}");
                    stdout.WriteLine($"             Fix: {f.Recommendation}");
                }
            }
        }

        if (failOn is { } threshold && report.HasSeverityAtOrAbove(threshold))
            return ExitCodes.Failure;
        return ExitCodes.Ok;
    }

    private static X509Certificate2 ResolveStoreCertRequired(string selector, string flagName, string store, CliServices services)
    {
        bool machine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        var certs = services.ListCertificates(machine);
        try
        {
            var hit = certs.FirstOrDefault(c =>
                c.Thumbprint.Equals(selector, StringComparison.OrdinalIgnoreCase) ||
                c.Subject.Contains(selector, StringComparison.OrdinalIgnoreCase))
                ?? throw new CliUsageException($"{flagName} '{selector}' matched no client certificate in {store}.");
            return services.FindCertificate(hit.Thumbprint)
                ?? throw new CliUsageException($"{flagName} '{selector}' could not be opened from {store}.");
        }
        finally
        {
            foreach (var c in certs) c.Certificate?.Dispose();
        }
    }
}
