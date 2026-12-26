using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi audit</c>: one-command CI security scanner for mTLS APIs checking TLS
/// posture, certificate expiry, mTLS enforcement, TRACE/CORS/JWT integrity, and BOLA/IDOR
/// identity-swap diffs, outputting human reports, JSON, or SARIF 2.1.0.</summary>
public static class AuditCommand
{
    public static string Help => HelpText.For("audit");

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
        if (!Uri.TryCreate(positionals[0], UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
            throw new CliUsageException($"'{MarkdownSecrets.RedactUrl(positionals[0])}' is not an absolute http(s) URL.");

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
        CertificateFileOptions.Require(certFile, certPass);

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

        var state = CliWorkspace.LoadLight(null, services.LiveStatePath);
        var trust = new TrustPredicates(state).For(TokenService.HostOf(positionals[0]));
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method, headers) is { } overrideBlock)
            throw new CliUsageException(overrideBlock);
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
        // The advice for an untrusted server names every option there is, and audit has no --ca-file.
        report = report with
        {
            Findings = report.Findings.Select(f => f with
            {
                Detail = f.Detail.Replace("use --ca-file, `certapi trust add`", "use `certapi trust add`", StringComparison.Ordinal)
            }).ToList()
        };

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
            if (report.RedirectsTo is { } elsewhere)
                stdout.WriteLine($"  It redirects to {elsewhere}, which was not audited.");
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

        // With or without --fail-on: when the endpoint did not answer, nothing was audited.
        if (report.BaselineStatus is null) return ExitCodes.Failure;
        return failOn is { } threshold && report.HasSeverityAtOrAbove(threshold) ? ExitCodes.Failure : ExitCodes.Ok;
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
