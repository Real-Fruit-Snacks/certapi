using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi guard</c>: continuous mTLS and API posture monitor exposing Prometheus
/// <c>/metrics</c>, JSON <c>/health</c>, HDR-histogram latency SLOs, certificate expiry alerts,
/// and webhook notifications.</summary>
public static class GuardCommand
{
    public const string Help = """
        Usage: certapi guard [<url>...] [options]

        Continuously probes one or more endpoints for HTTP availability, HDR-histogram latency SLOs,
        and server certificate expiry countdowns, optionally serving Prometheus /metrics and JSON
        /health plus firing webhook alerts on state transitions.

          <url>...                 One or more target URLs to monitor
          --targets <file>         JSON file describing an array of GuardTargetConfig objects
          --interval <seconds>     Seconds between probe cycles (default: 30)
          --expected-status <code> Expected HTTP status code for positional URLs (default: 200)
          --slo-ms <ms>            Maximum allowed latency in ms before SLO breach (default: 2000)
          --cert-warn-days <n>     Warn when server TLS cert expires within N days (default: 30)
          --cert <thumb|subject>   Client certificate from the Windows store
          --store <location>       CurrentUser (default) or LocalMachine
          --insecure               Ignore upstream server certificate errors
          --listen-port <n>        Start local HTTP /metrics (Prometheus) and /health server on port N
          --webhook <url>          POST JSON alert payload on target health transitions
          --once                   Run one probe pass, print summary, and exit (0 if all healthy, 1 otherwise)
          --prometheus             Print Prometheus text exposition metrics to stdout (with --once)
          --json                   Print JSON summary to stdout (with --once)

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi guard https://api.example.com/health --once --json
          certapi guard https://api.example.com/health --interval 15 --listen-port 9108 --webhook https://hooks.corp/alert
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? targetsFile = args.Value("--targets");
        string? intervalRaw = args.Value("--interval");
        string? expectedRaw = args.Value("--expected-status");
        string? sloRaw = args.Value("--slo-ms");
        string? warnDaysRaw = args.Value("--cert-warn-days");
        string? certSelector = args.Value("--cert");
        string store = args.Value("--store") ?? "CurrentUser";
        bool insecure = args.Flag("--insecure");
        string? listenPortRaw = args.Value("--listen-port");
        string? webhook = args.Value("--webhook");
        bool once = args.Flag("--once");
        bool prometheus = args.Flag("--prometheus");
        bool json = args.Flag("--json");

        var positionals = args.Positionals();

        int intervalSec = 30;
        if (intervalRaw is not null && (!int.TryParse(intervalRaw, out intervalSec) || intervalSec <= 0))
            throw new CliUsageException($"--interval expects a positive integer, got '{intervalRaw}'.");
        int expectedStatus = 200;
        if (expectedRaw is not null && (!int.TryParse(expectedRaw, out expectedStatus) || expectedStatus < 100 || expectedStatus > 599))
            throw new CliUsageException($"--expected-status expects 100–599, got '{expectedRaw}'.");
        double sloMs = 2000;
        if (sloRaw is not null && (!double.TryParse(sloRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out sloMs) || !double.IsFinite(sloMs) || sloMs < 0))
            throw new CliUsageException($"--slo-ms expects a finite non-negative number, got '{sloRaw}'.");
        if (!store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase) &&
            !store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException($"--store expects CurrentUser or LocalMachine, got '{store}'.");
        int warnDays = 30;
        if (warnDaysRaw is not null && (!int.TryParse(warnDaysRaw, out warnDays) || warnDays < 0))
            throw new CliUsageException($"--cert-warn-days expects a non-negative integer, got '{warnDaysRaw}'.");
        int? listenPort = null;
        if (listenPortRaw is not null)
        {
            if (!int.TryParse(listenPortRaw, out int lp) || lp < 0 || lp > 65535)
                throw new CliUsageException($"--listen-port expects 0–65535, got '{listenPortRaw}'.");
            listenPort = lp;
        }

        var targets = new List<GuardTargetConfig>();
        if (!string.IsNullOrWhiteSpace(targetsFile))
        {
            try { targets.AddRange(PostureGuard.LoadTargetsFromFile(targetsFile)); }
            catch (Exception ex) { throw new CliDataException($"Could not read --targets '{targetsFile}': {ex.Message}"); }
        }
        foreach (var url in positionals)
        {
            targets.Add(new GuardTargetConfig
            {
                Name = url,
                Url = url,
                ExpectedStatus = expectedStatus,
                MaxLatencyMs = sloMs,
                CertWarnDays = warnDays
            });
        }
        if (targets.Count == 0)
            throw new CliUsageException("guard needs at least one <url> or --targets <file>.\n" + Help);

        if (services.SafeMode)
        {
            if (!string.IsNullOrWhiteSpace(webhook))
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("guard --webhook (sends HTTP POST alerts)"));
            foreach (var t in targets)
                if (SafeModePolicy.DescribeHttpBlock(t.Method) is { } safeBlock)
                    throw new CliUsageException($"guard target '{t.Name}': {safeBlock}");
        }

        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(certSelector))
        {
            bool machine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
            var certs = services.ListCertificates(machine);
            try
            {
                var hit = certs.FirstOrDefault(c =>
                    c.Thumbprint.Equals(certSelector, StringComparison.OrdinalIgnoreCase) ||
                    c.Subject.Contains(certSelector, StringComparison.OrdinalIgnoreCase))
                    ?? throw new CliUsageException($"--cert '{certSelector}' matched no client certificate in {store}.");
                cert = services.Own(services.FindCertificate(hit.Thumbprint)
                    ?? throw new CliUsageException($"--cert '{certSelector}' could not be opened from {store}."));
            }
            finally { foreach (var c in certs) c.Certificate?.Dispose(); }
        }

        var state = CliWorkspace.Load(null, services.LiveStatePath);
        var trust = new TrustPredicates(state);
        var transport = new TransportOptions { IgnoreServerCertificateErrors = insecure, Retries = 0 };

        var guard = new PostureGuard(services.Client, targets, cert, transport, host => trust.For(host), webhook);
        try
        {
            if (listenPort is { } port)
            {
                guard.StartMetricsServer(port);
                stderr.WriteLine($"guard metrics listening on http://127.0.0.1:{guard.MetricsPort}/metrics (/health)");
            }

            if (once)
            {
                var summary = guard.ProbeOnceAsync(services.Cancel).GetAwaiter().GetResult();
                if (prometheus) stdout.Write(guard.FormatPrometheusMetrics());
                else if (json) stdout.WriteLine(guard.FormatSummaryJson());
                else PrintHuman(summary, stdout);
                return summary.AllHealthy ? ExitCodes.Ok : ExitCodes.Failure;
            }

            while (!services.Cancel.IsCancellationRequested)
            {
                try
                {
                    var summary = guard.ProbeOnceAsync(services.Cancel).GetAwaiter().GetResult();
                    PrintHuman(summary, stdout);
                    stdout.Flush();
                    Task.Delay(TimeSpan.FromSeconds(intervalSec), services.Cancel).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException) { break; }
            }
            return ExitCodes.Ok;
        }
        finally
        {
            guard.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void PrintHuman(GuardSummary summary, TextWriter stdout)
    {
        foreach (var t in summary.Targets)
        {
            string stateLabel = t.Healthy ? "UP  " : "DOWN";
            string certInfo = t.CertExpiryDays is { } d ? $" cert={d:F0}d" : "";
            string errInfo = t.LastError is not null ? $" err={t.LastError}" : "";
            stdout.WriteLine($"[{summary.GeneratedUtc:HH:mm:ss}] {stateLabel} {t.Name}  http={t.LastStatusCode?.ToString() ?? "-"}  p50={t.P50Ms:F1}ms p95={t.P95Ms:F1}ms{certInfo}{errInfo}");
        }
    }
}
