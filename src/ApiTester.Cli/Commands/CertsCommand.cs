using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class CertsCommand
{
    public const string Help = """
        Usage: certapi certs [--filter <text>] [--store CurrentUser|LocalMachine]
                             [--valid-only] [--client-auth-only]
                             [--expiring-within <days> [--fail]] [--json]
               certapi certs --inspect <thumb|subject> [--store CurrentUser|LocalMachine]
                             [--check-revocation] [--json]
               certapi certs --inspect-file <path> [--cert-password <pw>] [--key-file <path>]
                             [--check-revocation] [--json]
               certapi certs --providers [--pkcs11-module <path>] [--json]
               certapi certs --health [--target <url|@file>]... [--store CurrentUser|LocalMachine]
                             [--warn-days <n>] [--fail-days <n>] [--concurrency <n>]
                             [--check-revocation] [--ca-file <pem>] [--insecure]
                             [--workspace <file>] [--json | --prometheus] [--html-report <file>]

        Lists client certificates from the Windows store (subject, thumbprint, expiry,
        client-auth EKU), inspects one certificate in detail without needing openssl, or runs
        the Fleet Certificate Health Radar (--health) across your store and remote TLS endpoints.

          --filter <text>            Substring-match subject, issuer, or thumbprint
          --store <location>         CurrentUser (default); LocalMachine searches both stores
          --valid-only               Hide already-expired certificates
          --client-auth-only         Show only certificates carrying the Client Authentication EKU
          --expiring-within <days>   Show only certificates expired or expiring within <days> days
          --fail                     With --expiring-within: exit 1 when any matching certificate is found
          --inspect <thumb|subject>  Show full X.509 details for one store certificate
          --inspect-file <path>      Show full X.509 details for a .pfx/.p12/.pem/.crt/.cer file
          --cert-password <pw>       Password for an encrypted .pfx/.p12 file with --inspect-file
          --key-file <path>          Separate private key file for a PEM file with --inspect-file
          --check-revocation         Check online OCSP/CRL revocation when inspecting or auditing health
          --providers                List available OS and hardware PKI providers (Windows Store, PKCS#11, Keychain, TPM 2.0)
          --pkcs11-module <path>     Probe an explicit local PKCS#11 module path with --providers
          --health                   Run the Fleet Certificate Health Radar on store certs and any --target URLs
          --target <url|@file>       Remote TLS endpoint URL or @file list for --health (repeatable)
          --warn-days <n>            Warn threshold in days for --health (default: 30)
          --fail-days <n>            Fail threshold in days for --health (default: 14; exits 1 on violation)
          --concurrency <n>          Max parallel endpoint probes for --health (default: 8)
          --ca-file <pem>            Extra trusted root CA PEM/DER file for --health (repeatable)
          --insecure                 Ignore server trust chain errors for --health endpoint probes
          --workspace <file>         Workspace file supplying pinned TrustedServerCerts for --health
          --prometheus               Emit Prometheus exposition metrics for --health
          --html-report <file>       Write a self-contained Cyclorama Dawn HTML5 health report for --health
          --json                     Emit JSON instead of text

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi certs
          certapi certs --store LocalMachine --valid-only
          certapi certs --expiring-within 30 --fail
          certapi certs --inspect "CN=My Client"
          certapi certs --inspect-file .\client.pfx --cert-password secret
          certapi certs --json
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? filter = args.Value("--filter");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool json = args.Flag("--json");
        bool validOnly = args.Flag("--valid-only");
        bool clientAuthOnly = args.Flag("--client-auth-only");
        string? expiringRaw = args.Value("--expiring-within");
        bool fail = args.Flag("--fail");
        string? inspectQuery = args.Value("--inspect");
        string? inspectFile = args.Value("--inspect-file");
        string? certPassword = args.Value("--cert-password");
        string? keyFile = args.Value("--key-file");
        bool checkRevocation = args.Flag("--check-revocation");
        bool showProviders = args.Flag("--providers");
        string? pkcs11Module = args.Value("--pkcs11-module");
        bool health = args.Flag("--health");
        var targetSpecs = args.Values("--target");
        string? warnDaysRaw = args.Value("--warn-days");
        string? failDaysRaw = args.Value("--fail-days");
        string? concurrencyRaw = args.Value("--concurrency");
        var caFiles = args.Values("--ca-file");
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool prometheus = args.Flag("--prometheus");
        string? htmlReport = args.Value("--html-report");
        if (args.Positionals().Count > 0) throw new CliUsageException(Help);

        bool anyHealthOnly = targetSpecs.Count > 0 || warnDaysRaw is not null || failDaysRaw is not null ||
            concurrencyRaw is not null || caFiles.Count > 0 || prometheus || htmlReport is not null;
        if (anyHealthOnly && !health)
            throw new CliUsageException("--target, --warn-days, --fail-days, --concurrency, --ca-file, --prometheus, and --html-report on 'certs' require --health.");

        if (pkcs11Module is not null && !showProviders)
            throw new CliUsageException("--pkcs11-module on 'certs' requires --providers.");

        if (health)
        {
            if (showProviders || inspectQuery is not null || inspectFile is not null ||
                filter is not null || validOnly || clientAuthOnly || expiringRaw is not null || fail ||
                certPassword is not null || keyFile is not null)
                throw new CliUsageException("--health cannot be combined with listing, --providers, or --inspect flags.");
            if (json && prometheus)
                throw new CliUsageException("--json and --prometheus are mutually exclusive.");

            int warnDays = 30;
            if (warnDaysRaw is not null && (!int.TryParse(warnDaysRaw, out warnDays) || warnDays < 0))
                throw new CliUsageException($"--warn-days expects a non-negative integer, got '{warnDaysRaw}'.");
            int failDays = 14;
            if (failDaysRaw is not null && (!int.TryParse(failDaysRaw, out failDays) || failDays < 0))
                throw new CliUsageException($"--fail-days expects a non-negative integer, got '{failDaysRaw}'.");
            int concurrency = 8;
            if (concurrencyRaw is not null && (!int.TryParse(concurrencyRaw, out concurrency) || concurrency < 1 || concurrency > 64))
                throw new CliUsageException($"--concurrency expects an integer between 1 and 64, got '{concurrencyRaw}'.");

            bool healthMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
            if (!healthMachine && !store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase))
                throw new CliUsageException("--store must be CurrentUser or LocalMachine.");

            var targets = new List<string>();
            foreach (string spec in targetSpecs)
            {
                if (spec.StartsWith('@'))
                {
                    string filePath = spec[1..];
                    if (!File.Exists(filePath))
                        throw new CliDataException($"--target file not found: {filePath}");
                    foreach (string line in File.ReadAllLines(filePath))
                    {
                        string t = line.Trim();
                        if (t.Length > 0 && !t.StartsWith('#'))
                            targets.Add(t);
                    }
                }
                else
                {
                    targets.Add(spec);
                }
            }

            var effectiveCaFiles = caFiles.Count > 0 ? caFiles : (services.Profile?.CaFiles ?? Array.Empty<string>());
            ExtraRootSet? extraRoots = null;
            if (effectiveCaFiles.Count > 0)
            {
                try { extraRoots = ExtraRootSet.Load(effectiveCaFiles); }
                catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
            }

            var state = PeekWorkspacePins(workspace, services, stderr);
            var trustPredicates = state.TrustedServerCerts.Count > 0 ? new TrustPredicates(state) : null;
            var transport = new TransportOptions
            {
                IgnoreServerCertificateErrors = insecure,
                ExtraRoots = extraRoots
            };

            var storeCerts = services.ListCertificates(healthMachine);
            try
            {
                var report = CertHealthRadar.RunAsync(
                    storeCerts, targets, transport, trustPredicates, clientCertificate: null,
                    checkRevocation, warnDays, failDays, concurrency, ct: services.Cancel)
                    .GetAwaiter().GetResult();

                if (json) stdout.WriteLine(CertHealthRadar.SerializeJson(report));
                else if (prometheus) stdout.Write(CertHealthRadar.FormatPrometheus(report));
                else stdout.WriteLine(CertHealthRadar.FormatText(report));

                if (!string.IsNullOrWhiteSpace(htmlReport))
                    HtmlReportOutput.Write(htmlReport, CertHealthRadar.RenderHtml(report, CliApp.ProductVersion), stderr);

                return report.AllHealthy ? ExitCodes.Ok : ExitCodes.Failure;
            }
            finally
            {
                foreach (var c in storeCerts) c.Certificate?.Dispose();
            }
        }

        if (showProviders)
        {
            if (filter is not null || validOnly || clientAuthOnly || expiringRaw is not null || fail ||
                inspectQuery is not null || inspectFile is not null || certPassword is not null ||
                keyFile is not null || checkRevocation)
                throw new CliUsageException("--providers cannot be combined with certificate listing or inspection flags (only --pkcs11-module and --json are accepted).");
            var registry = new CertificateProviderRegistry(pkcs11ModulePath: pkcs11Module);
            var probed = registry.ProbeAll();
            if (json)
            {
                stdout.WriteLine(CertificateProviderRegistry.SerializeJson(probed));
            }
            else
            {
                stdout.WriteLine("Hardware & OS Certificate Providers:");
                foreach (var p in probed)
                {
                    string badge = p.Available ? "READY  " : "ABSENT ";
                    stdout.WriteLine($"  [{badge}] {p.Id,-15} ({p.Platform,-14}) {p.DisplayName}");
                    stdout.WriteLine($"             {p.StatusDetail}");
                }
            }
            return ExitCodes.Ok;
        }

        bool includeLocalMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        if (!includeLocalMachine && !store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException("--store must be CurrentUser or LocalMachine.");

        if (inspectQuery is not null && inspectFile is not null)
            throw new CliUsageException("--inspect and --inspect-file are mutually exclusive.");

        if (inspectQuery is not null || inspectFile is not null)
        {
            X509Certificate2? owned = null;
            X509Certificate2 target;
            try
            {
                if (inspectFile is not null)
                {
                    target = LoadInspectFile(inspectFile, certPassword, keyFile);
                    owned = target;
                }
                else
                {
                    var picked = CertPicker.Resolve(services.ListCertificates(includeLocalMachine), inspectQuery!, stderr);
                    target = picked.Certificate;
                }

                var details = CertificateInspector.Inspect(target, checkRevocation);
                if (json) stdout.WriteLine(JsonSerializer.Serialize(details, CliIndentedJsonContext.Default.CertificateDetails));
                else stdout.WriteLine(CertificateInspector.FormatText(details));
                return ExitCodes.Ok;
            }
            finally
            {
                owned?.Dispose();
            }
        }

        if (fail && expiringRaw is null)
            throw new CliUsageException("--fail only applies together with --expiring-within <days>.");

        int? expiringDays = null;
        if (expiringRaw is not null)
        {
            if (!int.TryParse(expiringRaw, out int d) || d < 0)
                throw new CliUsageException($"--expiring-within expects a non-negative integer number of days, got '{expiringRaw}'.");
            expiringDays = d;
        }

        var now = DateTime.Now;
        var certs = services.ListCertificates(includeLocalMachine)
            .Where(c => filter is null ||
                        c.Subject.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                        c.Issuer.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                        c.Thumbprint.Contains(filter, StringComparison.OrdinalIgnoreCase))
            .Where(c => !validOnly || !c.IsExpired(now))
            .Where(c => !clientAuthOnly || c.HasClientAuthEku)
            .Where(c => expiringDays is null || c.NotAfter <= now.AddDays(expiringDays.Value))
            .ToList();

        if (certs.Count == 0) stderr.WriteLine("No client certificates found.");

        if (json)
        {
            stdout.WriteLine(JsonText.Indented(w =>
            {
                w.WriteStartArray();
                foreach (var c in certs)
                {
                    w.WriteStartObject();
                    w.WriteString("subject", c.Subject);
                    w.WriteString("issuer", c.Issuer);
                    w.WriteString("thumbprint", c.Thumbprint);
                    w.WriteString("notAfter", c.NotAfter);
                    w.WriteBoolean("expired", c.IsExpired(now));
                    w.WriteBoolean("clientAuthEku", c.HasClientAuthEku);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }));
            return fail && certs.Count > 0 ? ExitCodes.Failure : ExitCodes.Ok;
        }

        foreach (var c in certs)
        {
            string flags = (c.IsExpired(now) ? "  [EXPIRED]" : "") + (c.HasClientAuthEku ? "" : "  (no client-auth EKU)");
            stdout.WriteLine($"{c.Subject}\n  {c.Thumbprint}  ·  expires {c.NotAfter:yyyy-MM-dd}{flags}");
        }
        return fail && certs.Count > 0 ? ExitCodes.Failure : ExitCodes.Ok;
    }

    private static X509Certificate2 LoadInspectFile(string path, string? password, string? keyFile)
    {
        if (!File.Exists(path)) throw new CliDataException($"Certificate file not found: {path}");
        try
        {
            return CertificateFileLoader.Load(path, password, keyFile);
        }
        catch (CertificateFileException)
        {
            // Fall back to loading public-only certificates (.cer/.crt/.pem without private key).
            try
            {
                return X509CertificateLoader.LoadCertificateFromFile(path);
            }
            catch (Exception ex)
            {
                throw new CliDataException($"Could not read certificate '{path}': {ex.Message}");
            }
        }
    }

    private static AppState PeekWorkspacePins(string? workspace, CliServices services, TextWriter stderr)
    {
        string path = workspace ?? services.LiveStatePath;
        if (!WorkspaceStore.Exists(path))
        {
            if (workspace is not null)
                throw new CliDataException($"Workspace not found: {workspace}");
            return new AppState();
        }
        try
        {
            return WorkspaceStore.PeekFrom(path);
        }
        catch (Exception ex) when (workspace is not null)
        {
            throw new CliDataException($"Could not read workspace '{workspace}': {ex.Message}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"[!] could not read live workspace (continuing without pinned server certs): {ex.Message}");
            return new AppState();
        }
    }
}
