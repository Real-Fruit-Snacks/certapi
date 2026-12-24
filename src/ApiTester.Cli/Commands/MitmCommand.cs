using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi mitm</c>: transparent explicit HTTP/HTTPS CONNECT mTLS interceptor with
/// dynamic per-host leaf certificate minting, live TLS CA-hint client-cert matching, optional
/// reversible WinINET system proxy toggle, and HAR / OpenAPI 3.1 / AppState collection export.</summary>
public static class MitmCommand
{
    public static string Help => HelpText.For("mitm");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? portRaw = args.Value("--port");
        string? caDir = args.Value("--ca-dir");
        string? exportCa = args.Value("--export-ca");
        var hostPatterns = args.Values("--host");
        string? certSelector = args.Value("--cert");
        string? certFile = args.Value("--cert-file");
        string? certPass = args.Value("--cert-password");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool noAutoCert = args.Flag("--no-auto-cert");
        bool systemProxy = args.Flag("--system-proxy");
        bool insecure = args.Flag("--insecure");
        bool includeSecrets = args.Flag("--include-secrets");
        string? maxBodyRaw = args.Value("--max-body");
        string? exportHar = args.Value("--export-har");
        string? exportOpenApi = args.Value("--export-openapi");
        string? exportCollection = args.Value("--export-collection");
        bool check = args.Flag("--check");

        if (args.Positionals().Count > 0)
            throw new CliUsageException($"Unexpected positional argument '{args.Positionals()[0]}'.\n" + Help);

        int port = 8888;
        if (portRaw is not null && (!int.TryParse(portRaw, out port) || port < 0 || port > 65535))
            throw new CliUsageException($"--port expects 0-65535, got '{portRaw}'.");

        int maxBody = 1024 * 1024;
        if (maxBodyRaw is not null && (!int.TryParse(maxBodyRaw, out maxBody) || maxBody < 0 || maxBody > 32 * 1024 * 1024))
            throw new CliUsageException($"--max-body expects 0-33554432 bytes, got '{maxBodyRaw}'.");

        if (!store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase) &&
            !store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException($"--store expects CurrentUser or LocalMachine, got '{store}'.");

        if (!string.IsNullOrWhiteSpace(certFile) && !string.IsNullOrWhiteSpace(certSelector))
            throw new CliUsageException("Pass either --cert or --cert-file, not both.");

        if (systemProxy && !OperatingSystem.IsWindows())
            throw new CliUsageException("--system-proxy is only supported on Windows.");
        if (services.SafeMode && systemProxy)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("mitm --system-proxy"));
        if (services.SafeMode && !check)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("mitm live proxy (forwards arbitrary methods upstream)"));

        bool includeMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        X509Certificate2? pinnedCert = null;
        if (!string.IsNullOrWhiteSpace(certFile))
        {
            try { pinnedCert = services.Own(CertificateFileLoader.Load(certFile, certPass, keyPath: null)); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
        }
        else if (!string.IsNullOrWhiteSpace(certSelector))
        {
            pinnedCert = ResolveStoreCert(certSelector, includeMachine, stderr, services);
        }

        var candidateCerts = new List<X509Certificate2>();
        if (pinnedCert is null && !noAutoCert)
        {
            var listed = services.ListCertificates(includeMachine);
            foreach (var item in listed)
            {
                if (item.Certificate is not null)
                    candidateCerts.Add(services.Own(item.Certificate));
            }
        }

        var patterns = hostPatterns
            .SelectMany(h => h.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();

        if (check)
        {
            stdout.WriteLine($"MITM proxy configuration valid: 127.0.0.1:{port}, hosts={(patterns.Count == 0 ? "*" : string.Join(", ", patterns))}, auto-cert={!noAutoCert && pinnedCert is null} ({candidateCerts.Count} candidate(s)).");
            return ExitCodes.Ok;
        }

        var options = new MitmOptions(
            Port: port,
            CaDirectory: caDir,
            ClientCertificate: pinnedCert,
            CandidateClientCertificates: candidateCerts,
            AutoMatchCaHints: !noAutoCert,
            IgnoreUpstreamCertificateErrors: insecure,
            InterceptHostPatterns: patterns.Count > 0 ? patterns : null,
            IncludeSecrets: includeSecrets,
            MaxBodyCaptureBytes: maxBody);

        var proxy = new MitmProxy(options, ex =>
        {
            string certTag = ex.ClientCertThumbprint is { Length: >= 8 } t ? $" [mTLS:{t[..8]}]" : "";
            stdout.WriteLine($"[MITM] {ex.Method,-6} {ex.Url} -> {ex.StatusCode} ({ex.DurationMs:F1} ms, {ex.ResponseBytes} B){certTag}");
        });

        WinInetSystemProxy? sysProxy = null;
        try
        {
            proxy.Start();
            if (!string.IsNullOrWhiteSpace(exportCa))
            {
                File.WriteAllText(exportCa, proxy.RootCertificate.ExportCertificatePem() + "\n");
                stderr.WriteLine($"Exported Root CA PEM to {exportCa}");
            }
            if (systemProxy && OperatingSystem.IsWindows())
                sysProxy = WinInetSystemProxy.Enable(proxy.Port);

            stderr.WriteLine($"MITM mTLS proxy listening on {proxy.ProxyUrl}");
            stderr.WriteLine($"  Root CA thumbprint: {proxy.RootCertificate.Thumbprint}");
            if (patterns.Count > 0) stderr.WriteLine($"  Intercepting:       {string.Join(", ", patterns)} (other hosts tunnel transparently)");
            if (sysProxy is not null) stderr.WriteLine("  WinINET per-user system proxy ENABLED (will restore automatically on exit).");
            stderr.WriteLine("Press Ctrl+C to stop and write any requested exports.");

            try { Task.Delay(Timeout.Infinite, services.Cancel).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
        }
        finally
        {
            sysProxy?.Dispose();
            try
            {
                WriteExportSafe(exportHar, () => proxy.ExportHarJson(), $"HAR 1.2 ({proxy.InterceptedCount} exchange(s))", stderr);
                WriteExportSafe(exportOpenApi, () => proxy.ExportOpenApiJson(), "OpenAPI 3.1.0 spec", stderr);
                WriteExportSafe(exportCollection, () => proxy.ExportCollectionJson(), "certapi collection", stderr);
            }
            finally
            {
                proxy.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        return ExitCodes.Ok;
    }

    private static void WriteExportSafe(string? path, Func<string> generate, string label, TextWriter stderr)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            File.WriteAllText(path, generate());
            stderr.WriteLine($"Exported {label} to {path}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"warning: could not write {label} to '{path}': {ex.Message}");
        }
    }

    private static X509Certificate2 ResolveStoreCert(string selector, bool includeMachine, TextWriter stderr, CliServices services)
    {
        var items = services.ListCertificates(includeMachine);
        X509Certificate2? keep = null;
        try
        {
            var picked = CertPicker.Resolve(items, selector, stderr);
            keep = picked.Certificate ?? throw new CliUsageException($"--cert '{selector}' could not be opened.");
            return services.Own(keep);
        }
        finally
        {
            foreach (var item in items)
                if (item.Certificate is not null && !ReferenceEquals(item.Certificate, keep))
                    item.Certificate.Dispose();
        }
    }
}
