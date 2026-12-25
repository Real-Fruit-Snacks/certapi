using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi mitm</c>: transparent explicit HTTP/HTTPS CONNECT mTLS interceptor with
/// dynamic per-host leaf certificate minting, live TLS CA-hint client-cert matching, optional
/// reversible WinINET system proxy toggle, and HAR / OpenAPI 3.1 / AppState collection export.</summary>
public static class MitmCommand
{
    public static string Help => HelpText.For("mitm");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services) =>
        Run(args, stdout, stderr, services, proxyValues: null, SystemProxyRecord.DefaultPath);

    /// <param name="proxyValues">Stands in for the Windows proxy setting in a test; null is the real one.</param>
    /// <param name="keptExchanges">How many exchanges the recording holds.</param>
    internal static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services,
        ISystemProxyValues? proxyValues, string proxyRecordPath, int keptExchanges = MitmProxy.DefaultKeptExchanges)
    {
        string? portRaw = args.Value("--port");
        string? caDir = args.Value("--ca-dir");
        string? exportCa = args.Value("--export-ca");
        var hostPatterns = args.Values("--host");
        foreach (var pattern in hostPatterns)
            if (pattern != "*" && pattern.LastIndexOf('*') is >= 0 and var star && !(star == 0 && pattern.StartsWith("*.", StringComparison.Ordinal)))
                throw new CliUsageException($"--host takes a host name, *.example.com or *, got '{pattern}'.");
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
        CertificateFileOptions.Require(certFile, certPass);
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

        RequireWritable("--export-har", exportHar);
        RequireWritable("--export-openapi", exportOpenApi);
        RequireWritable("--export-collection", exportCollection);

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

        if (OperatingSystem.IsWindows()) proxyValues ??= new RegistryProxyValues();
        if (proxyValues is not null)
        {
            // Before this proxy listens: its own port may be the one an earlier run left behind.
            if (WinInetSystemProxy.RepairLeftover(proxyValues, proxyRecordPath, SystemProxyRecord.Listening, out int? inUse) is { } repaired)
                stderr.WriteLine(repaired);
            if (systemProxy && inUse is { } other)
                throw new CliFailureException(
                    $"the Windows proxy setting is in use by another certapi mitm --system-proxy (127.0.0.1:{other}). Stop that one first, or start this one without --system-proxy.");
        }

        // One line per exchange, written by a thread of its own: a console with text selected in it,
        // or a pipe nobody reads, holds up the log and not the programs that use the proxy.
        using var log = new ServeLog(stdout, rateLimit: false);
        var proxy = new MitmProxy(options, ex =>
        {
            string certTag = ex.ClientCertThumbprint is { Length: >= 8 } t ? $" [mTLS:{t[..8]}]" : "";
            log.WriteRequest($"[MITM] {ex.Method,-6} {ex.Url} -> {ex.StatusCode} ({ex.DurationMs:F1} ms, {ex.ResponseBytes} B){certTag}");
        }, line => log.WriteRequest("[MITM] " + line)) { MaxKeptExchanges = keptExchanges };

        WinInetSystemProxy? sysProxy = null;
        // The proxy setting first: Windows gives a closed console window seconds, and an export of a
        // long session can take them all.
        using var console = new ConsoleClose(services.Cancel, first: () => sysProxy?.Dispose());
        using var quickEdit = ConsoleQuickEdit.SuspendWhile(services.StdoutIsTerminal || services.StderrIsTerminal);
        bool ran = false;
        bool saved = true;
        try
        {
            Listening.On(port, proxy.Start);
            if (!string.IsNullOrWhiteSpace(exportCa))
            {
                File.WriteAllText(exportCa, proxy.RootCertificate.ExportCertificatePem() + "\n");
                stderr.WriteLine($"Exported Root CA PEM to {exportCa}");
            }
            if (systemProxy && proxyValues is not null)
            {
                sysProxy = WinInetSystemProxy.Enable(proxy.Port, proxyValues, proxyRecordPath);
                if (!sysProxy.Recorded)
                    stderr.WriteLine($"warning: could not write {proxyRecordPath}, so a run that is killed leaves the Windows proxy setting on 127.0.0.1:{proxy.Port}.");
            }

            stderr.WriteLine($"MITM mTLS proxy listening on {proxy.ProxyUrl}");
            stderr.WriteLine($"  Root CA thumbprint: {proxy.RootCertificate.Thumbprint}");
            if (patterns.Count > 0) stderr.WriteLine($"  Intercepting:       {string.Join(", ", patterns)} (other hosts tunnel transparently)");
            if (sysProxy is not null) stderr.WriteLine("  WinINET per-user system proxy ENABLED (will restore automatically on exit).");
            stderr.WriteLine("Press Ctrl+C to stop and write any requested exports.");

            ran = true;
            try { Task.Delay(Timeout.Infinite, console.Token).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
        }
        finally
        {
            if (sysProxy is not null)
            {
                sysProxy.Dispose();
                if (!sysProxy.Restored)
                    stderr.WriteLine("warning: Windows did not take back the proxy setting. Turn the proxy off in Settings > Network & internet > Proxy, or start certapi mitm again, which tries once more.");
            }
            try
            {
                // Only what a running proxy captured: one that could not start has nothing, and would
                // replace an earlier capture with an empty file.
                if (ran)
                {
                    int written = 0;
                    saved &= WriteExport(exportHar, () => proxy.ExportHarJson(out written), () => $"HAR 1.2 ({written} exchange(s))", stderr);
                    saved &= WriteExport(exportOpenApi, () => proxy.ExportOpenApiJson(), () => "OpenAPI 3.1.0 spec", stderr);
                    saved &= WriteExport(exportCollection, () => proxy.ExportCollectionJson(), () => "certapi collection", stderr);
                    if (proxy.LeftOutCount > 0 &&
                        !(string.IsNullOrWhiteSpace(exportHar) && string.IsNullOrWhiteSpace(exportOpenApi) && string.IsNullOrWhiteSpace(exportCollection)))
                        stderr.WriteLine($"warning: mitm keeps the last {keptExchanges} exchanges, so the {proxy.LeftOutCount} before them were left out of what was exported.");
                }
            }
            finally
            {
                proxy.DisposeAsync().AsTask().GetAwaiter().GetResult();
                // While QuickEdit is still off, so a click now cannot hold up the last lines.
                log.Drain(TimeSpan.FromSeconds(console.Closing ? 0.5 : 2));
            }
        }
        return saved ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>Makes sure of an export's file before there is anything to lose: the exports are written
    /// when the proxy stops, and what it captured is gone if they cannot be.</summary>
    private static void RequireWritable(string option, string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            string full = Path.GetFullPath(path);
            if (Directory.Exists(full)) throw new IOException("It is a folder.");
            if (Path.GetDirectoryName(full) is { Length: > 0 } folder) Directory.CreateDirectory(folder);
            if (File.Exists(full))
                using (new FileStream(full, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete)) { }
            // An export is written beside the file and then takes its place.
            using (new FileStream($"{full}.{Guid.NewGuid():N}.tmp", FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new CliDataException($"{option} cannot write to '{path}': {ex.Message}");
        }
    }

    /// <returns>False when there was something to save and it could not be.</returns>
    private static bool WriteExport(string? path, Func<string> generate, Func<string> label, TextWriter stderr)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;
        try
        {
            // Beside it first: a run that is ended while it writes leaves the earlier file whole.
            CookieJarFile.WriteAtomically(path, generate());
            stderr.WriteLine($"Exported {label()} to {path}");
            return true;
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"error: could not write {label()} to '{path}': {ex.Message}");
            return false;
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
