using System.Security.Cryptography.X509Certificates;
using ApiTester.Cli.Tui;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi tui</c>: full-screen zero-dependency interactive terminal workbench for
/// sending mTLS requests, browsing collections/certificates via Ctrl+K, and inspecting Pretty,
/// Raw, Headers, and Diagnostics response views without WPF.</summary>
public static class TuiCommand
{
    public const string Help = """
        Usage: certapi tui [<url>] [options]

        Opens a full-screen interactive terminal workbench (Cyclorama Dawn ANSI) inside Windows
        Terminal, PowerShell, or SSH — no desktop GUI required.

          <url>                  Initial request URL (defaults to active workspace request)
          -X, --method <METHOD>  HTTP method (default: GET)
          --cert <thumb|subject> Client certificate from the Windows store
          --store <location>     CurrentUser (default) or LocalMachine
          --insecure             Ignore server certificate errors
          --workspace <file>     Workspace JSON file to load collections and defaults from
          --once                 Render one plain snapshot frame and exit (useful for scripts)

        Keys:
          Enter / Ctrl+R   Send the current request
          Ctrl+K           Open fuzzy certificate & collection picker
          1 / 2 / 3 / 4    Switch response tabs (Pretty / Raw / Headers / Diagnostics)
          j / k / Arrows   Scroll response body (PgUp / PgDn for page scroll)
          q / Ctrl+C       Quit workbench

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi tui https://api.example.com/health --cert "CN=My Client"
          certapi tui https://localhost:5001/ping --insecure --once
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string method = (args.Value("-X", "--method") ?? "GET").ToUpperInvariant();
        string? certSelector = args.Value("--cert");
        string store = args.Value("--store") ?? "CurrentUser";
        bool insecure = args.Flag("--insecure");
        string? workspace = args.Value("--workspace");
        bool once = args.Flag("--once");
        var positionals = args.Positionals();
        if (positionals.Count > 1)
            throw new CliUsageException($"Unexpected argument '{positionals[1]}'.\n" + Help);
        if (!store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase) &&
            !store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException($"--store expects CurrentUser or LocalMachine, got '{store}'.");
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method) is { } initSafeBlock)
            throw new CliUsageException(initSafeBlock);

        var state = CliWorkspace.Load(workspace, services.LiveStatePath);
        var wb = new TuiWorkbench { Method = method };

        if (positionals.Count > 0) wb.Url = positionals[0];
        else if (state.Tabs.Count > 0 && !string.IsNullOrWhiteSpace(state.Tabs[0].EffectiveUrl()))
            wb.Url = state.Tabs[0].EffectiveUrl();

        // Populate fuzzy picker with saved collections + client certificates.
        foreach (var (label, reqModel) in FlattenCollectionRequests(state.Collections, ""))
        {
            wb.PickerItems.Add(("req", label, reqModel.EffectiveUrl()));
            wb.SavedRequests[label] = reqModel;
        }

        bool includeMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        X509Certificate2? selectedCert = null;
        string? loadedCertThumb = null;
        var certs = services.ListCertificates(includeMachine);
        try
        {
            foreach (var c in certs)
                wb.PickerItems.Add(("cert", $"{c.Subject} ({c.Thumbprint[..Math.Min(8, c.Thumbprint.Length)]})", c.Thumbprint));
            if (!string.IsNullOrWhiteSpace(certSelector))
            {
                var match = certs.FirstOrDefault(c =>
                    c.Thumbprint.Equals(certSelector, StringComparison.OrdinalIgnoreCase) ||
                    c.Subject.Contains(certSelector, StringComparison.OrdinalIgnoreCase))
                    ?? throw new CliUsageException($"--cert '{certSelector}' matched no client certificate in {store}.");
                selectedCert = services.Own(services.FindCertificate(match.Thumbprint)
                    ?? throw new CliUsageException($"--cert '{certSelector}' could not be opened from {store}."));
                loadedCertThumb = match.Thumbprint;
                wb.SelectedCertLabel = match.Subject;
                wb.SelectedCertThumbprint = match.Thumbprint;
            }
        }
        finally
        {
            foreach (var c in certs) c.Certificate?.Dispose();
        }

        var transport = new TransportOptions { IgnoreServerCertificateErrors = insecure };
        var trustPreds = new TrustPredicates(state);

        if (once || !services.StdoutIsTerminal || Console.IsInputRedirected)
        {
            var buf = new TuiBuffer(100, 28);
            wb.Render(buf);
            stdout.Write(buf.RenderPlainText());
            return ExitCodes.Ok;
        }

        int w = SafeConsoleWidth();
        int h = SafeConsoleHeight();
        var screen = new TuiBuffer(w, h);
        stdout.Write("\x1b[?1049h\x1b[?25l");
        try
        {
            wb.Render(screen);
            stdout.Write(screen.FlushDiff(forceFull: true));
            stdout.Flush();

            while (!services.Cancel.IsCancellationRequested)
            {
                if (Console.KeyAvailable)
                {
                    var key = Console.ReadKey(intercept: true);
                    bool sendNow = wb.HandleKey(key, out bool quit);
                    if (quit) break;

                    if (sendNow)
                    {
                        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(wb.Method) is { } sendSafeBlock)
                        {
                            wb.StatusMessage = sendSafeBlock;
                            screen.Resize(SafeConsoleWidth(), SafeConsoleHeight());
                            wb.Render(screen);
                            stdout.Write(screen.FlushDiff());
                            stdout.Flush();
                            continue;
                        }
                        wb.StatusMessage = $"Sending {wb.Method} {wb.Url}…";
                        wb.Render(screen);
                        stdout.Write(screen.FlushDiff());
                        stdout.Flush();

                        if (!string.IsNullOrEmpty(wb.SelectedCertThumbprint) &&
                            !string.Equals(wb.SelectedCertThumbprint, loadedCertThumb, StringComparison.OrdinalIgnoreCase))
                        {
                            selectedCert = services.Own(services.FindCertificate(wb.SelectedCertThumbprint));
                            loadedCertThumb = wb.SelectedCertThumbprint;
                        }
                        var req = new ApiRequest
                        {
                            Method = new HttpMethod(wb.Method),
                            Url = wb.Url,
                            Headers = wb.RequestHeaders,
                            Body = wb.RequestBody,
                            ContentType = wb.RequestContentType
                        };
                        string host = TokenService.HostOf(wb.Url);
                        var resp = services.Client.SendAsync(req, selectedCert, transport, trustPreds.For(host), cancellationToken: services.Cancel)
                            .GetAwaiter().GetResult();
                        wb.SetResponse(resp);
                    }

                    screen.Resize(SafeConsoleWidth(), SafeConsoleHeight());
                    wb.Render(screen);
                    stdout.Write(screen.FlushDiff());
                    stdout.Flush();
                }
                else
                {
                    Thread.Sleep(25);
                }
            }
        }
        finally
        {
            stdout.Write("\x1b[?25h\x1b[?1049l"); // show cursor, leave alternate screen
            stdout.Flush();
        }

        return ExitCodes.Ok;
    }

    private static IEnumerable<(string Label, RequestModel Request)> FlattenCollectionRequests(
        IEnumerable<CollectionNode> nodes, string prefix)
    {
        foreach (var n in nodes)
        {
            string label = string.IsNullOrEmpty(prefix) ? n.Name : $"{prefix}/{n.Name}";
            if (!n.IsFolder && n.Request is not null) yield return (label, n.Request);
            foreach (var child in FlattenCollectionRequests(n.Children, label)) yield return child;
        }
    }

    private static int SafeConsoleWidth() { try { return Math.Max(60, Console.WindowWidth); } catch { return 100; } }
    private static int SafeConsoleHeight() { try { return Math.Max(16, Console.WindowHeight); } catch { return 30; } }
}
