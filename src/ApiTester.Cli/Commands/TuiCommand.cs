using System.Security.Cryptography.X509Certificates;
using ApiTester.Cli.Tui;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi tui</c>: full-screen zero-dependency interactive terminal workbench for
/// sending mTLS requests, browsing collections/certificates via Ctrl+K, and inspecting Pretty,
/// Raw, Headers, and Diagnostics response views.</summary>
public static class TuiCommand
{
    public static string Help => HelpText.For("tui");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services) =>
        Run(args, stdout, stderr, services, services.StdoutIsTerminal && !Console.IsInputRedirected, ConsoleEscapeCodes.TurnOn);

    /// <param name="interactive">Whether there is a console to draw in and to read keys from.</param>
    /// <param name="escapeCodes">Has the console act on escape codes until the result is disposed; null when it cannot.</param>
    internal static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services, bool interactive, Func<IDisposable?> escapeCodes)
    {
        string method = (args.Value("-X", "--method") ?? "GET").ToUpperInvariant();
        string? certSelector = args.Value("--cert");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool once = args.Flag("--once");
        var positionals = args.Positionals();
        if (positionals.Count > 1)
            throw new CliUsageException($"Unexpected argument '{positionals[1]}'.\n" + Help);
        if (!store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase) &&
            !store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException($"--store expects CurrentUser or LocalMachine, got '{store}'.");
        IReadOnlyList<KeyValuePair<string, string>> standing = services.Profile?.Headers ?? [];
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method, standing) is { } initSafeBlock)
            throw new CliUsageException(initSafeBlock);

        var state = CliWorkspace.Load(workspace, services.LiveStatePath);
        var wb = new TuiWorkbench { Method = method };

        if (positionals.Count > 0) wb.Url = positionals[0];
        else if (state.Tabs.Count > 0 && !string.IsNullOrWhiteSpace(state.Tabs[0].EffectiveUrl()))
            wb.Url = state.Tabs[0].EffectiveUrl();

        // Populate fuzzy picker with saved collections + client certificates.
        AddSaved(wb, state.Collections);

        bool includeMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        var selectedCert = string.IsNullOrWhiteSpace(certSelector)
            ? ProfileConnection.Certificate(store, services, stderr)
            : ProfileConnection.StoreCertificate(certSelector, "--cert", store, services, stderr);
        if (selectedCert is not null)
        {
            wb.SelectedCertLabel = selectedCert.Subject;
            wb.SelectedCertThumbprint = selectedCert.Thumbprint;
        }
        var certs = services.ListCertificates(includeMachine);
        try
        {
            foreach (var c in certs)
                wb.PickerItems.Add(("cert", $"{c.Subject} ({c.Thumbprint[..Math.Min(8, c.Thumbprint.Length)]})", c.Thumbprint));
        }
        finally
        {
            foreach (var c in certs) c.Certificate?.Dispose();
        }

        var sender = new Sender(services, state, insecure, selectedCert);

        if (once || !interactive)
        {
            var buf = new TuiBuffer(100, 28);
            wb.Render(buf);
            stdout.Write(buf.RenderPlainText());
            return ExitCodes.Ok;
        }

        int w = SafeConsoleWidth();
        int h = SafeConsoleHeight();
        var screen = new TuiBuffer(w, h);
        using var codes = escapeCodes()
            ?? throw new CliFailureException("this console window cannot show the workbench. Run it in Windows Terminal, or print one frame as text with --once.");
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
                        if (sender.Refusal(wb) is { } refusal)
                        {
                            wb.StatusMessage = refusal;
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

                        wb.SetResponse(sender.Send(wb));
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

    /// <summary>Sends what the workbench shows.</summary>
    /// <param name="certificate">The certificate the session began with, already opened.</param>
    internal sealed class Sender(CliServices services, AppState state, bool insecure, X509Certificate2? certificate)
    {
        private readonly TrustPredicates _pins = new(state);
        private readonly TransportOptions _transport = ProfileConnection.Transport(insecure, services);
        private readonly TransportOverrides _overSaved = ProfileConnection.OverSaved(services);
        private readonly X509Certificate2? _first = certificate;
        private X509Certificate2? _certificate = certificate;

        /// <summary>Why the request may not be sent, or null: safe mode, or a certificate that is gone.</summary>
        public string? Refusal(TuiWorkbench wb)
        {
            if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(wb.Saved is { } saved ? SafeModePolicy.BeforeVariables(saved.Method) : wb.Method, WithStandingHeaders(wb.RequestHeaders)) is { } block) return block;
            if (string.IsNullOrEmpty(wb.SelectedCertThumbprint)) _certificate = null;
            else if (!Selected(_certificate))
            {
                // The one the session began with may come from a file, and be in no store.
                _certificate = Selected(_first) ? _first : services.Own(services.FindCertificate(wb.SelectedCertThumbprint));
                if (_certificate is null) return $"Not sent: the certificate {wb.SelectedCertLabel} is not in the store.";
            }
            return null;

            bool Selected(X509Certificate2? one) => wb.SelectedCertThumbprint!.Equals(one?.Thumbprint, StringComparison.OrdinalIgnoreCase);
        }

        public ApiResponse Send(TuiWorkbench wb)
        {
            if (wb.Saved is { } saved) return SendSaved(saved);
            var request = new ApiRequest
            {
                Method = new HttpMethod(wb.Method),
                Url = wb.Url,
                Headers = WithStandingHeaders(wb.RequestHeaders),
                Body = wb.RequestBody,
                ContentType = wb.RequestContentType
            };
            return services.Client.SendAsync(request, _certificate, _transport, _pins.For(TokenService.HostOf(wb.Url)), cancellationToken: services.Cancel)
                .GetAwaiter().GetResult();
        }

        /// <summary>As `certapi run` sends it, with the variables of the workspace's active environment. One
        /// without a value stops it, as there is no line here for the warning that `run` prints. What it
        /// captures is kept for this session.</summary>
        private ApiResponse SendSaved(RequestModel saved) =>
            RequestRunner.RunAsync(saved.Method, new CollectionNode { Request = saved }, new RequestRunContext
            {
                State = state,
                Client = services.Client,
                Predicates = _pins,
                FindCertificate = _ => _certificate,
                DefaultCertificate = _certificate,
                RefuseMethod = services.SafeMode ? SafeModePolicy.DescribeHttpBlock : null,
                StrictVars = true,
                StandingHeaders = services.Profile?.Headers ?? [],
                EnvironmentLookup = services.Environment,
                TransportOverride = options => _overSaved.ApplyTo(insecure ? options with { IgnoreServerCertificateErrors = true } : options)
            }, new RunVariables(() => CliWorkspace.BuildVars(state, state.Environments.Find(e => e.Id == state.ActiveEnvironmentId)?.Name, [])), services.Cancel).GetAwaiter().GetResult().Response;

        private IReadOnlyList<KeyValuePair<string, string>> WithStandingHeaders(IReadOnlyList<KeyValuePair<string, string>> headers) =>
            services.Profile?.WithStandingHeaders(headers) ?? headers;
    }

    /// <summary>The saved requests by their path; two that have the same one are told apart by a number.</summary>
    internal static void AddSaved(TuiWorkbench wb, IEnumerable<CollectionNode> collections)
    {
        foreach (var (path, request) in FlattenCollectionRequests(collections, ""))
        {
            string label = path;
            for (int n = 2; wb.SavedRequests.ContainsKey(label); n++) label = $"{path} ({n})";
            wb.PickerItems.Add(("req", label, request.EffectiveUrl()));
            wb.SavedRequests[label] = request;
        }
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
