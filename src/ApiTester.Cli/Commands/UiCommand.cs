using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi ui</c>: launches the ultra-light embedded Cyclorama Dawn v2.3.2 local
/// workbench on loopback with per-session token auth, strict Host/Origin/CSP defenses, and zero
/// external CDN or runtime dependencies.</summary>
public static class UiCommand
{
    public const int DefaultPort = 8820;

    public const string Help = """
        Usage: certapi ui [options]

        Starts Certapi Studio, the embedded local web workbench on 127.0.0.1, with strict
        Host/Origin/CSP isolation and a one-time session bootstrap token, then opens it in your
        browser (or a chromeless app window with --webview / certapi-studio.cmd). Shares your
        Windows certificate store and workspace with certapi and ApiTester.App. Runs until Ctrl+C.

          --port <n>            Loopback TCP port to listen on (default: 8820; 0 picks a free port)
          --workspace <file>    Workspace state.json file to read and save history to
          --no-browser          Do not open a browser; print the authenticated URL and wait
          --webview             Open in a chromeless Edge/Chrome app-mode window instead of a tab

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi ui
          certapi ui --webview
          certapi ui --port 0 --no-browser

        Exit 0 on clean shutdown, 1 on runtime error, 2 on bad options.
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? portRaw = args.Value("--port");
        string? workspace = args.Value("--workspace");
        bool noBrowser = args.Flag("--no-browser");
        bool webview = args.Flag("--webview");

        var positionals = args.Positionals();
        if (positionals.Count > 0)
            throw new CliUsageException($"Unexpected argument '{positionals[0]}'.\n" + Help);

        if (noBrowser && webview)
            throw new CliUsageException("Pass either --no-browser or --webview, not both.");

        int port = DefaultPort;
        bool explicitPort = portRaw is not null;
        if (portRaw is not null)
        {
            if (!int.TryParse(portRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) ||
                port < 0 || port > 65535)
                throw new CliUsageException($"--port expects an integer between 0 and 65535, got '{portRaw}'.");
        }

        if (workspace is not null && string.IsNullOrWhiteSpace(workspace))
            throw new CliUsageException("--workspace expects a non-empty file path.");

        string workspacePath = workspace is null
            ? services.LiveStatePath
            : Path.IsPathFullyQualified(workspace)
                ? Path.GetFullPath(workspace)
                : Path.GetFullPath(Path.Combine(services.WorkingDirectory, workspace));

        LocalUiServer server;
        try
        {
            server = StartServer(port, explicitPort, workspacePath, services);
        }
        catch (SocketException ex)
        {
            throw new CliFailureException($"Could not bind loopback port {port}: {ex.Message}");
        }

        try
        {
            stdout.WriteLine($"[ok] certapi ui listening on {server.BaseUrl}");
            stdout.WriteLine($"[i] Launch URL: {server.LaunchUrl}");
            stdout.WriteLine("[i] Press Ctrl+C to stop.");
            stdout.Flush();

            if (!noBrowser)
            {
                try
                {
                    if (webview)
                    {
                        if (TryLaunchAppWindow(server.LaunchUrl))
                            stderr.WriteLine("[i] Opened chromeless app window.");
                        else
                        {
                            stderr.WriteLine("[!] Edge/Chrome not found; falling back to default browser.");
                            services.OpenFile(server.LaunchUrl);
                        }
                    }
                    else
                    {
                        services.OpenFile(server.LaunchUrl);
                    }
                }
                catch (Exception ex)
                {
                    stderr.WriteLine($"[!] Could not open browser automatically: {ex.Message}");
                }
            }

            try
            {
                Task.Delay(Timeout.Infinite, services.Cancel).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) { }

            return ExitCodes.Ok;
        }
        finally
        {
            server.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static LocalUiServer StartServer(int port, bool explicitPort, string workspacePath, CliServices services)
    {
        LocalUiServerOptions MakeOptions(int bindPort) => new()
        {
            Port = bindPort,
            WorkspacePath = workspacePath,
            ListCertificates = services.ListCertificates,
            FindCertificate = services.FindCertificate,
            Client = services.Client,
            BaseDirectory = services.WorkingDirectory,
            SafeMode = services.SafeMode
        };

        try
        {
            return new LocalUiServer(MakeOptions(port));
        }
        catch (SocketException) when (!explicitPort && port == DefaultPort)
        {
            return new LocalUiServer(MakeOptions(0));
        }
    }

    private static bool TryLaunchAppWindow(string url)
    {
        if (!OperatingSystem.IsWindows()) return false;
        string[] candidates =
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft", "Edge", "Application", "msedge.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft", "Edge", "Application", "msedge.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Edge", "Application", "msedge.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Google", "Chrome", "Application", "chrome.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Google", "Chrome", "Application", "chrome.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Google", "Chrome", "Application", "chrome.exe"),
        };

        foreach (var exe in candidates)
        {
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) continue;
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false };
            psi.ArgumentList.Add($"--app={url}");
            psi.ArgumentList.Add("--window-size=1360,880");
            Process.Start(psi)?.Dispose();
            return true;
        }
        return false;
    }
}
