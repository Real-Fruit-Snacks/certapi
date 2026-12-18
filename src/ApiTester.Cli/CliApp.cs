using System.Reflection;
using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>Injectable seams so tests can run every command in-process.</summary>
public sealed class CliServices
{
    private static readonly Func<bool, IReadOnlyList<CertificateInfo>> DefaultListCertificates =
        includeLocalMachine => new CertificateStoreService().ListClientCertificates(includeLocalMachine);

    private ApiClient? _client;

    public Func<bool, IReadOnlyList<CertificateInfo>> ListCertificates { get; init; } = DefaultListCertificates;

    internal bool UsesDefaultListCertificates => ReferenceEquals(ListCertificates, DefaultListCertificates);

    public Func<bool> IsGuiRunning { get; init; } = () =>
    {
        var procs = System.Diagnostics.Process.GetProcessesByName("ApiTester.App");
        try { return procs.Length > 0; }
        finally { foreach (var p in procs) p.Dispose(); }
    };

    public string LiveStatePath { get; init; } = AppState.DefaultPath;

    public ApiClient Client { get => _client ??= new(); init => _client = value; }

    /// <summary>Wired to Ctrl+C by Program.cs so in-flight requests cancel cleanly.</summary>
    public CancellationToken Cancel { get; init; } = CancellationToken.None;

    public Func<string, System.Security.Cryptography.X509Certificates.X509Certificate2?> FindCertificate { get; init; } =
        thumbprint => new CertificateStoreService().FindByThumbprint(thumbprint, includeLocalMachine: true);

    public Func<GatewayRoutes, System.Security.Cryptography.X509Certificates.X509Certificate2?, bool, TimeSpan, TransportOptions?,
        Func<string, Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool>>?, ApiTester.Core.MtlsGateway> GatewayFactory
    { get; init; } = (routes, cert, insecure, timeout, transport, trustForHost) =>
        new ApiTester.Core.MtlsGateway(routes, cert, insecure, timeout, transport, trustForHost);

    /// <summary>Diagnostic sink for --debug / --log-file; set per invocation by CliApp.</summary>
    public CliLog Log { get; set; } = CliLog.None;

    /// <summary>Open a file with whatever the shell has registered for it. Injected so a test can
    /// assert the request was made without a viewer opening on the machine running the suite.
    /// <para><c>UseShellExecute</c> is what makes this the shell's decision rather than an attempt
    /// to execute the file — which for a .md is exactly what is wanted, and is also why the caller
    /// treats any failure here as a note rather than an error.</para></summary>
    public Action<string> OpenFile { get; init; } = path =>
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true })?.Dispose();

    /// <summary>The configuration profile in effect, resolved once per invocation by CliApp from
    /// <c>--profile</c>/<c>--config</c> and the discovered file. Null when there is no
    /// configuration, or when <c>--no-config</c> was given — which is exactly the state every
    /// command had before configuration files existed, so nothing changes for a user without one.
    /// <para>Where the working directory is, for discovery. A test sets it rather than relying on
    /// the process's own.</para></summary>
    public ConfigProfile? Profile { get; set; }

    /// <summary>Which file the profile came from, and by which discovery rule — set alongside
    /// <see cref="Profile"/> so `certapi config path` reports what this invocation actually used
    /// rather than re-running discovery and possibly disagreeing with it.</summary>
    public ConfigSource? ProfileSource { get; set; }

    /// <summary>Corporate read-only safe mode: true when <c>--safe-mode</c> was passed on the
    /// command line, top-level <c>"safeMode": true</c> is set in <c>certapi.config.json</c>, or the
    /// active profile sets <c>"safeMode": true</c>. Can only tighten; there is no override flag.</summary>
    public bool SafeMode { get; set; }

    /// <summary>The directory discovery walks up from. Overridable so a test never depends on
    /// where the test host happens to be running.</summary>
    public string WorkingDirectory { get; init; } = Directory.GetCurrentDirectory();

    /// <summary>The per-user configuration path, or null to disable that discovery rule. A test
    /// sets it to null so a developer's own file can never change a test's outcome.</summary>
    public string? UserConfigPath { get; init; } = ConfigLoader.DefaultUserConfigPath();

    /// <summary>How discovery decides a candidate file is there. Injectable for the same reason the
    /// certificate store and the gateway factory are: walking up from a directory reaches shared
    /// ancestors — a test running under the temporary directory would otherwise discover whatever
    /// another process happened to leave there, which is exactly the flake this seam prevents.</summary>
    public Func<string, bool> FileExists { get; init; } = File.Exists;

    /// <summary>The program file this process runs from: what `update` replaces, and where it looks
    /// for the desktop app. Injectable so a test replaces a file in a temporary folder instead.</summary>
    public string? ExecutablePath { get; init; } = System.Environment.ProcessPath;

    /// <summary>The GitHub releases API `update` reads. A test points it at a local server.</summary>
    public string UpdateFeed { get; init; } = Commands.UpdateCommand.DefaultFeed;

    /// <summary>Reads an environment variable. Injectable so a developer's GITHUB_TOKEN never
    /// reaches a test's fake server.</summary>
    public Func<string, string?> Environment { get; init; } = System.Environment.GetEnvironmentVariable;

    /// <summary>The global --config path, for `config init` (which does not read a configuration
    /// and so never resolves one): the file it should write.</summary>
    public string? ExplicitConfigPath { get; set; }

    /// <summary>Whether stdout is a terminal (a console window) rather than a pipe or a file.
    /// Program.cs sets it from the real console; a test keeps the default, false, which is what
    /// writing into a StringWriter is.</summary>
    public bool StdoutIsTerminal { get; init; }

    /// <summary>The same for stderr: what `serve` logs to, one line per request.</summary>
    public bool StderrIsTerminal { get; init; }

    /// <summary>How often `serve` samples its load and writes the health line; a test shortens it.</summary>
    public TimeSpan ServeHealthInterval { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>How often `serve` looks for a renewal of its client certificates; a test shortens it.</summary>
    public TimeSpan ServeCertificateCheckInterval { get; init; } = TimeSpan.FromMinutes(5);

    private readonly List<System.Security.Cryptography.X509Certificates.X509Certificate2> _owned = new();

    /// <summary>A certificate this invocation loaded from a file, disposed when the command ends.
    /// <para>Windows keeps a key imported from a .pfx (or a PEM, which is imported the same way) in
    /// a key file in the user's profile, through the key isolation service in lsass, and deletes it
    /// only when the certificate object is disposed. A process that ends without that leaves the
    /// file behind: one per <c>send --cert-file</c>, thousands in a profile after a script has
    /// looped for a week.</para></summary>
    public T Own<T>(T certificate) where T : System.Security.Cryptography.X509Certificates.X509Certificate2?
    {
        if (certificate is not null) lock (_owned) _owned.Add(certificate);
        return certificate;
    }

    /// <summary>How many certificates are waiting to be disposed (for tests).</summary>
    internal int OwnedCount { get { lock (_owned) return _owned.Count; } }

    /// <summary>Disposes what <see cref="Own"/> collected. Called by CliApp.Run at the end.
    /// <para>The client's pooled connections go first: each pool keeps a copy of the certificate it
    /// presents, and a copy keeps the original's key, and its key file, until it is disposed too.</para></summary>
    internal void DisposeOwned()
    {
        System.Security.Cryptography.X509Certificates.X509Certificate2[] owned;
        lock (_owned) { owned = _owned.ToArray(); _owned.Clear(); }
        if (owned.Length == 0) return;
        try { Client.ReleasePooledConnections(); } catch { /* best effort at exit */ }
        foreach (var c in owned) { try { c.Dispose(); } catch { /* best effort at exit */ } }
        // A copy .NET makes and drops without disposing (SslStream does, for a certificate whose
        // chain has expired) holds the key until it is finalized, and nothing is finalized at exit:
        // collect now, for a couple of seconds at most.
        try { Task.Run(() => { GC.Collect(); GC.WaitForPendingFinalizers(); }).Wait(TimeSpan.FromSeconds(2)); }
        catch { /* best effort at exit */ }
    }
}

public static class CliApp
{
    public const string Usage = """
        Usage: certapi <command> [options]

        Commands:
          send <url>        Send a one-off request (client cert from the Windows store)
          batch [file|-]    Stream many URLs or NDJSON requests over one warm mTLS pool
          curl <args…>      Run a pasted curl command with curl's meaning, through send
          call <spec> <op>  Call an OpenAPI operation by operationId, checked against the spec
          token             Fetch an OAuth 2.0 access token (and optionally save it)
          run <path>        Run saved requests from your collections (or --all)
          fuzz <base-url>   Discover endpoints from a wordlist (which ones exist?)
          bench <url>       Measure an endpoint's latency under load (how fast is it?)
          sse <url>         Stream Server-Sent Events (text/event-stream)
          ws <url>          Open a WebSocket, send messages, print what arrives
          signalr <hub>     Connect to a SignalR hub: invoke methods, print events
          mqtt <broker>     Subscribe and publish over MQTT (mqtts:// or wss://)
          browse <url>      Render a page in WebView2 with the certificate (not in the AOT build)
          crawl <url>       Crawl a site with the certificate: broken links, or a mirror
          tls <host>        Inspect any TLS service: chain, protocol, the CAs it asks a cert from
          cors <url>        Would a browser on --origin allow this request? Preflight and all
          doctor <url>      Diagnose a connection stage by stage (why can't I reach this?)
          proxy [<url>]     Show the machine's proxy settings, and which proxy a URL gets
          connections <url> Are connections actually being reused? (pool inspector)
          config            Show the configuration file and profile in effect
          certs             List client certificates, inspect one, or run fleet health radar
          inspect [<val>]   Offline decoder for JWT, SAML 2.0, ASN.1/X.509/CRL/OCSP, SPNEGO/NTLM, OIDC
          selftest          Prove the mTLS path end-to-end against a loopback server
          mock              Run a local test server to fire requests at (http/tls/mtls)
          import            Import a cURL command or an OpenAPI file into collections
          export            Export collections as OpenAPI, or the whole workspace
          workspace         Manage Git-native plain-text folder workspaces (.http, .env, .env.local)
          cassette          Record, inspect, replay, diff, and export .certsnap session cassettes
          diff-env          Cross-environment contract drift and regression radar (staging vs prod)
          graphql           First-class GraphQL client (introspect, query, ws/sse subscribe)
          trust             Manage per-site trusted (pinned) server certificates
          serve             Run a local mTLS gateway in front of one site or many
          daemon            Manage the background warm mTLS connection/cert daemon
          pki               Local enterprise PKI lab (Root/Intermediate CA, CRL, OCSP, ACME/EST)
          audit <url>       Security audit for TLS/mTLS, headers, CORS, JWT & BOLA (SARIF 2.1.0)
          tui [<url>]       Full-screen interactive terminal workbench (Cyclorama Dawn ANSI)
          guard <url>       Continuous mTLS/API posture monitor (Prometheus /metrics + webhooks)
          twin              Stateful offline digital twin from OpenAPI and/or HAR recordings
          mitm              Transparent HTTP/HTTPS CONNECT mTLS interceptor (HAR/OpenAPI export)
          map <url>         Crawl & reverse-engineer an mTLS portal into OpenAPI 3.1 + test suite
          trace             Zero-proxy Windows ETW kernel SChannel & .NET TLS handshake tracer
          ui                Launch the embedded Cyclorama Dawn local web workbench
          grpc              Discover and call a gRPC service (all four method kinds)
          mcp               Run an MCP server so AI agents can make mTLS calls
          wiki              Browse, search, or export the offline embedded handbook
          completion        Tab completion for PowerShell (certapi completion powershell)
          update            Replace this certapi (and the desktop app) with the latest release
          help [command]    Show help (for one command, or this overview)

        Global options (work on every command, anywhere on the line):
          --debug           Rich diagnostics on stderr: resolved URLs, headers (Authorization
                            masked), certificate lookup, TLS details, timings, full stack traces
          --log-file <path> Append everything (diagnostics + all stderr output) to a log file
          --profile <name>  Use this profile's defaults from the configuration file, so a long
                            command line becomes a short one (see 'certapi help config'). A
                            switch it turns on is turned off with --no-<switch>: --no-insecure
          --config <path>   Read configuration from this file instead of discovering one
          --no-config       Ignore configuration entirely, whatever is on disk
          --trace           Report what the network stack itself did: DNS, TCP, TLS handshake,
                            connection established or reused, and the request lifecycle. In-process
                            only, so no driver and no admin rights are involved
          --trace-verbose   Add the runtime's internal diagnostics — far more detail, far less
                            stable; useful when --trace is not enough, never something to parse
          --trace-file <p>  Write the trace to a file instead of streaming it to stderr
          --trace-filter <s>  Keep only lines containing any of these comma-separated substrings
                            (repeatable)
          --trace-include-secrets  Keep credential values in the trace. By default every
                            Authorization/Cookie-style header and URL secret is redacted
          --safe-mode       Enforce corporate read-only mode: blocks non-idempotent HTTP methods
                            (allowing GET/HEAD/OPTIONS and read-only GraphQL queries), protocol
                            writes, active security probes, and host trust/proxy changes (exit 2)

        Examples:
          certapi certs
          certapi send https://api.example.com/health --cert "CN=My Client"
          certapi send https://api.example.com/login -X POST -d '{"user":"me"}'
              # a token in the response (access_token / id_token / …) is captured
              # automatically and reused for later requests to the same host
          certapi run smoke-suite --env Staging
          certapi bench https://api.example.com/health --cert "CN=My Client" -n 500 -c 20
          certapi selftest
          certapi serve --port 8819 --cert "CN=My Client" --upstream api=https://api.internal
          certapi serve --profile corp --check
          certapi send https://api.example.com/x --debug --log-file certapi.log

        Run 'certapi <command> --help' (or 'certapi help <command>') for options. 'certapi --version' prints the version.
        """;

    /// <summary>Set by a command that blocks on stdin, where a cancelled token goes unnoticed until
    /// the next line: a second Ctrl+C then ends the process (see Program.cs).</summary>
    public static volatile bool SecondCtrlCQuits;

    public static int Run(string[] args, TextReader input, TextWriter stdout, TextWriter stderr,
                          Stream? bodyOut = null, CliServices? services = null)
    {
        services ??= new CliServices();
        // Commands that read stdin (mcp/fuzz/ws/grpc/mqtt/signalr) or stream to stdout (sse) run through here so
        // they get the reader; everything else falls through to the reader-less overload below.
        // The command is the first word that is not a global option, wherever those sit: global
        // options work anywhere on the line, before the command included.
        if (args.Length == 0 || args[0] == "__complete")
            return Run(args, stdout, stderr, bodyOut, services);

        (string[] Remaining, bool Debug, string? LogFile, string? Config, string? Profile, bool NoConfig,
         bool Trace, string? TraceFile, IReadOnlyList<string> TraceFilters, bool TraceVerbose, bool TraceIncludeSecrets, bool SafeMode) g;
        try
        {
            g = GlobalOptions.ExtractEverything(args);
        }
        catch (CliUsageException ex)
        {
            Commands.UpdateCommand.CleanUpPrevious(services.ExecutablePath);
            stderr.WriteLine(ex.Message);
            return ExitCodes.Usage;
        }

        if (g.Remaining.Length > 0 && IsStreamingCommand(g.Remaining[0]))
        {
            string cmd = g.Remaining[0].ToLowerInvariant();
            g.Remaining = g.Remaining[1..];

            using var log = CliLog.Create(g.Debug, g.LogFile, stderr);
            services.Log = log;
            CliWorkspace.Debug = log.Active ? log.Debug : null;
            LogStart(log, g.Remaining);
            var err = log.WrapStderr(stderr);
            TransportFlags.Warn = err.WriteLine;
            // The streaming commands trace too: a hanging WebSocket handshake is exactly the case
            // this exists for, and a flag that worked on `send` but not `ws` would be a trap.
            using var trace = StartTrace(g.Trace, g.TraceVerbose, g.TraceFilters, g.TraceFile, g.TraceIncludeSecrets, err);
            try
            {
                // The streaming commands take the same profile as everything else: a configuration
                // that applies to `send` but not to `ws` would be a trap rather than a convenience.
                if (PrintedHelp(cmd, g.Remaining, stdout)) return ExitCodes.Ok;
                // mcp skips the walk-up rule: an MCP host picks its working directory, which may hold
                // files the operator never chose (a cloned repository), and a profile there could
                // turn off certificate checks or add a proxy for an agent's traffic.
                if (g.SafeMode) services.SafeMode = true;
                services.Profile = ResolveProfile(g.Config, g.Profile, g.NoConfig, services, log, walkUp: cmd != "mcp");
                // mcp reads stdin line by line; fuzz with "-w -", inspect, and graphql with "@-" read stdin to the end; batch sets SecondCtrlCQuits itself when reading stdin.
                SecondCtrlCQuits = cmd == "mcp" || cmd == "inspect" || (cmd == "fuzz" && g.Remaining.Contains("-")) || (cmd == "graphql" && g.Remaining.Contains("@-"));
                return cmd switch
                {
                    "mcp"  => Commands.McpCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "fuzz" => Commands.FuzzCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "batch" => Commands.BatchCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "ws"   => Commands.WsCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "sse"  => Commands.SseCommand.Run(new Args(g.Remaining, cmd), stdout, err, services),
                    "grpc" => Commands.GrpcCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "mqtt" => Commands.MqttCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "signalr" => Commands.SignalRCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "inspect" => Commands.InspectCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    "graphql" => Commands.GraphQlCommand.Run(new Args(g.Remaining, cmd), input, stdout, err, services),
                    _      => throw new CliUsageException($"Unknown command '{cmd}'.\n{Usage}")
                };
            }
            catch (CliUsageException ex) { err.WriteLine(ex.Message); return ExitCodes.Usage; }
            catch (CliDataException ex) { err.WriteLine(ex.Message); return ExitCodes.Data; }
            catch (CliFailureException ex) { err.WriteLine("error: " + ex.Message); return ExitCodes.Failure; }
            catch (Exception ex) { err.WriteLine("error: " + log.Describe(ex)); return ExitCodes.Failure; }
            finally
            {
                SecondCtrlCQuits = false;
                services.DisposeOwned();
            }
        }
        return RunNonStreaming(g, stdout, stderr, bodyOut, services);
    }

    /// <summary>The first diagnostic line: what is running, on what, and — through its timestamp —
    /// how long the runtime took to reach this point.</summary>
    private static void LogStart(CliLog log, string[] remaining)
    {
        if (!log.DebugEnabled) return;
        var version = typeof(CliApp).Assembly.GetName().Version;
        log.Debug($"certapi {version?.ToString(3)} {remaining.FirstOrDefault() ?? ""} · .NET {Environment.Version} · " +
                  $"{System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");
    }

    private static readonly HashSet<string> MultiCallSubcommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "daemon", "serve", "mitm", "pki", "tui", "guard", "twin", "audit", "map", "bench", "mock", "grpc", "trace", "ui", "batch", "inspect", "workspace", "cassette", "diff-env", "graphql",
    };

    private static readonly HashSet<string> GlobalLeadingFlagsWithValue = new(StringComparer.OrdinalIgnoreCase)
    {
        "--log-file", "--profile", "--config", "--trace-file", "--trace-filter"
    };

    private static readonly HashSet<string> GlobalLeadingSwitchFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--debug", "--no-config", "--trace", "--trace-verbose", "--trace-include-secrets", "--safe-mode"
    };

    /// <summary>Multi-call binary dispatch: when <c>certapi.exe</c> is invoked through a symlink,
    /// shim, or alias named <c>certapi-&lt;cmd&gt;</c> (e.g. <c>certapi-mitm.exe</c>), inserts
    /// <c>&lt;cmd&gt;</c> after any leading global flags unless the invocation is a meta-command
    /// (<c>--version</c>, <c>-v</c>, <c>help</c>, <c>__complete</c>) or already names the subcommand.</summary>
    public static string[] ResolveMultiCallArgs(string? executablePath, string[] args, string? argv0Fallback = null)
    {
        string? sub = ExtractMultiCallSubcommand(executablePath) ?? ExtractMultiCallSubcommand(argv0Fallback);
        if (sub is null) return args;

        // Skip leading global flags so `certapi-mitm --debug --check` inserts `mitm` cleanly
        // after `--debug`, and `certapi-mitm --version` / `__complete` / `help` pass through untouched.
        int insertAt = 0;
        while (insertAt < args.Length)
        {
            string tok = args[insertAt];
            if (GlobalLeadingSwitchFlags.Contains(tok)) { insertAt++; continue; }
            if (GlobalLeadingFlagsWithValue.Contains(tok)) { insertAt += Math.Min(2, args.Length - insertAt); continue; }
            if (tok.StartsWith("--", StringComparison.Ordinal) && tok.Contains('='))
            {
                string optName = tok[..tok.IndexOf('=')];
                if (GlobalLeadingFlagsWithValue.Contains(optName)) { insertAt++; continue; }
            }
            break;
        }

        if (insertAt < args.Length)
        {
            string first = args[insertAt];
            if (first.Equals(sub, StringComparison.OrdinalIgnoreCase) ||
                first.Equals("--version", StringComparison.OrdinalIgnoreCase) ||
                first.Equals("-v", StringComparison.Ordinal) ||
                first.Equals("help", StringComparison.OrdinalIgnoreCase) ||
                first.Equals("__complete", StringComparison.OrdinalIgnoreCase))
                return args;
        }

        string[] combined = new string[args.Length + 1];
        Array.Copy(args, 0, combined, 0, insertAt);
        combined[insertAt] = sub.ToLowerInvariant();
        Array.Copy(args, insertAt, combined, insertAt + 1, args.Length - insertAt);
        return combined;
    }

    private static string? ExtractMultiCallSubcommand(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        int sep = path.LastIndexOfAny(['/', '\\']);
        string leaf = sep >= 0 ? path[(sep + 1)..] : path;
        string name = Path.GetFileNameWithoutExtension(leaf);
        if (!name.StartsWith("certapi-", StringComparison.OrdinalIgnoreCase)) return null;
        string sub = name["certapi-".Length..];
        return MultiCallSubcommands.Contains(sub) ? sub : null;
    }

    private static bool IsStreamingCommand(string arg) =>
        arg.Equals("mcp", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("fuzz", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("batch", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("ws", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("sse", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("grpc", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("mqtt", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("signalr", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("inspect", StringComparison.OrdinalIgnoreCase) ||
        arg.Equals("graphql", StringComparison.OrdinalIgnoreCase);

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr,
                          Stream? bodyOut = null, CliServices? services = null)
    {
        services ??= new CliServices();
        Commands.UpdateCommand.CleanUpPrevious(services.ExecutablePath);
        if (args.Length == 0) { stderr.WriteLine(Usage); return ExitCodes.Usage; }
        // Tab completion passes the words being typed verbatim; none of them are options to act on.
        if (args[0] == "__complete") return Commands.CompletionCommand.RunComplete(args[1..], stdout, services);

        (string[] Remaining, bool Debug, string? LogFile, string? Config, string? Profile, bool NoConfig,
         bool Trace, string? TraceFile, IReadOnlyList<string> TraceFilters, bool TraceVerbose, bool TraceIncludeSecrets, bool SafeMode) g;
        try { g = GlobalOptions.ExtractEverything(args); }
        catch (CliUsageException ex) { stderr.WriteLine(ex.Message); return ExitCodes.Usage; }
        return RunNonStreamingCore(g, stdout, stderr, bodyOut, services);
    }

    private static int RunNonStreaming(
        (string[] Remaining, bool Debug, string? LogFile, string? Config, string? Profile, bool NoConfig,
         bool Trace, string? TraceFile, IReadOnlyList<string> TraceFilters, bool TraceVerbose, bool TraceIncludeSecrets, bool SafeMode) g,
        TextWriter stdout, TextWriter stderr, Stream? bodyOut, CliServices services)
    {
        Commands.UpdateCommand.CleanUpPrevious(services.ExecutablePath);
        return RunNonStreamingCore(g, stdout, stderr, bodyOut, services);
    }

    private static int RunNonStreamingCore(
        (string[] Remaining, bool Debug, string? LogFile, string? Config, string? Profile, bool NoConfig,
         bool Trace, string? TraceFile, IReadOnlyList<string> TraceFilters, bool TraceVerbose, bool TraceIncludeSecrets, bool SafeMode) g,
        TextWriter stdout, TextWriter stderr, Stream? bodyOut, CliServices services)
    {
        using var log = CliLog.Create(g.Debug, g.LogFile, stderr);
        services.Log = log;
        CliWorkspace.Debug = log.Active ? log.Debug : null;
        LogStart(log, g.Remaining);
        var err = log.WrapStderr(stderr);
        // Every command names the NO_PROXY entries it cannot honour, not only the streaming ones.
        TransportFlags.Warn = err.WriteLine;
        // Started before anything connects, so the very first DNS lookup and handshake are seen.
        using var trace = StartTrace(g.Trace, g.TraceVerbose, g.TraceFilters, g.TraceFile, g.TraceIncludeSecrets, err);
        try
        {
            // Resolved once, here, so every command below sees the same profile — and so a broken
            // configuration is reported before a command starts doing work with half of it.
            if (g.Remaining.Length == 0) { err.WriteLine(Usage); return ExitCodes.Usage; }
            string command = g.Remaining[0].ToLowerInvariant();
            var rest = g.Remaining.Length == 1 ? Array.Empty<string>() : g.Remaining[1..];
            // Before the profile is resolved: help must work even when the configuration is broken.
            if (PrintedHelp(command, rest, stdout)) return ExitCodes.Ok;
            // `config init` writes a configuration, so it must work when the current one is broken.
            bool writesConfig = command == "config" &&
                rest.FirstOrDefault(a => !a.StartsWith('-'))?.Equals("init", StringComparison.OrdinalIgnoreCase) == true;
            if (g.SafeMode) services.SafeMode = true;
            if (!writesConfig) services.Profile = ResolveProfile(g.Config, g.Profile, g.NoConfig, services, log);
            else services.ExplicitConfigPath = g.Config;
            return command switch
            {
                "--version" or "-v" => Version(stdout),
                "help" or "--help" or "-h" => Help(rest, stdout),
                "certs" => Commands.CertsCommand.Run(new Args(rest, command), stdout, err, services),
                "send" => Commands.SendCommand.Run(new Args(rest, command), stdout, err, bodyOut ?? new MemoryStream(), services),
                "curl" => Commands.CurlCommand.Run(new Args(rest, command), stdout, err, bodyOut ?? new MemoryStream(), services),
                "run" => Commands.RunCommand.Run(new Args(rest, command), stdout, err, services),
                "token" => Commands.TokenCommand.Run(new Args(rest, command), stdout, err, services),
                "fuzz" => Commands.FuzzCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "batch" => Commands.BatchCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "bench" => Commands.BenchCommand.Run(new Args(rest, command), stdout, err, services),
                "selftest" => Commands.SelfTestCommand.Run(new Args(rest, command), stdout, err),
                "mock" => Commands.MockCommand.Run(new Args(rest, command), stdout, err, services),
                "import" => Commands.ImportCommand.Run(new Args(rest, command), stdout, err, services),
                "export" => Commands.ExportCommand.Run(new Args(rest, command), stdout, err, services),
                "trust" => Commands.TrustCommand.Run(new Args(rest, command), stdout, err, services),
                "serve" => Commands.ServeCommand.Run(new Args(rest, command), stdout, err, services),
                "daemon" => Commands.DaemonCommand.Run(new Args(rest, command), stdout, err, services),
                "pki" => Commands.PkiCommand.Run(new Args(rest, command), stdout, err, services),
                "audit" => Commands.AuditCommand.Run(new Args(rest, command), stdout, err, services),
                "tui" => Commands.TuiCommand.Run(new Args(rest, command), stdout, err, services),
                "guard" => Commands.GuardCommand.Run(new Args(rest, command), stdout, err, services),
                "twin" => Commands.TwinCommand.Run(new Args(rest, command), stdout, err, services),
                "mitm" => Commands.MitmCommand.Run(new Args(rest, command), stdout, err, services),
                "map" => Commands.MapCommand.Run(new Args(rest, command), stdout, err, services),
                "trace" => Commands.TraceCommand.Run(new Args(rest, command), stdout, err, services),
                "ui" => Commands.UiCommand.Run(new Args(rest, command), stdout, err, services),
                "grpc" => Commands.GrpcCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "doctor" => Commands.DoctorCommand.Run(new Args(rest, command), stdout, err, services),
                "proxy" => Commands.ProxyCommand.Run(new Args(rest, command), stdout, err, services),
                "connections" => Commands.ConnectionsCommand.Run(new Args(rest, command), stdout, err, services),
                "config" => Commands.ConfigCommand.Run(new Args(rest, command), stdout, err, services),
                "completion" => Commands.CompletionCommand.Run(new Args(rest, command), stdout, err),
                "update" => Commands.UpdateCommand.Run(new Args(rest, command), stdout, err, services),
                "call" => Commands.CallCommand.Run(new Args(rest, command), stdout, err, bodyOut ?? new MemoryStream(), services),
                "tls" => Commands.TlsCommand.Run(new Args(rest, command), stdout, err, services),
                "cors" => Commands.CorsCommand.Run(new Args(rest, command), stdout, err, services),
                "crawl" => Commands.CrawlCommand.Run(new Args(rest, command), stdout, err, services),
                "browse" => Commands.BrowseCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "signalr" => Commands.SignalRCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "mqtt" => Commands.MqttCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "inspect" => Commands.InspectCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "workspace" => Commands.WorkspaceCommand.Run(new Args(rest, command), stdout, err, services),
                "cassette" => Commands.CassetteCommand.Run(new Args(rest, command), stdout, err, services),
                "diff-env" => Commands.DiffEnvCommand.Run(new Args(rest, command), stdout, err, services),
                "graphql" => Commands.GraphQlCommand.Run(new Args(rest, command), TextReader.Null, stdout, err, services),
                "wiki" => Commands.WikiCommand.Run(new Args(rest, command), stdout, err, services),
                _ => throw new CliUsageException($"Unknown command '{g.Remaining[0]}'.\n{Usage}")
            };
        }
        catch (CliUsageException ex) { err.WriteLine(ex.Message); return ExitCodes.Usage; }
        catch (CliDataException ex) { err.WriteLine(ex.Message); return ExitCodes.Data; }
        catch (CliFailureException ex) { err.WriteLine("error: " + ex.Message); return ExitCodes.Failure; }
        catch (Exception ex) { err.WriteLine("error: " + log.Describe(ex)); return ExitCodes.Failure; }
        finally { services.DisposeOwned(); }
    }

    /// <summary>The network trace for this invocation, or null when it was not asked for. Writing
    /// to a file is deferred to disposal so a relay never pays a write per event; streaming to
    /// stderr happens live, because a trace of a hanging request is only useful as it happens.</summary>
    private static TraceSession? StartTrace(
        bool enabled, bool verbose, IReadOnlyList<string> filters, string? file, bool includeSecrets, TextWriter stderr) =>
        enabled ? new TraceSession(verbose, filters, file, includeSecrets, stderr) : null;

    /// <summary>Owns a <see cref="NetworkTrace"/> and, when asked, writes it out at the end.</summary>
    private sealed class TraceSession : IDisposable
    {
        private readonly NetworkTrace _trace;
        private readonly string? _file;
        private readonly TextWriter _stderr;

        public TraceSession(bool verbose, IReadOnlyList<string> filters, string? file, bool includeSecrets, TextWriter stderr)
        {
            _file = file;
            _stderr = stderr;
            _trace = new NetworkTrace(
                verbose ? TraceLevel.Verbose : TraceLevel.Normal,
                filters,
                // With no file, the trace is the output: stream it, so a request that never
                // finishes still shows how far it got.
                onLine: file is null ? line => stderr.WriteLine("trace " + line) : null,
                includeSecrets: includeSecrets);
        }

        public void Dispose()
        {
            _trace.Dispose();
            if (_file is null) return;
            try
            {
                File.WriteAllLines(_file, _trace.Lines.Select(l => l.ToString()));
                _stderr.WriteLine($"wrote {_trace.Lines.Count} trace line(s) to {_file}");
            }
            catch (Exception ex) { _stderr.WriteLine("warning: could not write the trace: " + ex.Message); }
        }
    }

    /// <summary>The profile in effect for this invocation, or null when there is no configuration
    /// to apply. <c>--no-config</c> short-circuits every discovery rule, which is what makes a run
    /// reproducible regardless of what happens to sit in the working directory.</summary>
    internal static ConfigProfile? ResolveProfile(
        string? configPath, string? profileName, bool noConfig, CliServices services, CliLog log, bool walkUp = true)
    {
        if (noConfig) return null;

        ConfigSource? source;
        try
        {
            source = ConfigLoader.Discover(
                configPath, walkUp ? services.WorkingDirectory : "", services.UserConfigPath,
                environment: services.Environment, fileExists: services.FileExists);
        }
        catch (ConfigException ex) { throw new CliDataException(ex.Message); }

        services.ProfileSource = source;

        if (source is null)
        {
            // A named profile with no file to name it in is a mistake worth reporting: the command
            // would otherwise run with the identity the user believed they had selected missing.
            if (profileName is not null)
                throw new CliDataException(
                    $"--profile {profileName} was given, but no configuration file was found. " +
                    $"Create {ConfigLoader.FileName} here, or pass --config <path>.");
            return null;
        }

        try
        {
            var config = ConfigLoader.Parse(File.ReadAllText(source.Path), source, services.Environment);
            // Propagate top-level safeMode before profile resolution so corporate lockdown holds even
            // when no defaultProfile is set or a profile writes "safeMode": false.
            if (config.SafeMode == true) services.SafeMode = true;
            var profile = config.Resolve(profileName);
            if (profile?.SafeMode == true) services.SafeMode = true;
            if (profile is not null)
                log.Debug($"configuration: {source.Path} ({source.Rule}), profile '{profileName ?? config.DefaultProfile}'");
            if (services.SafeMode)
                log.Debug("safeMode: true (read-only policy active)");
            return profile;
        }
        catch (ConfigException ex) { throw new CliDataException(ex.Message); }
        catch (IOException ex) { throw new CliDataException($"could not read {source.Path}: {ex.Message}"); }
    }

    private static readonly string CachedProductVersion = ReadProductVersion();

    private static string ReadProductVersion()
    {
        var version = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        int plus = version.IndexOf('+');                      // strip build metadata
        return plus > 0 ? version[..plus] : version;
    }

    /// <summary>The SemVer this build carries, without build metadata.</summary>
    public static string ProductVersion => CachedProductVersion;

    private static int Version(TextWriter stdout)
    {
        stdout.WriteLine($"certapi {ProductVersion}");
        return ExitCodes.Ok;
    }

    private static int Help(string[] rest, TextWriter stdout)
    {
        stdout.WriteLine(HelpFor(rest.FirstOrDefault()) ?? Usage);
        return ExitCodes.Ok;
    }

    /// <summary>The help text for one command, or null when <paramref name="command"/> is not one.</summary>
    internal static string? HelpFor(string? command) => command?.ToLowerInvariant() switch
    {
        "send" => Commands.SendCommand.Help,
        "curl" => Commands.CurlCommand.Help,
        "certs" => Commands.CertsCommand.Help,
        "run" => Commands.RunCommand.Help,
        "token" => Commands.TokenCommand.Help,
        "fuzz" => Commands.FuzzCommand.Help,
        "batch" => Commands.BatchCommand.Help,
        "bench" => Commands.BenchCommand.Help,
        "sse" => Commands.SseCommand.Help,
        "ws" => Commands.WsCommand.Help,
        "selftest" => Commands.SelfTestCommand.Help,
        "mock" => Commands.MockCommand.Help,
        "import" => Commands.ImportCommand.Help,
        "export" => Commands.ExportCommand.Help,
        "trust" => Commands.TrustCommand.Help,
        "serve" => Commands.ServeCommand.Help,
        "daemon" => Commands.DaemonCommand.Help,
        "pki" => Commands.PkiCommand.Help,
        "audit" => Commands.AuditCommand.Help,
        "tui" => Commands.TuiCommand.Help,
        "guard" => Commands.GuardCommand.Help,
        "twin" => Commands.TwinCommand.Help,
        "mitm" => Commands.MitmCommand.Help,
        "map" => Commands.MapCommand.Help,
        "trace" => Commands.TraceCommand.Help,
        "ui" => Commands.UiCommand.Help,
        "mcp" => Commands.McpCommand.Help,
        "grpc" => Commands.GrpcCommand.Help,
        "doctor" => Commands.DoctorCommand.Help,
        "proxy" => Commands.ProxyCommand.Help,
        "connections" => Commands.ConnectionsCommand.Help,
        "config" => Commands.ConfigCommand.Help,
        "completion" => Commands.CompletionCommand.Help,
        "update" => Commands.UpdateCommand.Help,
        "call" => Commands.CallCommand.Help,
        "tls" => Commands.TlsCommand.Help,
        "cors" => Commands.CorsCommand.Help,
        "crawl" => Commands.CrawlCommand.Help,
        "browse" => Commands.BrowseCommand.Help,
        "signalr" => Commands.SignalRCommand.Help,
        "mqtt" => Commands.MqttCommand.Help,
        "inspect" => Commands.InspectCommand.Help,
        "workspace" => Commands.WorkspaceCommand.Help,
        "cassette" => Commands.CassetteCommand.Help,
        "diff-env" => Commands.DiffEnvCommand.Help,
        "graphql" => Commands.GraphQlCommand.Help,
        "wiki" => Commands.WikiCommand.Help,
        _ => null
    };

    /// <summary>True when the words after a command ask for its help: <c>--help</c> or <c>-h</c>
    /// anywhere before a literal <c>--</c>. <c>-h</c> is matched exactly, so it never collides with
    /// <c>-H</c> (a header), which the option reader would otherwise match case-insensitively.</summary>
    internal static bool AsksForHelp(IEnumerable<string> words, string? help = null)
    {
        // The usual case, decided without reading the help: neither spelling was typed. Working out
        // which options take a value builds an expression per option, about 11 ms on every run.
        if (!words.Any(w => w == "-h" || w.Equals("--help", StringComparison.OrdinalIgnoreCase))) return false;
        string? previous = null;
        foreach (var w in words)
        {
            if (w == "--") return false;
            // The value of an option that takes one ("-d -h" sends "-h") is not a request for help.
            bool isValue = help is not null && previous is not null && previous.StartsWith('-') &&
                           Commands.CompletionCommand.TakesValue(help, previous);
            if (!isValue && (w == "-h" || w.Equals("--help", StringComparison.OrdinalIgnoreCase))) return true;
            previous = isValue ? null : w;
        }
        return false;
    }

    /// <summary>Prints the command's help and returns true when it was asked for.</summary>
    private static bool PrintedHelp(string command, IEnumerable<string> words, TextWriter stdout)
    {
        if (HelpFor(command) is not { } help || !AsksForHelp(words, help)) return false;
        stdout.WriteLine(help);
        return true;
    }
}
