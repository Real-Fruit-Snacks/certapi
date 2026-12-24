using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class MockCommand
{
    public static string Help => HelpText.For("mock");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? portRaw = args.Value("--port");
        int port = 8770;
        if (portRaw is not null && (!int.TryParse(portRaw, out port) || port is < 0 or > 65535))
            throw new CliUsageException($"--port expects 0-65535, got '{portRaw}'.");

        bool http = args.Flag("--http");   // explicit no-op selector for the default, useful for scripts to state
        bool tls = args.Flag("--tls");
        bool mtls = args.Flag("--mtls");
        if ((http ? 1 : 0) + (tls ? 1 : 0) + (mtls ? 1 : 0) > 1)
            throw new CliUsageException("--http, --tls, and --mtls are mutually exclusive.");
        var mode = mtls ? MockTlsMode.Mtls : tls ? MockTlsMode.Https : MockTlsMode.Http;
        string certDir = args.Value("--cert-dir") ?? Path.Combine(Directory.GetCurrentDirectory(), "certapi-mock-certs");
        bool newCerts = args.Flag("--new-certs");
        bool quiet = args.Flag("-q", "--quiet");
        bool fast = args.Flag("--fast");
        bool noKeepAlive = args.Flag("--no-keep-alive");

        string? harFile = args.Value("--har");
        string? noMatchRaw = args.Value("--no-match-status");
        if (noMatchRaw is not null && harFile is null)
            throw new CliUsageException("--no-match-status only applies together with --har.");
        int noMatchStatus = 404;
        if (noMatchRaw is not null && (!int.TryParse(noMatchRaw, out noMatchStatus) || noMatchStatus is < 100 or > 599))
            throw new CliUsageException($"--no-match-status expects an HTTP status 100-599, got '{noMatchRaw}'.");

        string? routesFile = args.Value("--routes");
        bool corsOn = false;
        var corsOrigins = new List<string>();
        while (args.OptionalValue(out var oneCors, "--cors"))
        {
            corsOn = true;
            if (oneCors is not null)
                corsOrigins.AddRange(oneCors.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(o => o == "*" ? o : CorsCommand.NormalizeOrigin(o, "--cors")));
        }
        static List<string>? NameList(List<string> specs) => specs.Count == 0 ? null :
            specs.SelectMany(v => v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var corsHeaders = NameList(args.Values("--cors-headers"));
        var corsMethods = NameList(args.Values("--cors-methods"))?.Select(m => m.ToUpperInvariant()).ToList();
        var corsExpose = NameList(args.Values("--cors-expose"));
        string? corsMaxAgeRaw = args.Value("--cors-max-age");
        bool corsStar = args.Flag("--cors-star");
        string? corsFaultRaw = args.Value("--cors-fault");
        if (!corsOn && (corsHeaders is not null || corsMethods is not null || corsExpose is not null ||
                        corsMaxAgeRaw is not null || corsStar || corsFaultRaw is not null))
            throw new CliUsageException("--cors-headers, --cors-methods, --cors-expose, --cors-max-age, --cors-star and --cors-fault shape the --cors policy, so they need --cors.");
        int corsMaxAge = 600;
        if (corsMaxAgeRaw is not null && (!int.TryParse(corsMaxAgeRaw, out corsMaxAge) || corsMaxAge < 0))
            throw new CliUsageException($"--cors-max-age expects a whole number of seconds (0 or more), got '{corsMaxAgeRaw}'.");
        var corsFault = MockCorsFault.None;
        if (corsFaultRaw is not null && !MockCors.TryParseFault(corsFaultRaw, out corsFault))
            throw new CliUsageException($"--cors-fault expects one of {string.Join(", ", MockCors.FaultNames)}, got '{corsFaultRaw}'.");
        if (corsStar && corsOrigins.Count > 0)
            throw new CliUsageException("--cors-star answers every origin with *, so it cannot be combined with a list of origins.");
        MockCors? cors = corsOn ? new MockCors(corsOrigins.Count == 0 ? null : corsOrigins)
        {
            AllowHeaders = corsHeaders, AllowMethods = corsMethods, Expose = corsExpose,
            MaxAge = corsMaxAge, Star = corsStar, Fault = corsFault
        } : null;
        string? tlsDefectRaw = args.Value("--tls-mode");
        var tlsDefect = tlsDefectRaw?.ToLowerInvariant() switch
        {
            null or "valid" => MockTlsDefect.None,
            "expired" => MockTlsDefect.Expired,
            "wrong-host" => MockTlsDefect.WrongHost,
            "self-signed" => MockTlsDefect.SelfSigned,
            _ => throw new CliUsageException(
                $"--tls-mode expects valid, expired, wrong-host, or self-signed, got '{tlsDefectRaw}'.")
        };
        if (tlsDefect != MockTlsDefect.None && mode == MockTlsMode.Http)
            throw new CliUsageException("--tls-mode needs --tls or --mtls: there is no certificate to spoil over plain HTTP.");

        if (args.Positionals().Count > 0) throw new CliUsageException(Help);
        if (fast)
        {
            if (routesFile is not null || harFile is not null || corsOn || noKeepAlive)
                throw new CliUsageException("--fast cannot be combined with --routes, --har, --cors, or --no-keep-alive.");
            quiet = true;
        }

        MockScenario? scenario = null;
        if (routesFile is not null)
        {
            if (!File.Exists(routesFile)) throw new CliDataException($"No such file: {routesFile}");
            try
            {
                // Body files are resolved against the scenario's own folder, so a scenario and its
                // bodies move together rather than depending on the working directory.
                scenario = MockScenario.Parse(
                    InputFile.ReadText(routesFile), Path.GetDirectoryName(Path.GetFullPath(routesFile)));
            }
            catch (FormatException ex) { throw new CliDataException($"Could not parse '{routesFile}': {ex.Message}"); }
            foreach (var warning in scenario.Warnings) stderr.WriteLine("warning: " + warning);
            foreach (int status in scenario.Routes.SelectMany(r => r.Sequence.Append(r.Response)).Append(scenario.Fallback)
                         .Where(r => r is { Body.Length: > 0 } && MockServer.EndsWithItsHead("GET", r.Status)).Select(r => r!.Status).Distinct())
                stderr.WriteLine($"warning: {routesFile} declares a body for status {status}, which has none in HTTP: it is not sent.");
        }

        HarReplaySource? replay = null;
        if (harFile is not null)
        {
            if (!File.Exists(harFile)) throw new CliDataException($"No such file: {harFile}");
            Har har;
            try
            {
                har = HarReader.ParseFile(harFile);
            }
            catch (HarFormatException ex)
            {
                throw new CliDataException(ex.Message);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not read HAR file '{harFile}': {ex.Message}");
            }
            replay = new HarReplaySource(har, new HarReplayOptions { NoMatchStatus = noMatchStatus });
        }

        X509Certificate2? serverCert = null;
        bool certsReused = false;
        if (mode != MockTlsMode.Http)
        {
            var generated = MockCertificates.Generate(mode, certDir, tlsDefect, fresh: newCerts);
            serverCert = generated.ServerCertificate;
            certsReused = generated.Reused;
            services.Log.Debug(certsReused ? $"certificates: the kept ones in {certDir}" : $"certificates: new ones in {certDir}");
        }
        else if (newCerts) throw new CliUsageException("--new-certs needs --tls or --mtls: plain HTTP has no certificates.");

        // Written by a thread of its own: a console with text selected in it, or a pipe nobody reads,
        // holds up the log and not the client whose request it is about.
        using var log = new ServeLog(stderr, rateLimit: false, heldBack: services.Log.Note);
        Action<MockRequestLog>? onRequest = quiet ? null : LogRequest;
        MockServer server;
        try
        {
            server = MockServer.Start(port, mode, serverCert, onRequest, replay, scenario, cors, keepAlive: !noKeepAlive, fastMode: fast,
                onFull: () => log.Write($"warning: {MockServer.MaxConnections} connections are open, which is all the mock serves at a time; " +
                    "any more are closed at once, and this is said only the first time."));
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            stderr.WriteLine($"error: could not listen on port {port} ({ex.Message}). Try a different --port.");
            serverCert?.Dispose();
            return ExitCodes.Failure;
        }

        log.Write($"certapi mock listening on {server.BaseUrl}  ({mode})");
        if (fast)
            log.Write("fast mode: zero-alloc pipelined GET /ok and GET /ping (other routes use standard echo)");
        if (cors is not null)
        {
            log.Write(cors.Star
                ? "cors: preflights answered, Access-Control-Allow-Origin: * (no credentials)"
                : cors.Origins is null
                ? "cors: preflights answered, any origin allowed (with credentials)"
                : $"cors: preflights answered for {string.Join(", ", cors.Origins)}; any other origin gets no CORS headers");
            if (cors.Fault != MockCorsFault.None)
                log.Write($"cors: deliberately broken — {corsFaultRaw!.ToLowerInvariant()}");
        }
        if (tlsDefect != MockTlsDefect.None)
            log.Write($"serving a deliberately {tlsDefectRaw} certificate — clients are SUPPOSED to refuse this one");
        if (scenario is not null)
            log.Write($"serving {scenario.Routes.Count} declared route(s) from {routesFile}" +
                (replay is not null ? "; anything they miss falls through to the recording" : ""));
        if (replay is not null)
        {
            log.Write($"replaying {replay.Count} recorded responses from {harFile}");
            log.Write($"built-in routes are not served in replay mode; a request matching nothing answers {noMatchStatus}");
        }
        else if (scenario is not null)
        {
            log.Write($"built-in routes are not served with --routes; a request matching nothing answers {scenario.Fallback?.Status ?? 404} (WebSocket on any path)");
        }
        else
        {
            log.Write("routes: /  /status/<code>  /sse  /token  /windows-auth  /cookie-auth  (WebSocket on any path)");
        }
        if (mode != MockTlsMode.Http)
        {
            log.Write(certsReused
                ? $"certificates in {certDir} (the same mock-ca.cer as last time; --new-certs makes new ones)"
                : $"certificates in {certDir} (new: a client that trusted an earlier mock-ca.cer must trust this one)");
            log.Write(mode == MockTlsMode.Mtls
                ? "present mock-client.pfx as your client cert; use --insecure (or trust mock-ca.cer) for the server cert."
                : "use --insecure (or trust mock-ca.cer) for the self-signed server certificate.");
        }
        log.Write("press Ctrl+C to stop.");

        using (ConsoleQuickEdit.SuspendWhile(services.StderrIsTerminal))
        {
            services.Cancel.WaitHandle.WaitOne();   // block until Program.cs cancels on Ctrl+C

            log.Write("stopping…");
            server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            log.Drain(TimeSpan.FromSeconds(2));
        }
        serverCert?.Dispose();
        return ExitCodes.Ok;

        void LogRequest(MockRequestLog r)
        {
            string who = r.ClientCertSubject is { } s ? $"  ({s})" : "";
            string matched = r.Replay switch { "exact" => "  exact-match", "path" => "  path-match", "miss" => "  miss", _ => "" };
            log.WriteRequest($"  {DateTime.Now:HH:mm:ss}  {r.Method,-6} {r.Path} → {r.Status}{who}{matched}");
        }
    }
}
