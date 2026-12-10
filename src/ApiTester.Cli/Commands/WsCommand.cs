using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class WsCommand
{
    public const string Help = """
        Usage: certapi ws <url> [options]

        Opens a WebSocket connection to <url> (ws:// or wss://). Each --message and each line read
        from stdin is sent as a text message; every message received from the server is printed to
        stdout. The client then listens until the server closes, --expect messages arrive, or Ctrl+C.

        Options:
          -m, --message <text>    Send this text after connecting (repeatable)
          -H, --header "k: v"     Add a handshake request header (repeatable)
          --origin <origin>       Send Origin: <origin> on the handshake, as a page there would. A
                                  server that checks it refuses a handshake from an origin it does
                                  not trust (`certapi cors <ws-url> --audit` tries the risky ones)
          --expect <n>            Stop after receiving n messages (good for scripts and pipes)
          -q, --quiet             Don't print the connect/send/close notices on stderr

        TLS / certificates:
          --cert <thumb|subject>  Client certificate from the Windows store
          --store <location>      CurrentUser (default); LocalMachine searches both stores
          --cert-file <path>      Client certificate from a file (.pfx/.p12 or .pem/.crt)
          -E <file[:password]>    curl's spelling of --cert-file (and --cert-password)
          --cert-password <pw>    Password for a .pfx/.p12 certificate file
          --key-file <path>       Private-key file for a PEM cert whose key is in a separate file
          --cert-issuer <substr>  Narrow --cert to certificates issued by a matching CA (or use alone)
          --cert-serial <hex>     Pick the certificate with this serial number (or use alone)
          --cert-pin <pin>        Smart-card / HSM PIN for the key, supplied ahead of time so a
                                  headless job is not stopped by the prompt. Prefer CERTAPI_CERT_PIN,
                                  which keeps it out of the shell history. Windows (CNG) only
          --insecure              Ignore server certificate errors (wss); a host pinned with
                                  `certapi trust add` needs no --insecure

        """ + "\n" + TransportFlags.StreamHelp + "\n" + """

        Session:
          --workspace <file>      Read trust pins and captured tokens from a workspace file
                                  instead of the live state
          --no-auto-token         Don't attach a captured bearer token to the handshake

        Global: --debug and --log-file <path> work here too.

        Examples:
          certapi ws wss://api.example.com/socket --cert "CN=My Client" -m '{"sub":"prices"}' --expect 3
          echo '{"ping":1}' | certapi ws wss://api.example.com/socket --expect 1

        Received messages go to stdout; notices go to stderr. Exit 0 on a clean close, 1 on errors.
        """;

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        var messages = args.Values("-m", "--message");
        var headers = args.Values("-H", "--header");
        string? origin = args.Value("--origin");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        bool quiet = args.Flag("-q", "--quiet");
        string? workspace = args.Value("--workspace");
        bool noAutoToken = args.Flag("--no-auto-token");
        var transport = TransportFlags.ParseStreamSubset(args, insecure, environment: null, services.Profile);
        string? expectRaw = args.Value("--expect");
        int? expect = null;
        if (expectRaw is not null)
        {
            if (!int.TryParse(expectRaw, out var e) || e < 0)
                throw new CliUsageException($"--expect expects a non-negative number, got '{expectRaw}'.");
            expect = e;
        }
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        string url = positionals[0];

        var headerPairs = new List<KeyValuePair<string, string>>();
        foreach (var raw in headers)
        {
            int colon = raw.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
            headerPairs.Add(new(raw[..colon].Trim(), raw[(colon + 1)..].Trim()));
        }
        if (origin is not null && !headerPairs.Any(h => h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase)))
            headerPairs.Add(new("Origin", CorsCommand.NormalizeOrigin(origin)));

        // Pins and captured tokens come from the same state file every other command reads.
        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        var predicates = new TrustPredicates(state);
        if (!noAutoToken && TokenService.AutoAttach(state, url, headerPairs, out _) is not null && !quiet)
            stderr.WriteLine($"using captured token for {TokenService.HostOf(url)}");

        // Outgoing messages: explicit --message values first, then each line of stdin as it
        // arrives — typed at a terminal or piped. Piped lines are not read to the end before
        // connecting: a stdin that is a pipe nobody closes (a CI step, a scheduled task, a parent
        // script) would then hold the connection back for ever, --expect or not.
        var toSend = new List<string>(messages);
        bool interactive = ReferenceEquals(input, Console.In) && !Console.IsInputRedirected;
        if (services.SafeMode)
        {
            if (toSend.Count > 0)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("ws outbound --message"));
            if (expect == 0)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("ws send-only mode (--expect 0)"));
            if (input is StringReader sr && sr.Peek() >= 0)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("ws outbound stdin messages"));
        }

        return RunAsync().GetAwaiter().GetResult();

        async Task<int> RunAsync()
        {
            using var safeStdinCts = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
            bool safeStdinViolation = false;
            await using var session = new WebSocketSession();
            try
            {
                if (!quiet) stderr.WriteLine($"connecting to {url} …");
                await session.ConnectAsync(url, cert, headerPairs, insecure, transport,
                    predicates.For(new Uri(url).Host), services.Cancel);
                if (!quiet) stderr.WriteLine("connected.");
            }
            catch (Exception ex) when (ex is System.Net.WebSockets.WebSocketException
                                          or System.Net.Http.HttpRequestException
                                          or UriFormatException or InvalidOperationException)
            {
                stderr.WriteLine("error: " + ex.Message);
                if (origin is not null && session.HandshakeStatus is 403)
                    stderr.WriteLine("note: the server refused the handshake (403); it may not accept the Origin sent");
                return ExitCodes.Failure;
            }

            foreach (var m in toSend)
            {
                await session.SendTextAsync(m, services.Cancel);
                if (!quiet) stderr.WriteLine($"> {m}");
            }

            var lines = services.SafeMode
                ? Task.Run(async () =>
                {
                    if (interactive || ReferenceEquals(input, TextReader.Null)) return;
                    try
                    {
                        if (await input.ReadLineAsync(safeStdinCts.Token) is not null)
                        {
                            safeStdinViolation = true;
                            stderr.WriteLine(SafeModePolicy.DescribeBlockedAction("ws outbound stdin messages"));
                            try { safeStdinCts.Cancel(); } catch (ObjectDisposedException) { }
                        }
                    }
                    catch { /* session closed before stdin produced anything */ }
                })
                : Task.Run(async () =>
                {
                    try
                    {
                        while (!services.Cancel.IsCancellationRequested &&
                               await input.ReadLineAsync(services.Cancel) is { } line)
                        {
                            await session.SendTextAsync(line, services.Cancel);
                            if (!quiet) stderr.WriteLine($"> {line}");
                        }
                    }
                    catch { /* the session ended or Ctrl+C: nothing more to send */ }
                });
            // --expect 0 sends and leaves: everything piped is sent first. (At a terminal it leaves
            // at once, as before: there is no end of input to wait for.)
            if (expect == 0 && !interactive) await lines;

            int want = expect ?? int.MaxValue;   // no --expect ⇒ listen until close or Ctrl+C
            int got = 0;
            try
            {
                // --expect 0 means "send only" — don't wait for any reply.
                if (want > 0)
                    await foreach (var msg in session.ReceiveAllAsync(safeStdinCts.Token))
                    {
                        if (msg.IsClose)
                        {
                            if (!quiet) stderr.WriteLine("server closed the connection.");
                            break;
                        }
                        stdout.WriteLine(msg.IsText ? msg.Text : $"[binary {msg.Bytes.Length} bytes]");
                        stdout.Flush();
                        if (++got >= want) break;
                    }
            }
            catch (OperationCanceledException) when (safeStdinViolation || services.Cancel.IsCancellationRequested)
            {
                if (!safeStdinViolation && !quiet) stderr.WriteLine("cancelled.");
            }

            try { safeStdinCts.Cancel(); } catch (ObjectDisposedException) { }
            await session.CloseAsync(CancellationToken.None);
            if (safeStdinViolation) return ExitCodes.Usage;
            if (session.Fault is { } fault && !services.Cancel.IsCancellationRequested)
            {
                // A reset is not a close: a script waiting on --expect must be able to tell.
                stderr.WriteLine($"error: the connection broke after {got} message{(got == 1 ? "" : "s")}: {fault}");
                return ExitCodes.Failure;
            }
            if (!quiet) stderr.WriteLine($"closed ({got} message{(got == 1 ? "" : "s")} received).");
            return ExitCodes.Ok;
        }
    }
}
