using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class WsCommand
{
    public static string Help => HelpText.For("ws");

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        var messages = args.Values("-m", "--message");
        var headers = args.Values("-H", "--header");
        string? origin = args.Value("--origin");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        bool quiet = args.Flag("-q", "--quiet");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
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
        var state = CliWorkspace.LoadLight(workspace, services.LiveStatePath);
        if (!noAutoToken) state.DecryptFor(url);
        CliWorkspace.ReportSecretWarnings(state, stderr);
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
            if (SafeModePolicy.DescribeHttpBlock("GET", headerPairs) is { } blocked) throw new CliUsageException(blocked);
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
            bool safeStdinViolation = false, notText = false;
            await using var session = new WebSocketSession { AnswerWithin = services.StreamAnswerWithin };
            try
            {
                if (!quiet) stderr.WriteLine($"connecting to {MarkdownSecrets.RedactUrl(url)} …");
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

            // A byte order mark is the sending program's (Windows PowerShell puts one in front of what
            // it pipes when $OutputEncoding is UTF-8), not part of the first message.
            bool first = true;
            string WithoutMark(string line)
            {
                if (first) line = line.TrimStart('\uFEFF');
                first = false;
                return line;
            }

            int offered = 0, sent = 0;
            string? sendProblem = null;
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
                               await input.ReadLineAsync(services.Cancel) is { } raw)
                        {
                            string line = WithoutMark(raw);
                            if (InputText.Problem(line, "A piped line") is { } problem)
                            {
                                notText = true;
                                stderr.WriteLine($"error: {problem} It was not sent.");
                                try { safeStdinCts.Cancel(); } catch (ObjectDisposedException) { }
                                return;
                            }
                            Interlocked.Increment(ref offered);
                            await session.SendTextAsync(line, services.Cancel);
                            sent++;
                            if (!quiet) stderr.WriteLine($"> {line}");
                        }
                    }
                    catch (Exception ex)
                    {
                        // The session ended or Ctrl+C: nothing more to send.
                        sendProblem = ex.Message;
                    }
                });

            int want = expect ?? int.MaxValue;   // no --expect ⇒ listen until close or Ctrl+C
            int got = 0;
            WebSocketMessage? close = null;
            string? lost = null;
            Task? reading = null;
            // --expect 0 sends and leaves: everything piped is sent first. (At a terminal it leaves
            // at once, as before: there is no end of input to wait for.)
            if (expect == 0 && !interactive)
            {
                // Read along: a connection that ends takes the lines after that with it.
                int offeredAtEnd = 0;
                reading = Task.Run(async () =>
                {
                    try
                    {
                        await foreach (var msg in session.ReceiveAllAsync(CancellationToken.None))
                            if (msg.IsClose) { close = msg; break; }
                    }
                    catch (ObjectDisposedException) { /* the server never answered the close */ }
                    offeredAtEnd = Volatile.Read(ref offered);
                });
                if (await Task.WhenAny(lines, reading) == reading)
                    await Task.WhenAny(lines, Task.Delay(1000));   // the last line may just have gone out
                if (!notText && !services.Cancel.IsCancellationRequested &&
                    (sendProblem is not null || (reading.IsCompleted && (!lines.IsCompleted || offered > offeredAtEnd))))
                    lost = close?.CloseSummary ?? session.Fault ?? sendProblem ?? "the connection was closed";
            }

            // --expect 0 prints nothing, so it matters to nobody whether the output is read.
            using var reader = want > 0 ? OutputReader.StopWhenGone(stdout, safeStdinCts) : null;
            try
            {
                // --expect 0 means "send only" — don't wait for any reply.
                if (want > 0)
                    await foreach (var msg in session.ReceiveAllAsync(safeStdinCts.Token))
                    {
                        if (msg.IsClose) { close = msg; break; }
                        stdout.WriteLine(msg.IsText ? msg.Text : $"[binary {msg.Bytes.Length} bytes]");
                        stdout.Flush();
                        if (++got >= want) break;
                    }
                // Lines that are there still go out, the reply to an earlier one or not; an input that is
                // only open, or that never ends, does not hold the command up.
                if (want > 0 && got >= want && !interactive && !lines.IsCompleted)
                {
                    // A server that answers every line stops reading when nobody takes its answers.
                    reading = Task.Run(async () =>
                    {
                        try { await foreach (var msg in session.ReceiveAllAsync(CancellationToken.None)) if (msg.IsClose) break; }
                        catch (ObjectDisposedException) { /* the server never answered the close */ }
                    });
                    int before = -1, waits = 0, most = (int)(services.InputWithin / TimeSpan.FromMilliseconds(250));
                    for (; (before != Volatile.Read(ref sent) || Volatile.Read(ref offered) > sent) && !lines.IsCompleted && waits < most; waits++)
                    {
                        before = Volatile.Read(ref sent);
                        await Task.WhenAny(lines, Task.Delay(250, safeStdinCts.Token));
                    }
                    if (waits == most && !lines.IsCompleted)
                        stderr.WriteLine($"warning: input was still arriving two seconds after --expect was met, so the rest of it was not sent ({sent} lines were).");
                }
            }
            catch (OperationCanceledException) when (safeStdinViolation || notText || services.Cancel.IsCancellationRequested)
            {
                if (!safeStdinViolation && !notText && !quiet) stderr.WriteLine("cancelled.");
            }

            try { safeStdinCts.Cancel(); } catch (ObjectDisposedException) { }
            string? broke = want > 0 && got >= want ? null : session.Fault;   // what was waited for has come
            await session.CloseAsync(CancellationToken.None);
            if (reading is not null) await Task.WhenAny(reading, Task.Delay(100));
            if (safeStdinViolation) return ExitCodes.Usage;
            if (notText) return ExitCodes.Data;
            string received = $"{got} message{(got == 1 ? "" : "s")}";
            if (lost is not null)
            {
                stderr.WriteLine($"error: the connection ended before the input did, with {sent} line{(sent == 1 ? "" : "s")} sent (the last of them may not have arrived): {lost}");
                return ExitCodes.Failure;
            }
            if (broke is { } fault && !services.Cancel.IsCancellationRequested)
            {
                // A reset is not a close: a script waiting on --expect must be able to tell.
                stderr.WriteLine($"error: the connection broke after {received}: {fault}");
                return ExitCodes.Failure;
            }
            if (close is not null)
            {
                // Nor is a close with an error code a clean one, or any close before what --expect
                // waits for has come.
                if (!close.ClosedCleanly || expect > 0)
                {
                    stderr.WriteLine($"error: the server closed the connection{(expect is null ? " after " + received : expect > 0 ? $" after {got} of {expect} expected messages" : "")}: {close.CloseSummary}");
                    return ExitCodes.Failure;
                }
                if (!quiet && expect is null) stderr.WriteLine($"server closed the connection: {close.CloseSummary}.");
            }
            if (!quiet && reader is { Gone: true }) stderr.WriteLine(OutputReader.Notice + ".");
            if (!quiet) stderr.WriteLine($"closed ({received} received).");
            return ExitCodes.Ok;
        }
    }
}
