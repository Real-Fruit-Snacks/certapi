using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class SseCommand
{
    public static string Help => HelpText.For("sse");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        var headers = args.Values("-H", "--header");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        bool json = args.Flag("--json");
        bool quiet = args.Flag("-q", "--quiet");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool noAutoToken = args.Flag("--no-auto-token");
        var transport = TransportFlags.ParseStreamSubset(args, insecure, environment: null, services.Profile);
        string? maxRaw = args.Value("--max-events");
        int? maxEvents = null;
        if (maxRaw is not null)
        {
            if (!int.TryParse(maxRaw, out var m) || m <= 0)
                throw new CliUsageException($"--max-events expects a positive number, got '{maxRaw}'.");
            maxEvents = m;
        }
        // Not the 30 s a WebSocket handshake gets: some servers send their headers only with the
        // first event.
        TimeSpan answerWithin = services.StreamAnswerWithin * 10;
        if (args.Value("--answer-timeout") is { } answerRaw)
        {
            if (!int.TryParse(answerRaw, out var s) || s < 0)
                throw new CliUsageException($"--answer-timeout expects a number of seconds, or 0 for no limit, got '{answerRaw}'.");
            // A timer takes at most 49 days; more than that is no limit either.
            answerWithin = s is 0 or > 4_000_000 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(s);
        }
        // Resolve the certificate before Positionals() so its options aren't seen as leftovers.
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
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", headerPairs) is { } blocked) throw new CliUsageException(blocked);

        // Pins and captured tokens come from the same state file every other command reads.
        var state = CliWorkspace.LoadLight(workspace, services.LiveStatePath);
        if (!noAutoToken) state.DecryptFor(url);
        CliWorkspace.ReportSecretWarnings(state, stderr);
        var predicates = new TrustPredicates(state);
        if (!noAutoToken && TokenService.AutoAttach(state, url, headerPairs, out _) is not null && !quiet)
            stderr.WriteLine($"using captured token for {TokenService.HostOf(url)}");

        if (!quiet) stderr.WriteLine($"connecting to {MarkdownSecrets.RedactUrl(url)} …");
        services.Log.Debug($"SSE GET {MarkdownSecrets.RedactUrl(url)} · cert {(cert is null ? "none" : cert.Subject)} · insecure {insecure}");

        return StreamAsync().GetAwaiter().GetResult();

        async Task<int> StreamAsync()
        {
            int count = 0;
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
            using var reader = OutputReader.StopWhenGone(stdout, stop);
            using var answered = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            if (!quiet) _ = NoteSilenceAsync(answered.Token);
            try
            {
                await foreach (var ev in SseClient.StreamAsync(url, cert, headerPairs, insecure,
                                   transport, predicates.For(new Uri(url).Host), stop.Token,
                                   answerWithin: answerWithin, connectWithin: services.StreamAnswerWithin,
                                   answered: answered.Cancel, answerHint: " (--answer-timeout <s> waits longer, 0 without limit)"))
                {
                    if (json)
                        stdout.WriteLine(CliJson.WriteCompact(w =>
                        {
                            w.WriteStartObject();
                            CliJson.WriteNullableString(w, "event", ev.Event);
                            w.WriteString("data", ev.Data);
                            CliJson.WriteNullableString(w, "id", ev.Id);
                            CliJson.WriteNullableString(w, "retry", ev.Retry);
                            w.WriteEndObject();
                        }));
                    else
                    {
                        if (ev.Event is not null) stdout.WriteLine($"event: {ev.Event}");
                        stdout.WriteLine(ev.Data);
                    }
                    stdout.Flush();
                    count++;
                    if (maxEvents is int max && count >= max) break;
                }
                if (!quiet) stderr.WriteLine($"stream ended ({count} event{(count == 1 ? "" : "s")}).");
                return ExitCodes.Ok;
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                if (!quiet) stderr.WriteLine($"{(reader.Gone ? OutputReader.Notice : "cancelled")} ({count} event{(count == 1 ? "" : "s")} received).");
                return ExitCodes.Ok;
            }
            catch (System.Net.Http.HttpRequestException ex)
            {
                stderr.WriteLine("error: " + ex.Message);
                return ExitCodes.Failure;
            }
            finally { answered.Cancel(); }
        }

        // The wait for a server that may never answer is long: say that it is one. By then a TLS
        // handshake nobody answers has ended with an error of its own.
        async Task NoteSilenceAsync(CancellationToken answered)
        {
            var silence = services.StreamAnswerWithin * 1.5;
            try { await Task.Delay(silence, answered); }
            catch (OperationCanceledException) { return; }
            stderr.WriteLine($"no answer yet after {silence.TotalSeconds:0.###} s; still waiting" +
                (answerWithin == Timeout.InfiniteTimeSpan ? "" : $", {answerWithin.TotalSeconds:0.###} s in all (--answer-timeout)") + " …");
        }
    }
}
