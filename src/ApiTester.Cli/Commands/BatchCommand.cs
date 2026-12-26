using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class BatchCommand
{
    public static string Help => HelpText.For("batch");

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? concurrencyRaw = args.Value("-c", "--concurrency");
        var headerLines = args.Values("-H", "--header");
        string? bearer = args.Value("--bearer");
        bool ndjson = args.Flag("--json", "--ndjson");
        bool ordered = args.Flag("--ordered");
        bool failFast = args.Flag("--fail-fast");
        string? maxBodyRaw = args.Value("--max-body");
        bool stats = args.Flag("--stats");
        bool includeSecrets = args.Flag("--include-secrets");
        string? timeoutRaw = args.Value("--timeout");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        string? cassettePath = args.Value("--cassette");

        var transportOverrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count > 1)
            throw new CliUsageException(Help);

        int concurrency = ParseIntInRange(concurrencyRaw, 16, 1, BatchRunner.MaxConcurrency, "--concurrency");
        int maxBody = ParseIntInRange(maxBodyRaw, 0, 0, BatchRunner.MaxAllowedBodyBytes, "--max-body");
        int defaultTimeout = services.Profile?.Timeout is int pt && pt >= 1 && pt <= 86400 ? pt : 100;
        int timeoutSeconds = ParseIntInRange(timeoutRaw, defaultTimeout, 1, 86400, "--timeout");

        if (workspace is not null && !WorkspaceStore.Exists(workspace))
            throw new CliDataException($"Workspace not found: {workspace}");
        if (cassettePath is not null)
        {
            var casDir = Path.GetDirectoryName(Path.GetFullPath(cassettePath));
            if (!Directory.Exists(casDir)) throw new CliUsageException($"--cassette directory does not exist: {casDir}");
        }

        var cliHeaders = new List<KeyValuePair<string, string>>();
        foreach (string line in headerLines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0)
                throw new CliUsageException($"--header expects 'Name: Value', got '{line}'.");
            string name = line[..colon].Trim();
            string val = line[(colon + 1)..].Trim();
            if (!BatchRunner.IsValidToken(name) || HeaderValues.HasLineBreak(val))
                throw new CliUsageException($"--header contains an invalid header name or line break: '{line}'.");
            cliHeaders.Add(new KeyValuePair<string, string>(name, val));
        }
        if (bearer is not null)
        {
            if (HeaderValues.HasLineBreak(bearer))
                throw new CliUsageException("--bearer cannot contain a line break or NUL character.");
            AddressCredentials.Add(cliHeaders, "Bearer " + bearer);
        }
        var defaultHeaders = services.Profile is not null
            ? services.Profile.WithStandingHeaders(cliHeaders)
            : cliHeaders;

        var state = LoadState(workspace, services, stderr);
        var predicates = new TrustPredicates(state);
        Func<string, Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool>?>? trustForHost =
            state.TrustedServerCerts.Count == 0
                ? null
                // A redirect can lead to a host that has a pin from one that has none. Those without
                // share one predicate, and with it their connections.
                : host => predicates.For(TrustService.HasPinsForHost(state, host) ? host : "");
        var transport = transportOverrides.ApplyTo(
            new TransportOptions { IgnoreServerCertificateErrors = insecure });
        if (ApiClient.ValidateTransport(transport, "") is { } transportProblem)
            throw new CliUsageException(transportProblem);

        string? inputPath = positionals.Count == 1 && positionals[0] != "-" ? positionals[0] : null;
        StreamReader? fileReader = null;
        TextReader reader;
        if (inputPath is not null)
        {
            if (!File.Exists(inputPath))
                throw new CliDataException($"Batch input file not found: {inputPath}");
            try
            {
                var fs = new FileStream(
                    inputPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    bufferSize: 4096,
                    FileOptions.Asynchronous | FileOptions.SequentialScan);
                fileReader = new StreamReader(fs, InputText.Utf8, detectEncodingFromByteOrderMarks: true);
                reader = fileReader;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not read batch input file '{inputPath}': {ex.Message}");
            }
        }
        else
        {
            reader = input;
            if (positionals.Count == 0 && ReferenceEquals(input, Console.In))
            {
                bool redirected = false;
                try { redirected = Console.IsInputRedirected; } catch { /* redirected check best-effort */ }
                if (!redirected)
                    stderr.WriteLine("[i] reading URLs or NDJSON lines from stdin (Ctrl+Z then Enter to end)");
            }
        }

        Recording? recording = cassettePath is null ? null : Recording.Open(cassettePath, includeSecrets);
        var options = new BatchOptions(
            Concurrency: concurrency,
            Ordered: ordered,
            FailFast: failFast,
            MaxBodyBytes: maxBody,
            IncludeSecrets: includeSecrets,
            RequestTimeout: TimeSpan.FromSeconds(timeoutSeconds),
            DefaultHeaders: defaultHeaders,
            SafeMode: services.SafeMode);

        BatchSummary summary;
        bool prevSecondCtrlC = CliApp.SecondCtrlCQuits;
        CliApp.SecondCtrlCQuits = inputPath is null;
        try
        {
            using (fileReader)
            {
                summary = BatchRunner.RunAsync(
                    reader,
                    services.Client,
                    cert,
                    transport,
                    options,
                    onResult: r => stdout.WriteLine(ndjson ? BatchRunner.SerializeResultLine(r) : BatchRunner.FormatResultText(r)),
                    trustForHost: trustForHost,
                    onExchange: recording is null ? null : recording.Add,
                    warn: message => stderr.WriteLine("warning: " + message),
                    ct: services.Cancel).GetAwaiter().GetResult();
            }
        }
        finally
        {
            CliApp.SecondCtrlCQuits = prevSecondCtrlC;
        }

        // However the batch ended, what it did is told first: the recording and the counts cover every
        // request that went out.
        bool recorded = recording is null || recording.Save(stderr);
        if (stats)
        {
            string tag = summary.Failed == 0 ? "[ok]" : "[!]";
            stderr.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"{tag} batch {summary.Total} total ({summary.Succeeded} ok, {summary.Failed} failed) in {summary.Elapsed.TotalSeconds:0.000}s ({summary.RequestsPerSecond:0.0} req/s) p50={summary.P50Ms:0.0}ms p90={summary.P90Ms:0.0}ms p99={summary.P99Ms:0.0}ms"));
        }

        switch (summary.StoppedBy)
        {
            case null: break;
            case BatchSafeModeException ex: throw new CliUsageException(ex.Message + SentBefore(summary));
            case BatchFormatException or BatchInputException: throw new CliDataException(summary.StoppedBy.Message + SentBefore(summary));
            case IOException ex: throw new CliFailureException($"Output write failed: {ex.Message}");
            default: ExceptionDispatchInfo.Throw(summary.StoppedBy); break;
        }
        if (summary.Cancelled)
        {
            stderr.WriteLine("[!] batch cancelled");
            return ExitCodes.Failure;
        }
        if (!recorded) return ExitCodes.Data;
        return summary.Failed == 0 ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>Tells a script what it may send again after correcting the input.</summary>
    private static string SentBefore(BatchSummary summary) => summary.Total == 0 ? "" :
        $"\n{summary.Total} request(s) were sent before this, each with a result above. No other line was sent.";

    /// <summary>The exchanges of a <c>--cassette</c> batch. They are kept in memory and written once at
    /// the end, because writing a cassette means writing all of it.</summary>
    private sealed class Recording(string path, bool includeSecrets)
    {
        private readonly object _lock = new();
        private readonly List<CassetteEntry> _entries = new();
        private readonly List<CassetteEntry> _leftOut = new();
        private long _size;

        /// <summary>Checks an existing cassette before anything is sent, so that a file which cannot be
        /// added to does not cost the batch its recording.</summary>
        public static Recording Open(string path, bool includeSecrets)
        {
            try
            {
                if (File.Exists(path)) CassetteArchive.Load(path);
            }
            catch (Exception ex) when (IsFileProblem(ex))
            {
                throw new CliDataException($"Could not read cassette '{path}', so nothing was sent: {ex.Message}");
            }
            return new Recording(path, includeSecrets);
        }

        public void Add(BatchItem item, ApiRequest request, ApiResponse response)
        {
            var entry = CassetteArchive.FromExchange(item.Index, request, response, includeSecrets);
            long size = CassetteArchive.SizeOf(entry);
            lock (_lock)
            {
                if (_size + size > CassetteArchive.MaxCassetteBytes)
                {
                    // Only its name is needed from here on.
                    _leftOut.Add(new CassetteEntry { Index = entry.Index, Method = entry.Method, Url = entry.Url });
                    return;
                }
                _size += size;
                _entries.Add(entry);
            }
        }

        /// <summary>Adds the exchanges to the cassette in input order. False when some are not in it.</summary>
        public bool Save(TextWriter stderr)
        {
            _entries.Sort((a, b) => a.Index.CompareTo(b.Index));
            try
            {
                var noRoom = CassetteArchive.AppendEntries(path, _entries, includeSecrets, CliApp.ProductVersion);
                stderr.WriteLine($"[ok] recorded {_entries.Count - noRoom.Count} batch entry(ies) to {path}");
                _leftOut.AddRange(noRoom);
                if (!includeSecrets && CassetteArchive.UnreadBodiesNote(_entries) is { } unread) stderr.WriteLine(unread);
            }
            catch (Exception ex) when (IsFileProblem(ex))
            {
                stderr.WriteLine($"Could not update cassette '{path}': {ex.Message}");
                return false;
            }
            if (_leftOut.Count == 0) return true;
            stderr.WriteLine($"warning: {_leftOut.Count} response(s) are not in the cassette, which can hold {CassetteArchive.MaxCassetteBytes / (1024 * 1024)} MiB before compression, among them {_leftOut[0].Method} {_leftOut[0].Url}. Record them into another file.");
            return false;
        }

        private static bool IsFileProblem(Exception ex) =>
            ex is FormatException or InvalidDataException or IOException or UnauthorizedAccessException;
    }

    private static AppState LoadState(string? workspace, CliServices services, TextWriter stderr)
    {
        string path = workspace ?? services.LiveStatePath;
        if (!WorkspaceStore.Exists(path)) return new AppState();
        try
        {
            return WorkspaceStore.PeekFrom(path);
        }
        catch (Exception ex) when (workspace is not null)
        {
            throw new CliDataException($"Could not read workspace '{workspace}': {ex.Message}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"[!] could not read live workspace (continuing without pinned server certs): {ex.Message}");
            return new AppState();
        }
    }

    private static int ParseIntInRange(string? raw, int fallback, int min, int max, string flag)
    {
        if (raw is null) return fallback;
        if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) || v < min || v > max)
            throw new CliUsageException($"{flag} must be an integer between {min} and {max} (got '{raw}').");
        return v;
    }
}
