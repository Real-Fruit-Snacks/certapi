using System.Globalization;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class BatchCommand
{
    public const string Help = """
        Usage: certapi batch [file|-] [options]

        Streams a list of URLs, `METHOD URL` lines, or NDJSON request objects through one warm
        process with shared pooled HTTP/1.1 & multiplexed HTTP/2 connections and a single Windows
        certificate lookup. Eliminates per-request process-launch overhead for scripted bursts.

        Input formats (blank lines and # comments are ignored):
          https://api.example.com/health
          POST https://api.example.com/items
          {"id":"req-1","method":"POST","url":"https://api.example.com/items","headers":{"X-Trace":"1"},"body":"{\"ok\":true}"}

        Batch:
          -c, --concurrency <n>   Parallel workers (default 16; range 1..256)
          -H, --header "k: v"     Default header added to every request (repeatable; item headers win)
          --bearer <token>        Default Authorization: Bearer header for every request
          --json, --ndjson        Emit one NDJSON result object per completed request
          --ordered               Emit results in input line order (bounded reorder window)
          --fail-fast             Stop scheduling new requests after the first error or non-2xx/3xx
          --max-body <bytes>      Capture up to N response body bytes into bodyPreview (default 0:
                                  zero-allocation body drain; max 4194304)
          --stats                 Write summary totals, RPS, and p50/p90/p99 latency to stderr
          --include-secrets       Keep query-string secrets and credentials in emitted URLs
          --timeout <seconds>     Per-request timeout (default 100)
          --workspace <file>      Read pinned server certificates from a workspace file
          --cassette <file>       Record batch responses into a redacted .certsnap cassette

        TLS / certificates:

        """ + CliCert.HelpLines + """

          --insecure              Ignore server certificate errors (a certificate pinned with
                                  `certapi trust` is honored without it)

        """ + TransportFlags.Help + """

        Note: --show-redirects has no effect in batch mode.

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          # Send 100 URLs from a file over one warm mTLS pool
          certapi batch urls.txt -c 16 --cert "CN=My Client" --stats

          # Pipe NDJSON requests from PowerShell and collect NDJSON results
          Get-Content requests.ndjson | certapi batch - -c 32 --ndjson --ordered

        Exit codes: 0 when all requests succeeded (2xx/3xx), 1 when any request failed or was
        cancelled, 2 usage error, 3 unreadable input file or malformed input line.
        """;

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
            cliHeaders.Add(new KeyValuePair<string, string>("Authorization", "Bearer " + bearer));
        }
        var defaultHeaders = services.Profile is not null
            ? services.Profile.WithStandingHeaders(cliHeaders)
            : cliHeaders;

        var state = LoadState(workspace, services, stderr);
        var predicates = new TrustPredicates(state);
        Func<string, Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool>?>? trustForHost =
            state.TrustedServerCerts.Count == 0
                ? null
                : host => TrustService.HasPinsForHost(state, host) ? predicates.For(host) : null;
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
                fileReader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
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

        int effectiveMaxBody = cassettePath is not null && maxBody == 0 ? 262_144 : maxBody;
        var options = new BatchOptions(
            Concurrency: concurrency,
            Ordered: ordered,
            FailFast: failFast,
            MaxBodyBytes: effectiveMaxBody,
            IncludeSecrets: includeSecrets,
            RequestTimeout: TimeSpan.FromSeconds(timeoutSeconds),
            DefaultHeaders: defaultHeaders,
            SafeMode: services.SafeMode);

        var recordedBatch = cassettePath is not null ? new List<BatchResult>() : null;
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
                    onResult: r =>
                    {
                        var emitted = maxBody == 0 && r.BodyPreview is not null
                            ? new BatchResult
                            {
                                Index = r.Index,
                                Id = r.Id,
                                Method = r.Method,
                                Url = r.Url,
                                StatusCode = r.StatusCode,
                                ReasonPhrase = r.ReasonPhrase,
                                ElapsedMs = r.ElapsedMs,
                                BodyBytes = r.BodyBytes,
                                BodyTruncated = false,
                                BodyPreview = null,
                                Ok = r.Ok,
                                Error = r.Error
                            }
                            : r;
                        stdout.WriteLine(ndjson ? BatchRunner.SerializeResultLine(emitted) : BatchRunner.FormatResultText(emitted));
                        if (recordedBatch is not null)
                            lock (recordedBatch) recordedBatch.Add(r);
                    },
                    trustForHost: trustForHost,
                    ct: services.Cancel).GetAwaiter().GetResult();
            }
        }
        catch (BatchSafeModeException ex)
        {
            throw new CliUsageException(ex.Message);
        }
        catch (BatchFormatException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (BatchInputException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (IOException ex)
        {
            throw new CliFailureException($"Output write failed: {ex.Message}");
        }
        catch (OperationCanceledException) when (services.Cancel.IsCancellationRequested)
        {
            stderr.WriteLine("[!] batch cancelled");
            return ExitCodes.Failure;
        }
        finally
        {
            CliApp.SecondCtrlCQuits = prevSecondCtrlC;
        }

        if (cassettePath is not null && recordedBatch is not null)
        {
            var doc = new CassetteDocument
            {
                ToolVersion = CliApp.ProductVersion,
                SecretsIncluded = includeSecrets
            };
            int idx = 0;
            foreach (var r in recordedBatch.OrderBy(x => x.Index))
            {
                if (r.Error is not null) continue;
                string? body = r.BodyPreview is null
                    ? null
                    : (includeSecrets ? r.BodyPreview : CassetteArchive.RedactTextPayload(r.BodyPreview, null));
                doc.Entries.Add(new CassetteEntry
                {
                    Index = idx++,
                    Protocol = "http1",
                    Method = r.Method,
                    Url = HarWriter.RecordedUrl(r.Url, includeSecrets),
                    StatusCode = r.StatusCode ?? 0,
                    StatusText = r.ReasonPhrase,
                    ResponseBody = body,
                    ElapsedMs = Math.Round(r.ElapsedMs, 2)
                });
            }
            CassetteArchive.Save(doc, cassettePath, compress: true);
            stderr.WriteLine($"[ok] recorded {doc.Entries.Count} batch entry(ies) to {cassettePath}");
        }

        if (stats)
        {
            string tag = summary.Failed == 0 ? "[ok]" : "[!]";
            stderr.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"{tag} batch {summary.Total} total ({summary.Succeeded} ok, {summary.Failed} failed) in {summary.Elapsed.TotalSeconds:0.000}s ({summary.RequestsPerSecond:0.0} req/s) p50={summary.P50Ms:0.0}ms p90={summary.P90Ms:0.0}ms p99={summary.P99Ms:0.0}ms"));
        }

        return summary.Failed == 0 ? ExitCodes.Ok : ExitCodes.Failure;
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
