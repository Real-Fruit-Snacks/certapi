using System.Globalization;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi twin</c>: stateful offline digital twin synthesized from an OpenAPI 3.x
/// JSON spec and/or HAR 1.2 recording with inferred CRUD collections, schema-aware synthesis,
/// latency replay, and deterministic chaos faults.</summary>
public static class TwinCommand
{
    public const string Help = """
        Usage: certapi twin [--openapi <file>] [--har <file>] [--cassette <file>] [options]

        Synthesizes a stateful local mock backend from an OpenAPI JSON specification, a HAR
        recording, and/or a .certsnap time-travel cassette: infers in-memory CRUD collections
        (POST/GET/PUT/PATCH/DELETE), generates schema-aware JSON responses for unrecorded routes,
        replays HAR/cassette HTTP, SSE, and WebSocket streams, and injects chaos faults.

          --openapi <file>       OpenAPI 3.x / Swagger 2.0 JSON specification file
          --har <file>           HAR 1.2 recording file for response & latency replay
          --cassette <file>      Time-travel .certsnap cassette for HTTP/SSE/WebSocket replay
          --port <n>             Local port to listen on (default: 8899; 0 picks a free port)
          --replay-latency       Replay recorded HAR response latency timings
          --chaos-rate <0..1>    Probability (0.0–1.0) of injecting a synthetic fault response
          --chaos-status <code>  HTTP status code for injected chaos faults (default: 503)
          --seed <n>             Deterministic PRNG seed for reproducible chaos injection
          --diff <upstream-url>  Compare live twin responses asynchronously against a real upstream
                                 URL and log structural status/header/JSON drift
          --diff-out <file>      Write JSON diff report on shutdown (requires --diff)
          --diff-ignore <path>   JSON path to ignore when diffing (repeatable; requires --diff)
          --insecure             Ignore upstream server certificate errors when using --diff
          --ca-file, --cacert <path>  Extra root CA file(s) for --diff upstream validation (repeatable)
          --check                Load specs/HAR, print inferred route/collection summary, and exit

        TLS / certificates (for --diff mTLS upstreams):

        """ + CliCert.HelpLines + """

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.
        Exit 0 when stopped cleanly or --check succeeds; 1 on runtime/data error; 2 on bad options.

        Examples:
          certapi twin --openapi ./orders-openapi.json --port 8899
          certapi twin --openapi ./api.json --har ./session.har --replay-latency --chaos-rate 0.05
          certapi twin --openapi ./api.json --diff https://staging.corp --cert "CN=svc" --diff-out drift.json
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? openApiPath = args.Value("--openapi");
        string? harPath = args.Value("--har");
        string? cassettePath = args.Value("--cassette");
        string? portRaw = args.Value("--port");
        bool replayLatency = args.Flag("--replay-latency");
        string? chaosRateRaw = args.Value("--chaos-rate");
        string? chaosStatusRaw = args.Value("--chaos-status");
        string? seedRaw = args.Value("--seed");
        string? diffUrlRaw = args.Value("--diff");
        string? diffOut = args.Value("--diff-out");
        var diffIgnores = args.Values("--diff-ignore");
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        var caFiles = args.Values("--ca-file", "--cacert");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        var cert = CliCert.Resolve(args, store, services, stderr);
        bool check = args.Flag("--check");

        if ((diffOut is not null || diffIgnores.Count > 0) && string.IsNullOrWhiteSpace(diffUrlRaw))
            throw new CliUsageException("--diff-out and --diff-ignore require --diff <upstream-url>.");

        Uri? diffUri = null;
        if (!string.IsNullOrWhiteSpace(diffUrlRaw))
        {
            if (!Uri.TryCreate(diffUrlRaw, UriKind.Absolute, out diffUri) || diffUri.Scheme is not ("http" or "https"))
                throw new CliUsageException($"--diff expects an absolute http(s) URL, got '{diffUrlRaw}'.");
            if (services.SafeMode)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("twin --diff (shadows arbitrary incoming methods to live upstream)"));
        }
        ExtraRootSet? extraRoots = null;
        if (caFiles.Count > 0)
        {
            try { extraRoots = ExtraRootSet.Load(caFiles); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
        }

        var positionals = args.Positionals();
        if (positionals.Count > 0)
            throw new CliUsageException($"Unexpected argument '{positionals[0]}'. Use --openapi, --har, or --cassette.\n" + Help);
        if (string.IsNullOrWhiteSpace(openApiPath) && string.IsNullOrWhiteSpace(harPath) && string.IsNullOrWhiteSpace(cassettePath))
            throw new CliUsageException("twin requires --openapi <file>, --har <file>, --cassette <file>, or a combination.\n" + Help);

        int port = 8899;
        if (portRaw is not null && (!int.TryParse(portRaw, out port) || port < 0 || port > 65535))
            throw new CliUsageException($"--port expects 0–65535, got '{portRaw}'.");
        double chaosRate = 0.0;
        if (chaosRateRaw is not null && (!double.TryParse(chaosRateRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out chaosRate) || !double.IsFinite(chaosRate) || chaosRate < 0 || chaosRate > 1))
            throw new CliUsageException($"--chaos-rate expects a finite number in 0.0–1.0, got '{chaosRateRaw}'.");
        int chaosStatus = 503;
        if (chaosStatusRaw is not null && (!int.TryParse(chaosStatusRaw, out chaosStatus) || chaosStatus < 400 || chaosStatus > 599))
            throw new CliUsageException($"--chaos-status expects 400–599, got '{chaosStatusRaw}'.");
        int? seed = null;
        if (seedRaw is not null)
        {
            if (!int.TryParse(seedRaw, out int s))
                throw new CliUsageException($"--seed expects an integer, got '{seedRaw}'.");
            seed = s;
        }

        using var engine = new DigitalTwinEngine(new TwinOptions(chaosRate, chaosStatus, replayLatency, seed));
        if (!string.IsNullOrWhiteSpace(openApiPath))
        {
            try { engine.LoadOpenApiJson(File.ReadAllText(openApiPath)); }
            catch (Exception ex) { throw new CliDataException($"Could not load --openapi '{openApiPath}': {ex.Message}"); }
        }
        if (!string.IsNullOrWhiteSpace(harPath))
        {
            try { engine.LoadHarJson(File.ReadAllText(harPath)); }
            catch (Exception ex) { throw new CliDataException($"Could not load --har '{harPath}': {ex.Message}"); }
        }
        if (!string.IsNullOrWhiteSpace(cassettePath))
        {
            try { engine.LoadCassette(CassetteArchive.Load(cassettePath)); }
            catch (Exception ex) { throw new CliDataException($"Could not load --cassette '{cassettePath}': {ex.Message}"); }
        }

        if (check)
        {
            stdout.WriteLine($"twin ready: {engine.RouteCount} OpenAPI route(s), {engine.CollectionCount} stateful collection(s), {engine.HarEntryCount} HAR entry(ies), {engine.CassetteEntryCount} cassette entry(ies)" +
                (diffUri is null ? "" : $", upstream diff -> {HarWriter.RecordedUrl(diffUri.AbsoluteUri, includeSecrets: false)}"));
            return ExitCodes.Ok;
        }

        TrafficShadowEngine? shadowDiff = null;
        if (diffUri is not null)
        {
            var shadowOpts = new ShadowOptions(
                ShadowBaseUri: diffUri,
                Rate: 1.0,
                ClientCertificate: cert,
                Insecure: insecure,
                ExtraRoots: extraRoots,
                IgnoreJsonPaths: diffIgnores,
                DiffOutputPath: diffOut);
            shadowDiff = new TrafficShadowEngine(shadowOpts, d =>
            {
                if (d.ShadowError is not null)
                    stderr.WriteLine($"[!] diff {d.Method} {d.PathAndQuery}: upstream error ({d.ShadowError})");
                else if (!d.Identical)
                    stderr.WriteLine($"[!] diff {d.Method} {d.PathAndQuery}: twin={d.PrimaryStatus} upstream={d.ShadowStatus} headers={d.HeaderDiffs.Count} body={d.BodyDiffs.Count}");
            });
        }

        var server = new DigitalTwinServer(engine, port, shadowDiff);

        try
        {
            server.Start();
            stdout.WriteLine($"Digital twin listening on {server.BaseUrl} ({engine.RouteCount} routes, {engine.CollectionCount} stateful collections, {engine.HarEntryCount} HAR entries, {engine.CassetteEntryCount} cassette entries)" +
                (diffUri is null ? "" : $" · diffing against {HarWriter.RecordedUrl(diffUri.AbsoluteUri, includeSecrets: false)}"));
            stdout.Flush();
            try { Task.Delay(Timeout.Infinite, services.Cancel).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
        }
        finally
        {
            server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            if (shadowDiff is not null)
                shadowDiff.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        return ExitCodes.Ok;
    }
}
