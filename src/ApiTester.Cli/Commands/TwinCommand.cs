using System.Globalization;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi twin</c>: stateful offline digital twin synthesized from an OpenAPI 3.x
/// JSON spec and/or HAR 1.2 recording with inferred CRUD collections, schema-aware synthesis,
/// latency replay, and deterministic chaos faults.</summary>
public static class TwinCommand
{
    public const string Help = """
        Usage: certapi twin [--openapi <file>] [--har <file>] [options]

        Synthesizes a stateful local mock backend from an OpenAPI JSON specification and/or a HAR
        recording: infers in-memory CRUD collections (POST/GET/PUT/PATCH/DELETE), generates schema-
        aware JSON responses for unrecorded routes, replays HAR latency, and injects chaos faults.

          --openapi <file>       OpenAPI 3.x / Swagger 2.0 JSON specification file
          --har <file>           HAR 1.2 recording file for response & latency replay
          --port <n>             Local port to listen on (default: 8899; 0 picks a free port)
          --replay-latency       Replay recorded HAR response latency timings
          --chaos-rate <0..1>    Probability (0.0–1.0) of injecting a synthetic fault response
          --chaos-status <code>  HTTP status code for injected chaos faults (default: 503)
          --seed <n>             Deterministic PRNG seed for reproducible chaos injection
          --check                Load specs/HAR, print inferred route/collection summary, and exit

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi twin --openapi ./orders-openapi.json --port 8899
          certapi twin --openapi ./api.json --har ./session.har --replay-latency --chaos-rate 0.05
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? openApiPath = args.Value("--openapi");
        string? harPath = args.Value("--har");
        string? portRaw = args.Value("--port");
        bool replayLatency = args.Flag("--replay-latency");
        string? chaosRateRaw = args.Value("--chaos-rate");
        string? chaosStatusRaw = args.Value("--chaos-status");
        string? seedRaw = args.Value("--seed");
        bool check = args.Flag("--check");

        var positionals = args.Positionals();
        if (positionals.Count > 0)
            throw new CliUsageException($"Unexpected argument '{positionals[0]}'. Use --openapi or --har.\n" + Help);
        if (string.IsNullOrWhiteSpace(openApiPath) && string.IsNullOrWhiteSpace(harPath))
            throw new CliUsageException("twin requires --openapi <file>, --har <file>, or both.\n" + Help);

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

        if (check)
        {
            stdout.WriteLine($"twin ready: {engine.RouteCount} OpenAPI route(s), {engine.CollectionCount} stateful collection(s), {engine.HarEntryCount} HAR entry(ies)");
            return ExitCodes.Ok;
        }

        var server = new DigitalTwinServer(engine, port);
        try
        {
            server.Start();
            stdout.WriteLine($"Digital twin listening on {server.BaseUrl} ({engine.RouteCount} routes, {engine.CollectionCount} stateful collections, {engine.HarEntryCount} HAR entries)");
            stdout.Flush();
            try { Task.Delay(Timeout.Infinite, services.Cancel).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
        }
        finally { server.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
        return ExitCodes.Ok;
    }
}
