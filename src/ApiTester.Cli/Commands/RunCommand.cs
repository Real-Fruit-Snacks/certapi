using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class RunCommand
{
    public const string Help = """
        Usage: certapi run <Collection[/Folder][/Request]> [options]
               certapi run --all [options]
               certapi run --chain <name> [options]
               certapi run <file.har> [--cert <thumb|subject> | --cert-file <path>] [options]

        Runs saved requests. A folder or collection path runs everything beneath it as a
        suite; a request path runs that one request. A request passes when its assertions all
        pass (Status / Time / Header / Body / Body-text checks set on it in the app); a request
        with no assertions passes on any 2xx response. Failed assertions are listed on stderr.

        A <file.har> positional (captured in a browser, or by certapi send/run --har) replays
        its entries in file order as an ordered suite instead — WITH the client certificate you
        name attached, so a session captured in Chrome DevTools replays authenticated. A HAR
        entry carries no assertions, so it passes on any 2xx response. A HAR run never writes to
        saved state (it isn't a saved collection), matching --workspace semantics.

        Options:
          --all                   Run every saved request in the workspace
          --workspace <file>      Load collections from a workspace file (default: live GUI state)
          --env <name>            Environment for {{variables}}; --var k=v overrides (repeatable)
          --data <file>           Data-driven run: repeat the request(s) once per row of a CSV or
                                  JSON file, the row's columns overriding {{variables}}
          --record / --no-record  Write known-good results back (default: on for live state,
                                  off for workspace files; skipped while the GUI is running)
          --strict-vars           Unresolved {{tokens}} fail the request
          --no-auto-token         Don't attach captured session tokens or cookies during this run
          --cookie-jar <file>     Like --cookies, but the jar is loaded from and saved to this file,
                                  so a run's login carries to the next run (or to certapi send)
          --cookies               Keep a cookie jar for the run, so a login's Set-Cookie is sent
                                  on later requests (cookie-based sessions)
          --json                  JSON results instead of the table
          --har <file>            Capture the whole suite (every request, and every redirect hop)
                                  as one HAR file, written once when the run finishes
          --har-include-secrets   Keep credential header values in the captured HAR (Authorization,
                                  Cookie, Set-Cookie, token, secret and API-key headers;
                                  redacted by default)
          --origin <origin>       Check every request the way a browser on this origin would:
                                  each is sent with Origin: <origin> and gets a CORS check
                                  (allowed) alongside its own assertions, so a suite, its JUnit
                                  report and its markdown note cover the API's CORS policy too
          --cors-credentials      With --origin, require that the page could read each answer
                                  with credentials too (cookies, the client certificate)
          --cors-preflight        With --origin, also send and verify the browser OPTIONS
                                  preflight for every non-simple request in the suite/chain
          --junit <file>          Also write the results as JUnit XML, which CI systems (Azure
                                  DevOps, GitLab, Jenkins, GitHub test reporters) show as a test
                                  report: one case per request, failed assertions as failures,
                                  skipped chain steps as skipped. URLs are redacted
          --md <file>             Also write the run as a markdown note: a pass/fail table, each
                                  failed assertion with what arrived instead, per-request timing,
                                  and totals in frontmatter so a vault can chart a suite's health
                                  over time. A chain's steps link back to their request notes
          --md-vault <folder>     Write that report into a vault instead, as
                                  certapi/runs/<name>-<timestamp>.md — a new note per run, so the
                                  history a trend needs is never overwritten
          --md-include-secrets    Keep credential-looking query values in the report (redacted by
                                  default, because a vault syncs)
          --html-report <file>    Write a self-contained offline Cyclorama Dawn HTML5 report with
                                  pass/fail cards, searchable rows, and redacted URLs/assertions
          --fail-fast             Stop the run on the first failing request (remaining requests marked SKIP)
          --parallel <n>          Run independent requests concurrently with up to <n> workers (not with --chain/--cookies)
          --filter <glob>         Keep only saved requests whose path matches this glob (* and ?, case-insensitive)
          --repeat <n>            Repeat the suite <n> times (default 1)

        Chains:
          --chain <name>          Run a saved chain: its requests, in the order the chain names them,
                                  as one unit — so a token captured by one step is usable by the next
                                  through its {{variable}}. A chain names its own requests, so it takes
                                  no positional and does not combine with --all or --diff-har; --data
                                  is refused too, because whether a row would repeat the whole chain
                                  or each step within it is not defined.
                                  A failing step stops the chain unless that step is marked to carry
                                  on; the steps that never ran are listed as SKIP and count as neither
                                  passed nor failed. Any failed step exits 1.
                                  Captures write into the environment the chain names (created if it
                                  does not exist yet); an explicit --env wins over it, because a flag
                                  you typed is a more specific instruction than a stored default.

        Diff:
          --diff-har <file.har>   Replay a HAR and compare each response against the one it
                                  recorded — regression-testing an API against a captured
                                  session. Names the archive itself, so it takes no positional
                                  and does not combine with --all. An entry passes only when its
                                  diff is identical (the status is part of the diff), and any
                                  difference exits 1: there is no --diff-fail here, because
                                  diffing the capture is the whole point of the flag.
          --diff-ignore <path>    JSON path to ignore, e.g. data.timestamp (repeatable; a trailing
                                  * on a segment matches by prefix)
          --diff-ignore-header <n>  Header to ignore on top of the volatile defaults (repeatable)

        TLS / certificates (for a <file.har> replay only — a saved request carries its own):
          --cert <thumb|subject>  Client certificate from the Windows store
          --store <location>      CurrentUser (default); LocalMachine searches both stores
          --cert-file <path>      Client certificate from a file (.pfx/.p12 or .pem/.crt) instead
          -E <file[:password]>    curl's spelling of --cert-file (and --cert-password)
          --cert-password <pw>    Password for a .pfx/.p12 certificate file
          --key-file <path>       Private-key file for a PEM cert whose key is separate
          --cert-issuer <substr>  Narrow --cert to certificates issued by a matching CA (or use alone)
          --cert-serial <hex>     Pick the certificate with this serial number (or use alone)
          --cert-pin <pin>        Smart-card / HSM PIN for the key, supplied ahead of time so a
                                  headless job is not stopped by the prompt. Prefer CERTAPI_CERT_PIN,
                                  which keeps it out of the shell history. Windows (CNG) only


        """ + TransportFlags.Help + """


        A saved request keeps its own transport settings; a flag here overrides only what it
        names, for every request in the run.

        Requests whose Auth is "Auto" attach the captured token for their host; a token
        captured by one request (e.g. a login) is reused by the rest of the suite.

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          # Run one request, a folder, or everything
          certapi run "petstore/Get pet by id"
          certapi run petstore/smoke
          certapi run --all

          # A login-first suite: the login response's token carries through the suite
          certapi run "api/login then browse" --env Staging

          # The same thing as a saved chain: step 1 logs in, step 2 uses the token it captured
          certapi run --chain "login then browse"

          # Data-driven: run one request once per row of users.csv (columns become {{variables}})
          certapi run "api/Get user" --data .\users.csv

          # CI: machine-readable results, no writes at all, fail the job on any failure
          certapi run --all --workspace .\suite.json --no-record --no-auto-token --json

          # Investigate a flaky suite with full diagnostics
          certapi run api --debug --log-file suite-debug.log

          # Capture the whole suite as a HAR file for later replay or review
          certapi run --all --har suite.har

          # Replay a browser session's HAR through mutual TLS
          certapi run session.har --cert "CN=Me"

          # Regression-test against that capture: any difference from what it recorded fails
          certapi run --diff-har session.har --cert "CN=Me" --diff-ignore data.generatedAt

        Exit codes: 0 all passed · 1 any failure · 2 usage · 3 data error.
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        bool all = args.Flag("--all");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        string? envName = args.Value("--env");
        var varOverrides = args.Values("--var");
        bool recordFlag = args.Flag("--record");
        bool noRecord = args.Flag("--no-record");
        bool strictVars = args.Flag("--strict-vars");
        bool json = args.Flag("--json");
        bool noAutoToken = args.Flag("--no-auto-token");
        string? dataFile = args.Value("--data");
        string? chainName = args.Value("--chain");
        bool useCookies = args.Flag("--cookies");
        string? cookieJarPath = args.Value("--cookie-jar");
        if (cookieJarPath is not null) useCookies = true;
        var transportOverrides = TransportFlags.Parse(args, out bool showRedirects, environment: null, services.Profile);
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        string? harPath = args.Value("--har");
        string? mdFile = args.Value("--md");
        string? mdVault = args.Value("--md-vault");
        string? junitFile = args.Value("--junit");
        string? htmlReport = args.Value("--html-report");
        bool failFast = args.Flag("--fail-fast");
        string? parallelRaw = args.Value("--parallel");
        string? filterGlob = args.Value("--filter");
        string? repeatRaw = args.Value("--repeat");
        string? corsOriginRaw = args.Value("--origin");
        bool corsCredentials = args.Flag("--cors-credentials");
        bool corsPreflight = args.Flag("--cors-preflight");
        if (corsCredentials && corsOriginRaw is null) throw new CliUsageException("--cors-credentials needs --origin <origin>.");
        if (corsPreflight && corsOriginRaw is null) throw new CliUsageException("--cors-preflight needs --origin <origin>.");
        string? corsOrigin = corsOriginRaw is null ? null : CorsCommand.NormalizeOrigin(corsOriginRaw);
        bool mdIncludeSecrets = args.Flag("--md-include-secrets");
        if (mdFile is not null && mdVault is not null)
            throw new CliUsageException("--md and --md-vault both name where the report goes; pick one.");
        if (mdIncludeSecrets && mdFile is null && mdVault is null)
            throw new CliUsageException("--md-include-secrets only applies with --md or --md-vault.");
        int parallel = 1;
        if (parallelRaw is not null && (!int.TryParse(parallelRaw, out parallel) || parallel <= 0))
            throw new CliUsageException($"--parallel expects a positive integer, got '{parallelRaw}'.");
        int repeat = 1;
        if (repeatRaw is not null && (!int.TryParse(repeatRaw, out repeat) || repeat <= 0))
            throw new CliUsageException($"--repeat expects a positive integer, got '{repeatRaw}'.");
        if (parallel > 1 && (chainName is not null || useCookies))
            throw new CliUsageException("--parallel cannot be combined with --chain or --cookies (those are sequential).");
        bool harIncludeSecrets = args.Flag("--har-include-secrets");
        string? diffHar = args.Value("--diff-har");
        var diffIgnorePaths = args.Values("--diff-ignore");
        var diffIgnoreHeaders = args.Values("--diff-ignore-header");
        // Resolved unconditionally so its options are consumed before Positionals() rejects
        // anything option-shaped left over; only the <file.har> replay path below uses it — a
        // normal collection run has no --cert of its own (a saved request carries its own).
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        // --diff-har names the archive itself, so it replaces the positional rather than qualifying
        // one: there is no reading of "replay this capture" that also runs a saved collection.
        if (diffHar is not null && (positionals.Count > 0 || all))
            throw new CliUsageException(
                "--diff-har names the archive to replay, so it cannot be combined with --all or a " +
                "collection/<file.har> positional.");
        if (diffHar is null && (diffIgnorePaths.Count > 0 || diffIgnoreHeaders.Count > 0))
            throw new CliUsageException(
                $"{(diffIgnorePaths.Count > 0 ? "--diff-ignore" : "--diff-ignore-header")} needs --diff-har — " +
                "there is nothing to compare against without it.");
        // A chain names its own requests, in its own order, so there is nothing for a positional or
        // --all to add — and --diff-har names an archive to replay instead of a saved anything.
        if (chainName is not null && (positionals.Count > 0 || all || diffHar is not null))
            throw new CliUsageException(
                "--chain names the chain to run, so it cannot be combined with --all, --diff-har, or a " +
                "collection/<file.har> positional.");
        // Whether a data row would repeat the whole chain or each step within it is not defined, and
        // guessing would invent behaviour a CI job would then depend on.
        if (chainName is not null && dataFile is not null)
            throw new CliUsageException(
                "--chain cannot be combined with --data: a data-driven chain is not defined — whether a " +
                "row repeats the whole chain or each step would be a guess.");
        if (diffHar is null && chainName is null && (positionals.Count > 1 || (positionals.Count == 0 && !all)))
            throw new CliUsageException(Help);
        // --har's directory must exist before the first request, not merely before the write — a
        // typo shouldn't surface after requests already went out over the wire.
        if (harPath is not null)
        {
            var harDir = Path.GetDirectoryName(Path.GetFullPath(harPath));
            if (!Directory.Exists(harDir)) throw new CliUsageException($"--har directory does not exist: {harDir}");
        }

        // Replaying a HAR file runs its own recorded requests through its own loop, which knows
        // none of these: refused by name rather than accepted and silently ignored.
        bool replaysHar = diffHar is not null ||
            (positionals.Count == 1 && positionals[0].EndsWith(".har", StringComparison.OrdinalIgnoreCase) && File.Exists(positionals[0]));
        if (replaysHar)
        {
            var unused = new List<string>();
            if (harPath is not null) unused.Add("--har");
            if (mdFile is not null) unused.Add("--md");
            if (mdVault is not null) unused.Add("--md-vault");
            if (junitFile is not null) unused.Add("--junit");
            if (failFast) unused.Add("--fail-fast");
            if (parallelRaw is not null) unused.Add("--parallel");
            if (filterGlob is not null) unused.Add("--filter");
            if (repeatRaw is not null) unused.Add("--repeat");
            if (corsOrigin is not null) unused.Add("--origin");
            if (useCookies) unused.Add(cookieJarPath is not null ? "--cookie-jar" : "--cookies");
            if (dataFile is not null) unused.Add("--data");
            if (envName is not null) unused.Add("--env");
            if (varOverrides.Count > 0) unused.Add("--var");
            if (strictVars) unused.Add("--strict-vars");
            if (noAutoToken) unused.Add("--no-auto-token");
            if (recordFlag || noRecord) unused.Add(recordFlag ? "--record" : "--no-record");
            if (unused.Count > 0)
                throw new CliUsageException(
                    $"{string.Join(", ", unused)} {(unused.Count == 1 ? "applies" : "apply")} to a saved collection or chain, " +
                    "not to replaying a HAR file; a replay sends the archive's own requests as recorded.");
        }

        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        // What the run starts from, so the save at the end applies only what the run itself changed.
        string? activeEnvironmentAtLoad = state.ActiveEnvironmentId;
        var tokensAtLoad = CliWorkspace.TokensAtLoad(state);
        // One instance for the whole run: ApiClient's handler cache keys the per-host trust
        // predicate by delegate identity, so a caller that built a fresh lambda per request could
        // never pool a connection with itself. This makes repeated requests to the same host reuse
        // the same delegate instance instead.
        var predicates = new TrustPredicates(state);

        // --diff-har: the same replay, but every response is compared against the one the archive
        // recorded. Named headers are added to the volatile defaults rather than replacing them —
        // a user naming one noisy header has said nothing about wanting Date compared.
        if (diffHar is not null)
        {
            if (!File.Exists(diffHar)) throw new CliDataException($"--diff-har file not found: {diffHar}");
            var diffOptions = new DiffOptions
            {
                IgnorePaths = diffIgnorePaths,
                IgnoreHeaders = diffIgnoreHeaders.Count == 0
                    ? DiffOptions.DefaultIgnoredHeaders
                    : DiffOptions.DefaultIgnoredHeaders.Concat(diffIgnoreHeaders).ToList(),
                CompareHeaderValues = true
            };
            return RunHar(diffHar, cert, state, transportOverrides, showRedirects, json, stdout, stderr, services,
                          predicates, diffOptions, htmlReport);
        }

        // A <file.har> positional (versus a live collection/folder name) replays its entries as an
        // ordered suite, with the selected client certificate attached — never falls through to the
        // saved-collection path below.
        if (positionals.Count == 1 && positionals[0].EndsWith(".har", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(positionals[0]))
            return RunHar(positionals[0], cert, state, transportOverrides, showRedirects, json, stdout, stderr, services, predicates,
                          htmlReport: htmlReport);

        // A chain resolves every step up front — a chain naming a request that no longer exists must
        // fail before it makes a network call, not half-way through with a login already sent.
        RequestChain? chain = null;
        IReadOnlyList<ResolvedChainStep> chainSteps = Array.Empty<ResolvedChainStep>();
        if (chainName is not null)
        {
            try
            {
                chain = ChainRunner.Find(state, chainName);
                chainSteps = ChainRunner.Resolve(state, chain);
            }
            // The runner is UI-free, so it raises its own resolution failure; naming it a data error
            // is this front end's judgement, and is what makes it exit 3.
            catch (ChainRunException ex) { throw new CliDataException(ex.Message); }
        }

        var targets = chain is null
            ? CliWorkspace.ResolveTargets(state, positionals.FirstOrDefault(), all)
            : new List<(string Path, CollectionNode Node)>();
        if (chain is null && filterGlob is not null)
        {
            var globRegex = CompileGlob(filterGlob);
            targets = targets.Where(t => globRegex.IsMatch(t.Path)).ToList();
            if (targets.Count == 0)
                throw new CliDataException($"No saved requests matched --filter '{filterGlob}'.");
        }

        if (services.SafeMode)
        {
            foreach (var (tPath, tNode) in targets)
            {
                if (tNode.Request is { } rm && SafeModePolicy.DescribeHttpBlock(rm.Method) is { } safeBlock)
                    throw new CliUsageException($"{tPath}: {safeBlock}");
            }
            foreach (var step in chainSteps)
            {
                if (step.Node.Request is { } rm && SafeModePolicy.DescribeHttpBlock(rm.Method) is { } safeBlock)
                    throw new CliUsageException($"{step.Label}: {safeBlock}");
            }
        }

        // Data-driven runs: one iteration per dataset row, its columns overriding the variables.
        IReadOnlyList<IReadOnlyDictionary<string, string>?> rows;
        if (dataFile is null) rows = new IReadOnlyDictionary<string, string>?[] { null };
        else
        {
            try { rows = DataSet.Load(dataFile).Cast<IReadOnlyDictionary<string, string>?>().ToList(); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or System.Text.Json.JsonException or UnauthorizedAccessException)
            { throw new CliDataException($"Could not read data file '{dataFile}': {ex.Message}"); }
            if (rows.Count == 0) throw new CliDataException($"The data file '{dataFile}' has no rows.");
        }

        Dictionary<string, string> BuildIterVars(IReadOnlyDictionary<string, string>? row)
        {
            var v = CliWorkspace.BuildVars(state, envName, varOverrides);
            if (row is not null) foreach (var kv in row) v[kv.Key] = kv.Value;
            return v;
        }

        // If --env names an existing environment, make it the capture target so a token captured
        // by one request in this run is reusable by later requests via {{var}}.
        if (envName is not null &&
            state.Environments.FirstOrDefault(e => e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase)) is { } namedEnv)
            state.ActiveEnvironmentId = namedEnv.Id;
        // A chain names the environment its captures write into, created on first use, so a token
        // captured by step 1 has somewhere step 2 can read it from. A typed --env is the more specific
        // instruction, so it wins; with neither, the chain gets no opinion it was not given.
        if (envName is null && chain is not null) envName = ChainRunner.PrepareCaptureEnvironment(state, chain);

        bool record = !noRecord && (workspace is null || recordFlag);
        if (record && workspace is null && services.IsGuiRunning())
        {
            record = false;
            stderr.WriteLine("note: the GUI is running — results were not recorded (it would overwrite them on close).");
        }

        // One cookie jar for the whole run, so a login's Set-Cookie carries to later requests.
        var jar = useCookies ? CookieJarFile.NewContainer() : null;
        if (cookieJarPath is not null && jar is not null)
        {
            try { CookieJarFile.Load(cookieJarPath, jar); }
            catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
        }
        bool capturedAny = false;
        bool tokensCaptured = false;
        // A CI job records exactly what it exercised: every request performed appends a HarEntry
        // (including every redirect hop), written once at the end of the run.
        var harEntries = harPath is not null ? new List<HarEntry>() : null;
        var results = new List<(string Path, RequestModel Model, string Url, ApiResponse Response)>();
        // Kept alongside the tuples above so the markdown report can name what each step
        // captured; the tuple shape is load-bearing for the existing text and JSON output.
        // --origin: one CORS check per request, added to this run's copy only. What is saved at the
        // end is the workspace on disk with the run's results applied, so the collection there is
        // unchanged.
        if (corsOrigin is not null)
            foreach (var model in targets.Select(t => t.Node.Request).Concat(chainSteps.Select(st => st.Node.Request)).OfType<RequestModel>().Distinct())
            {
                var rule = new AssertionRule
                {
                    Enabled = true, Target = AssertTarget.Cors, Path = corsOrigin, Op = AssertOp.Equals,
                    Value = corsCredentials ? "credentials" : "allowed"
                };
                model.Assertions.Add(rule);
            }

        var outcomes = new List<RequestOutcome>();
        // Chain steps that never ran because an earlier one failed. Reported rather than dropped: an
        // output that just stops leaves the reader guessing whether the rest passed.
        var skippedSteps = new List<string>();
        var clock = Stopwatch.StartNew();
        DateTime runStartUtc = DateTime.UtcNow;
        var certCache = new System.Collections.Concurrent.ConcurrentDictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2?>(StringComparer.OrdinalIgnoreCase);
        var runContext = new RequestRunContext
        {
            State = state,
            Client = services.Client,
            Predicates = predicates,
            FindCertificate = thumbprint => certCache.GetOrAdd(thumbprint, services.FindCertificate),
            NoAutoToken = noAutoToken,
            StrictVars = strictVars,
            Record = record,
            ShowRedirects = showRedirects,
            HarIncludeSecrets = harIncludeSecrets,
            Cookies = jar,
            TransportOverride = options => transportOverrides.ApplyTo(options),
            StandingHeaders = services.Profile?.Headers ?? Array.Empty<KeyValuePair<string, string>>(),
            CorsPreflightOrigin = corsPreflight ? corsOrigin : null,
            CorsPreflightCredentials = corsCredentials,
            HarEntries = harEntries,
            Note = line => stderr.WriteLine(line),
            Debug = line => services.Log.Debug(line)
        };

        void Collect(RequestOutcome outcome)
        {
            results.Add((outcome.Label, outcome.Request, outcome.Url, outcome.Response));
            outcomes.Add(outcome);
            capturedAny |= outcome.CapturedValues;
            tokensCaptured |= outcome.CapturedTokens;
        }

        if (chain is not null)
        {
            for (int iter = 1; iter <= repeat; iter++)
            {
                var vars = new RunVariables(() => BuildIterVars(null));
                var chainResult = ChainRunner
                    .RunAsync(chainSteps, runContext, vars, progress: null, services.Cancel)
                    .GetAwaiter().GetResult();
                foreach (var outcome in chainResult.Steps) Collect(outcome);
                skippedSteps.AddRange(chainResult.SkippedLabels);
                if (failFast && chainResult.Steps.Any(s => !s.Passed)) break;
            }
        }
        else if (parallel > 1)
        {
            var work = new List<(string Label, CollectionNode Node, IReadOnlyDictionary<string, string>? Row)>();
            for (int iter = 1; iter <= repeat; iter++)
            {
                string iterPrefix = repeat > 1 ? $"[run {iter}] " : "";
                int rowIndex = 0;
                foreach (var row in rows)
                {
                    rowIndex++;
                    string rowPrefix = dataFile is null ? "" : $"[row {rowIndex}] ";
                    foreach (var (path, node) in targets)
                        work.Add((iterPrefix + rowPrefix + path, node, row));
                }
            }
            var slotOutcomes = new RequestOutcome?[work.Count];
            var slotSkipped = new bool[work.Count];
            int failedFlag = 0;
            int nextIdx = -1;
            int workers = Math.Min(parallel, work.Count);
            var tasks = new Task[workers];
            for (int w = 0; w < workers; w++)
            {
                tasks[w] = Task.Run(async () =>
                {
                    while (!services.Cancel.IsCancellationRequested)
                    {
                        int idx = Interlocked.Increment(ref nextIdx);
                        if (idx >= work.Count) return;
                        if (failFast && Volatile.Read(ref failedFlag) != 0)
                        {
                            slotSkipped[idx] = true;
                            continue;
                        }
                        var item = work[idx];
                        var vars = new RunVariables(() => BuildIterVars(item.Row));
                        var outcome = await RequestRunner.RunAsync(item.Label, item.Node, runContext, vars, services.Cancel);
                        slotOutcomes[idx] = outcome;
                        if (!outcome.Passed) Volatile.Write(ref failedFlag, 1);
                    }
                }, CancellationToken.None);
            }
            Task.WhenAll(tasks).GetAwaiter().GetResult();
            for (int i = 0; i < work.Count; i++)
            {
                if (slotOutcomes[i] is { } o) Collect(o);
                else if (slotSkipped[i]) skippedSteps.Add(work[i].Label);
            }
        }
        else
        {
            bool stopped = false;
            for (int iter = 1; iter <= repeat; iter++)
            {
                string iterPrefix = repeat > 1 ? $"[run {iter}] " : "";
                int rowIndex = 0;
                foreach (var row in rows)
                {
                    rowIndex++;
                    var vars = new RunVariables(() => BuildIterVars(row));
                    string label = iterPrefix + (dataFile is null ? "" : $"[row {rowIndex}] ");
                    foreach (var (path, node) in targets)
                    {
                        if (stopped)
                        {
                            skippedSteps.Add(label + path);
                            continue;
                        }
                        var outcome = RequestRunner.RunAsync(label + path, node, runContext, vars, services.Cancel)
                                                   .GetAwaiter().GetResult();
                        Collect(outcome);
                        if (failFast && !outcome.Passed) stopped = true;
                    }
                }
            }
        }
        clock.Stop();

        bool guiBlocksLiveWrite = workspace is null && services.IsGuiRunning();
        if ((record || capturedAny || tokensCaptured) && !guiBlocksLiveWrite)
        {
            // Applied to the workspace as it is now, read and written under the workspace lock: a run
            // can take minutes, and a pin, token or edit another process saved meanwhile is kept.
            var captured = outcomes.SelectMany(o => o.Captures).Where(c => c.Ok)
                                   .Select(c => c.Variable).Distinct(StringComparer.Ordinal).ToList();
            try
            {
                CliWorkspace.Update(workspace, services.LiveStatePath,
                    fresh => ApplyRunChanges(state, fresh, activeEnvironmentAtLoad, tokensAtLoad, runStartUtc, captured, record),
                    stderr);
            }
            catch (Exception ex) { stderr.WriteLine($"warning: could not save results: {ex.Message}"); }
        }
        else if ((capturedAny || tokensCaptured) && guiBlocksLiveWrite)
        {
            stderr.WriteLine("note: the GUI is running — captured values were not saved (it would overwrite them on close).");
        }

        if (cookieJarPath is not null && jar is not null)
        {
            try { CookieJarFile.Save(cookieJarPath, jar); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { stderr.WriteLine($"warning: could not write --cookie-jar {cookieJarPath}: {ex.Message}"); }
        }
        if (harPath is not null && harEntries is not null)
        {
            File.WriteAllText(harPath, HarWriter.Write(harEntries, HarCreatorVersion()));
            stderr.WriteLine($"wrote HAR to {harPath} ({harEntries.Count} entr{(harEntries.Count == 1 ? "y" : "ies")})");
        }

        int passed = outcomes.Count(o => o.Passed);
        int failed = outcomes.Count - passed;

        if (json)
        {
            stdout.WriteLine(JsonText.Indented(w =>
            {
                w.WriteStartObject();
                w.WriteStartArray("results");
                foreach (var o in outcomes)
                {
                    w.WriteStartObject();
                    w.WriteString("path", o.Label);
                    w.WriteString("method", o.Request.Method);
                    // The URL actually sent (resolver already applied), not recomputed from the model —
                    // recomputing here would report "%7B%7Btok%7D%7D" for a request that actually sent
                    // the resolved value.
                    w.WriteString("url", o.Url);
                    w.NumberOrNull("status", o.Response.StatusCode);
                    w.WriteNumber("elapsedMs", Math.Round(o.Response.Elapsed.TotalMilliseconds));
                    w.WriteNumber("sizeBytes", o.Response.Body.LongLength);
                    w.WriteBoolean("passed", o.Passed);
                    if (o.Assertions is { Count: > 0 } assertions)
                    {
                        w.WriteStartArray("assertions");
                        foreach (var a in assertions)
                        {
                            w.WriteStartObject();
                            w.WriteString("Description", a.Description);
                            w.WriteBoolean("Passed", a.Passed);
                            w.StringOrNull("actual", a.Actual);
                            w.WriteEndObject();
                        }
                        w.WriteEndArray();
                    }
                    else w.WriteNull("assertions");
                    w.StringOrNull("error", o.Response.Error?.Message);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartObject("summary");
                w.WriteNumber("total", outcomes.Count);
                w.WriteNumber("passed", passed);
                w.WriteNumber("failed", failed);
                w.WriteNumber("elapsedMs", clock.ElapsedMilliseconds);
                // A count of zero would be noise in every ordinary run's envelope, so the key appears
                // only when a chain actually stopped short.
                if (skippedSteps.Count > 0) w.WriteNumber("skipped", skippedSteps.Count);
                w.WriteEndObject();
                w.WriteEndObject();
            }));
        }
        else
        {
            foreach (var o in outcomes)
            {
                var r = o.Response;
                string verdict = o.Passed ? "PASS" : "FAIL";
                string status = r.Error is not null ? "ERR" : r.StatusCode?.ToString() ?? "—";
                int assertCount = o.Assertions?.Count ?? 0;
                string detail = r.Error is not null ? $"  ({r.Error.Message})"
                    : assertCount > 0 ? $"  ({assertCount} assertion{(assertCount == 1 ? "" : "s")})" : "";
                stdout.WriteLine(
                    $"{verdict}  {status,4}  {r.Elapsed.TotalMilliseconds,6:F0} ms  {OutputText.Size(r.Body.LongLength),9}  {o.Label}{detail}");
            }
            // Same columns as PASS/FAIL, with an em dash where there is no measurement to report.
            foreach (var label in skippedSteps)
                stdout.WriteLine($"SKIP  {"—",4}  {"—",6} ms  {"—",9}  {label}  (an earlier step failed)");
            stdout.WriteLine($"----\n{outcomes.Count} request{(outcomes.Count == 1 ? "" : "s")} · {passed} passed · {failed} failed" +
                             (skippedSteps.Count > 0 ? $" · {skippedSteps.Count} skipped" : "") +
                             $" · {clock.Elapsed.TotalSeconds:F1} s");
        }

        if (mdFile is not null || mdVault is not null)
            WriteReport(outcomes, skippedSteps, chainName, clock.Elapsed,
                        mdFile, mdVault, mdIncludeSecrets, stderr);
        if (junitFile is not null)
        {
            // As with --md, a failure to write is reported but never changes the run's verdict.
            try
            {
                if (Path.GetDirectoryName(Path.GetFullPath(junitFile)) is { Length: > 0 } folder) Directory.CreateDirectory(folder);
                File.WriteAllText(junitFile, RunReportJunit.Render(BuildReport(outcomes, skippedSteps, chainName, clock.Elapsed), DateTimeOffset.UtcNow));
                stderr.WriteLine($"wrote JUnit results to {junitFile}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                stderr.WriteLine($"warning: could not write --junit {junitFile}: {ex.Message}");
            }
        }
        if (!string.IsNullOrWhiteSpace(htmlReport))
            HtmlReportOutput.Write(htmlReport, HtmlReportBuilder.RenderRun(BuildReport(outcomes, skippedSteps, chainName, clock.Elapsed), DateTimeOffset.UtcNow, CliApp.ProductVersion), stderr);

        return failed == 0 ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static System.Text.RegularExpressions.Regex CompileGlob(string glob)
    {
        var sb = new System.Text.StringBuilder("^");
        foreach (char c in glob)
        {
            if (c == '*') sb.Append(".*");
            else if (c == '?') sb.Append('.');
            else sb.Append(System.Text.RegularExpressions.Regex.Escape(c.ToString()));
        }
        sb.Append('$');
        return new System.Text.RegularExpressions.Regex(sb.ToString(),
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);
    }

    /// <summary>Applies what a run changed in the workspace it loaded (<paramref name="ran"/>) to the
    /// workspace as it is now (<paramref name="fresh"/>): the results it recorded on saved requests,
    /// the values its capture rules stored, the tokens it picked up, and the environment it made
    /// active (<c>--env</c>, or a chain's own).</summary>
    internal static void ApplyRunChanges(AppState ran, AppState fresh, string? activeEnvironmentAtLoad,
        IReadOnlySet<SessionToken> tokensAtLoad, DateTime runStartUtc, IReadOnlyList<string> captured, bool record)
    {
        if (record)
        {
            var targets = new Dictionary<string, CollectionNode>(StringComparer.Ordinal);
            foreach (var node in Flatten(fresh.Collections)) targets.TryAdd(node.Id, node);
            foreach (var node in Flatten(ran.Collections))
                if (node.LastCheckedUtc is { } at && at >= runStartUtc && targets.TryGetValue(node.Id, out var target))
                    target.RecordResult(node.LastStatusCode, at, node.LastStatusCode is >= 200 and < 300 ? node.KnownGood : null);
        }

        bool activeChanged = ran.ActiveEnvironmentId != activeEnvironmentAtLoad;
        if ((activeChanged || captured.Count > 0) &&
            ran.Environments.FirstOrDefault(e => e.Id == ran.ActiveEnvironmentId) is { } env)
        {
            // The same environment on disk: by id, else by name (a chain's environment the run
            // created, which another process may have created too), else a new one like it.
            var target = fresh.Environments.FirstOrDefault(e => e.Id == env.Id)
                         ?? fresh.Environments.FirstOrDefault(e => e.Name.Equals(env.Name, StringComparison.OrdinalIgnoreCase));
            if (target is null)
            {
                target = new ApiEnvironment { Id = env.Id, Name = env.Name };
                fresh.Environments.Add(target);
            }
            if (activeChanged) fresh.ActiveEnvironmentId = target.Id;
            foreach (string name in captured)
                if (env.Variables.FirstOrDefault(v => v.Key == name) is { } variable)
                    CaptureApplier.Store(fresh, name, variable.Value ?? "", target.Id);
        }

        CliWorkspace.ApplyNewTokens(ran, fresh, tokensAtLoad);

        static IEnumerable<CollectionNode> Flatten(IEnumerable<CollectionNode> nodes)
        {
            foreach (var n in nodes)
            {
                if (!n.IsFolder) yield return n;
                foreach (var child in Flatten(n.Children)) yield return child;
            }
        }
    }

    private static RunReport BuildReport(List<RequestOutcome> outcomes, List<string> skipped, string? chainName, TimeSpan elapsed) =>
        new(chainName,
            outcomes.Select(o => new RunReportRow(
                o.Label, o.Request.Method, o.Url, o.Response.StatusCode, o.Response.Elapsed,
                o.Response.Body.LongLength, o.Passed,
                o.Assertions ?? Array.Empty<AssertionResult>(),
                o.Response.Error?.Message,
                o.Captures)).ToList(),
            skipped, elapsed);

    /// <summary>Write the run as a markdown note. As with `doctor --md`, a failure to write is
    /// reported but never changes the run's own verdict: the results are what the caller asked for,
    /// and a CI job must not turn green or red because of a folder permission.</summary>
    private static void WriteReport(List<RequestOutcome> outcomes, List<string> skipped, string? chainName,
                                    TimeSpan elapsed, string? file, string? vault, bool includeSecrets,
                                    TextWriter stderr)
    {
        var when = DateTimeOffset.UtcNow;
        var report = BuildReport(outcomes, skipped, chainName, elapsed);

        string path = file ?? Path.Combine(vault!,
            RunReportMarkdown.VaultPath(report, when).Replace('/', Path.DirectorySeparatorChar));
        // One note per run, always: two runs in the same second (a loop, a CI matrix) get -2, -3…
        if (file is null && File.Exists(path))
        {
            string stem = Path.Combine(Path.GetDirectoryName(path) ?? "", Path.GetFileNameWithoutExtension(path));
            for (int n = 2; File.Exists(path); n++) path = $"{stem}-{n}.md";
        }
        try
        {
            if (Path.GetDirectoryName(path) is { Length: > 0 } folder) Directory.CreateDirectory(folder);
            File.WriteAllText(path, RunReportMarkdown.Render(report, when, includeSecrets));
            stderr.WriteLine($"wrote the run report to {path}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"warning: could not write the run report to {path}: {ex.Message}");
        }
    }

    /// <summary>A request passes when its enabled assertions all pass; with no assertions it falls
    /// back to the historical "a 2xx response is a pass" behaviour.</summary>
    private static bool Passed(RequestModel m, ApiResponse r) => AssertionEvaluator.RequestPassed(m, r);

    /// <summary>Replay a captured HAR's entries, in file order, as an ordered suite — WITH the
    /// selected client certificate attached, which is the entire point: a session captured in a
    /// browser replays authenticated. A HAR entry carries no assertions, so it passes on any 2xx
    /// response. Never writes to saved state (it isn't a saved collection), matching --workspace
    /// semantics.
    /// <para>Under --diff-har (<paramref name="diffOptions"/> non-null, which is the flag: there is
    /// nothing to configure when diffing is off) the pass rule changes — an entry passes only when
    /// its response is identical to the one recorded, status included. That is what makes a captured
    /// session a regression test rather than a liveness check.</para></summary>
    private static int RunHar(
        string path, System.Security.Cryptography.X509Certificates.X509Certificate2? cert, AppState state,
        TransportOverrides transportOverrides, bool showRedirects, bool json,
        TextWriter stdout, TextWriter stderr, CliServices services, TrustPredicates predicates,
        DiffOptions? diffOptions = null, string? htmlReport = null)
    {
        Har har;
        try { har = HarReader.ParseFile(path); }
        catch (HarFormatException ex) { throw new CliDataException(ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new CliDataException($"Could not read HAR file '{path}': {ex.Message}"); }
        if (har.Log.Entries.Count == 0) throw new CliDataException("The HAR has no entries.");

        if (services.SafeMode)
        {
            for (int hi = 0; hi < har.Log.Entries.Count; hi++)
            {
                var hpr = HarReader.ToParsedRequest(har.Log.Entries[hi]);
                if (SafeModePolicy.DescribeHttpBlock(hpr.Method) is { } safeBlock)
                    throw new CliUsageException($"HAR entry {hi + 1} ({hpr.Url}): {safeBlock}");
            }
        }

        var transport = transportOverrides.ApplyTo(new TransportOptions());
        if (ApiClient.ValidateTransport(transport, har.Log.Entries[0].Request.Url) is { } transportProblem)
            throw new CliUsageException(transportProblem);

        var results = new List<(string Label, string Method, string Url, ApiResponse Response, DiffResult? Diff)>();
        var clock = Stopwatch.StartNew();
        int index = 0;
        foreach (var entry in har.Log.Entries)
        {
            index++;
            var pr = HarReader.ToParsedRequest(entry);
            string label = $"entry {index}: {pr.Method} {pr.Url}";
            // A recorded method that is not a valid token ("G ET") is that entry's failure, not the run's.
            HttpMethod method;
            try { method = new HttpMethod(pr.Method.Trim()); }
            catch (Exception ex) when (ex is ArgumentException or FormatException)
            {
                results.Add((label, pr.Method, pr.Url,
                    new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, $"Invalid request: '{pr.Method}' is not an HTTP method.") }, null));
                continue;
            }
            var request = new ApiRequest
            {
                Method = method,
                Url = pr.Url,
                Headers = services.Profile?.WithStandingHeaders(pr.Headers) ?? pr.Headers,
                Body = pr.Body,
                ContentType = pr.ContentType
            };
            string host = TokenService.HostOf(pr.Url);
            var response = services.Client.SendAsync(request, cert,
                transport: transport,
                trustServerCertificate: predicates.For(host),
                cancellationToken: services.Cancel).GetAwaiter().GetResult();
            // A transport failure produced no response to compare; it fails on its own terms below.
            DiffResult? diff = diffOptions is not null && response.Error is null
                ? ResponseDiff.Compare(DiffBaseline.FromEntry(entry), ResponseSnapshot.From(response), diffOptions)
                : null;
            results.Add((label, pr.Method, pr.Url, response, diff));
            if (diff is { Identical: false })
                foreach (var line in DiffText.Format(diff).Split('\n'))
                    stderr.WriteLine($"{label}: {line}");
            if (showRedirects && response.Redirects.Count > 0)
                foreach (var line in OutputText.RedirectLines(response.Redirects).Split('\n'))
                    stderr.WriteLine($"{label}:{line}");
        }
        clock.Stop();

        // Under --diff-har the diff *is* the verdict: the status is one of the things it compares, so
        // "it answered 200" no longer carries any information the diff hasn't already weighed.
        bool EntryPassed((string Label, string Method, string Url, ApiResponse Response, DiffResult? Diff) r) =>
            diffOptions is not null ? r.Diff is { Identical: true } : r.Response.IsSuccess;

        int passed = results.Count(EntryPassed);
        int failed = results.Count - passed;

        if (json)
        {
            stdout.WriteLine(JsonText.Indented(w =>
            {
                w.WriteStartObject();
                w.WriteStartArray("results");
                foreach (var r in results)
                {
                    w.WriteStartObject();
                    w.WriteString("path", r.Label);
                    w.WriteString("method", r.Method);
                    w.WriteString("url", r.Url);
                    w.NumberOrNull("status", r.Response.StatusCode);
                    w.WriteNumber("elapsedMs", Math.Round(r.Response.Elapsed.TotalMilliseconds));
                    w.WriteNumber("sizeBytes", r.Response.Body.LongLength);
                    w.WriteBoolean("passed", EntryPassed(r));
                    if (r.Diff is null) w.WriteNull("diff");
                    else
                    {
                        w.WriteStartObject("diff");
                        w.WriteBoolean("identical", r.Diff.Identical);
                        w.NumberOrNull("statusBefore", r.Diff.StatusBefore);
                        w.NumberOrNull("statusAfter", r.Diff.StatusAfter);
                        w.WriteStartArray("headers");
                        foreach (var h in r.Diff.Headers)
                        {
                            w.WriteStartObject();
                            w.WriteString("name", h.Name);
                            w.StringOrNull("before", h.Before);
                            w.StringOrNull("after", h.After);
                            w.WriteEndObject();
                        }
                        w.WriteEndArray();
                        w.WriteStartArray("body");
                        foreach (var b in r.Diff.Body)
                        {
                            w.WriteStartObject();
                            w.WriteString("path", b.Path);
                            w.WriteString("kind", b.Kind.ToString());
                            w.StringOrNull("before", b.Before);
                            w.StringOrNull("after", b.After);
                            w.WriteEndObject();
                        }
                        w.WriteEndArray();
                        w.WriteEndObject();
                    }
                    w.StringOrNull("error", r.Response.Error?.Message);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartObject("summary");
                w.WriteNumber("total", results.Count);
                w.WriteNumber("passed", passed);
                w.WriteNumber("failed", failed);
                w.WriteNumber("elapsedMs", clock.ElapsedMilliseconds);
                w.WriteEndObject();
                w.WriteEndObject();
            }));
        }
        else
        {
            foreach (var result in results)
            {
                var (label, _, _, r, entryDiff) = result;
                string verdict = EntryPassed(result) ? "PASS" : "FAIL";
                string status = r.Error is not null ? "ERR" : r.StatusCode?.ToString() ?? "—";
                int diffCount = entryDiff is null ? 0
                    : entryDiff.Headers.Count + entryDiff.Body.Count
                      + (entryDiff.StatusBefore != entryDiff.StatusAfter ? 1 : 0);
                string detail = r.Error is not null ? $"  ({r.Error.Message})"
                    : entryDiff is { Identical: false }
                        ? $"  ({diffCount} difference{(diffCount == 1 ? "" : "s")})"
                        : "";
                stdout.WriteLine(
                    $"{verdict}  {status,4}  {r.Elapsed.TotalMilliseconds,6:F0} ms  {OutputText.Size(r.Body.LongLength),9}  {label}{detail}");
            }
            stdout.WriteLine($"----\n{results.Count} request{(results.Count == 1 ? "" : "s")} · {passed} passed · {failed} failed · {clock.Elapsed.TotalSeconds:F1} s");
        }

        if (!string.IsNullOrWhiteSpace(htmlReport))
        {
            var harRows = results.Select(r => new RunReportRow(
                r.Label, r.Method, r.Url, r.Response.StatusCode, r.Response.Elapsed,
                r.Response.Body.LongLength, EntryPassed(r),
                Array.Empty<AssertionResult>(),
                r.Response.Error?.Message ?? (r.Diff is { Identical: false } ? DiffText.Format(r.Diff) : null),
                Array.Empty<(string Variable, bool Ok, string? Error)>())).ToList();
            var harRunReport = new RunReport(null, harRows, Array.Empty<string>(), clock.Elapsed);
            HtmlReportOutput.Write(htmlReport, HtmlReportBuilder.RenderRun(
                harRunReport, DateTimeOffset.UtcNow, CliApp.ProductVersion,
                subtitleOverride: $"HAR replay: {Path.GetFileName(path)}"), stderr);
        }

        return failed == 0 ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>The creator version written into a captured HAR document — the same idiom as
    /// <c>certapi --version</c>: the assembly's informational version with any <c>+build</c>
    /// metadata stripped.</summary>
    private static string HarCreatorVersion()
    {
        var version = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        int plus = version.IndexOf('+');
        return plus > 0 ? version[..plus] : version;
    }
}
