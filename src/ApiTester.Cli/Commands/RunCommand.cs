using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class RunCommand
{
    private const long BodiesHeldByARun = 64L << 20;

    public static string Help => HelpText.For("run");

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

        // As in send: Windows' slow first-time work runs beside the steps below.
        WarmUp.SystemProxy();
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

        if (targets.Select(t => t.Node.Request).Concat(chainSteps.Select(s => s.Node.Request))
                   .Any(r => r?.EffectiveUrl().StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true))
            WarmUp.Certificates();

        if (services.SafeMode)
        {
            // With the headers the profile and a signature add: one of them may ask for another method, too.
            IReadOnlyList<KeyValuePair<string, string>> AsSent(RequestModel saved)
            {
                var own = saved.Headers.Where(h => h.Enabled).Select(h => new KeyValuePair<string, string>(h.Name, h.Value)).ToList();
                var signature = saved.AuthType == "Hmac" ? new HmacOptions(HmacSettings.FromScope(saved.AuthScope), "") : null;
                return HmacOptions.Beside(services.Profile?.WithStandingHeaders(own) ?? own, signature);
            }
            foreach (var (tPath, tNode) in targets)
            {
                if (tNode.Request is { } rm && SafeModePolicy.DescribeHttpBlock(SafeModePolicy.BeforeVariables(rm.Method), AsSent(rm)) is { } safeBlock)
                    throw new CliUsageException($"{tPath}: {safeBlock}");
            }
            foreach (var step in chainSteps)
            {
                if (step.Node.Request is { } rm && SafeModePolicy.DescribeHttpBlock(SafeModePolicy.BeforeVariables(rm.Method), AsSent(rm)) is { } safeBlock)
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
            { throw new CliDataException($"Could not read data file '{dataFile}': {ImportText.Reason(ex)}"); }
            if (rows.Count == 0) throw new CliDataException($"The data file '{dataFile}' has no rows.");
        }

        Dictionary<string, string> BuildIterVars(IReadOnlyDictionary<string, string>? row) =>
            CliWorkspace.BuildVars(state, envName, varOverrides, row);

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
        if (record && workspace is not null && WorkspaceStore.IsFolder(workspace))
            stderr.WriteLine("warning: --record: a folder workspace has no place for recorded responses, so none are kept. " +
                             "Record in a workspace file, or compare with a saved response file.");

        // One cookie jar for the whole run, so a login's Set-Cookie carries to later requests.
        var jar = useCookies ? CookieJarFile.NewContainer() : null;
        List<CookieJarFile.StoredCookie> jarWas = [];
        if (cookieJarPath is not null && jar is not null)
        {
            try { CookieJarFile.Load(cookieJarPath, jar, out jarWas); }
            catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
        }
        bool capturedAny = false;
        bool tokensCaptured = false;
        // A CI job records exactly what it exercised: every request performed appends a HarEntry
        // (including every redirect hop), written once at the end of the run.
        var harEntries = harPath is not null ? new List<HarEntry>() : null;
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
            RefuseMethod = services.SafeMode ? SafeModePolicy.DescribeHttpBlock : null,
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
            Har = harEntries is not null,
            Note = line => stderr.WriteLine(line),
            Debug = line => services.Log.Debug(line)
        };

        // The report needs only the sizes, and a long run must not hold everything it downloaded.
        // Freeing each large body at once costs more than two milliseconds per megabyte, though, so
        // the first ones stay until the end.
        long heldBytes = 0;
        RequestOutcome Trim(RequestOutcome outcome) =>
            Interlocked.Add(ref heldBytes, outcome.BodyBytes) <= BodiesHeldByARun ? outcome : outcome.WithoutBody();

        void Collect(RequestOutcome outcome)
        {
            outcomes.Add(outcome);
            if (outcome.HarEntries is { } exchanges) harEntries?.AddRange(exchanges);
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
                foreach (var outcome in chainResult.Steps) Collect(Trim(outcome));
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
                        slotOutcomes[idx] = Trim(outcome);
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
                        Collect(Trim(outcome));
                        if (failFast && !outcome.Passed) stopped = true;
                    }
                }
            }
        }
        clock.Stop();

        bool recordingLost = false, jarLost = false;
        if (record || capturedAny || tokensCaptured)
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
            catch (Exception ex)
            {
                // Recording is what an explicit --record is for; without it a run only reports.
                recordingLost = record && recordFlag;
                stderr.WriteLine($"{(recordingLost ? "error" : "warning")}: could not save results: {ex.Message}");
            }
        }

        if (cookieJarPath is not null && jar is not null)
        {
            try { CookieJarFile.Save(cookieJarPath, jar, jarWas); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeoutException)
            {
                jarLost = true;
                stderr.WriteLine($"error: could not write --cookie-jar {cookieJarPath}: {ex.Message}");
            }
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
                    w.WriteString("method", o.Method);
                    // The URL actually sent (resolver already applied), not recomputed from the model —
                    // recomputing here would report "%7B%7Btok%7D%7D" for a request that actually sent
                    // the resolved value. A credential in it stays out, as it does in the reports.
                    w.WriteString("url", MarkdownSecrets.RedactUrl(o.Url));
                    w.NumberOrNull("status", o.Response.StatusCode);
                    w.WriteNumber("elapsedMs", Math.Round(o.Response.Elapsed.TotalMilliseconds));
                    w.WriteNumber("sizeBytes", o.BodyBytes);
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
                    $"{verdict}  {status,4}  {r.Elapsed.TotalMilliseconds,6:F0} ms  {OutputText.Size(o.BodyBytes),9}  {o.Label}{detail}");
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
        bool harLost = harPath is not null && harEntries is not null && !HarOutput.Write(harPath, harEntries, HarCreatorVersion(), stderr);

        return failed == 0 && !recordingLost && !jarLost && !harLost ? ExitCodes.Ok : ExitCodes.Failure;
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
                o.Label, o.Method, o.Url, o.Response.StatusCode, o.Response.Elapsed,
                o.BodyBytes, o.Passed,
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

    private sealed class HarResult(string label, string method, string url, ApiResponse response, DiffResult? diff, int recorded)
    {
        public string Label => label;
        public string Method => method;
        public string Url => url;
        public ApiResponse Response => response;
        public DiffResult? Diff => diff;
        /// <summary>The status the archive has for it.</summary>
        public int Recorded => recorded;
    }

    /// <summary>Replay a captured HAR's entries, in file order, as an ordered suite — WITH the
    /// selected client certificate attached, which is the entire point: a session captured in a
    /// browser replays authenticated. A HAR entry carries no assertions, so it passes on any 2xx
    /// response, or on the redirect it recorded. Never writes to saved state (it isn't a saved
    /// collection), matching --workspace semantics.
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
        // A browser also records what is no request to replay: WebSockets, data: addresses, an extension's files.
        int others = har.Log.Entries.Count(e => CassetteCommand.IsOtherScheme(e.Request.Url));
        if (others == har.Log.Entries.Count) throw new CliDataException("Nothing to replay: no entry of the archive has an http(s) address.");
        if (others > 0) stderr.WriteLine("warning: " + others + " entry(ies) not replayed: not an http(s) address.");

        if (services.SafeMode)
        {
            for (int hi = 0; hi < har.Log.Entries.Count; hi++)
            {
                if (CassetteCommand.IsOtherScheme(har.Log.Entries[hi].Request.Url)) continue;
                var hpr = HarReader.ToParsedRequest(har.Log.Entries[hi]);
                if (SafeModePolicy.DescribeHttpBlock(hpr.Method, services.Profile?.WithStandingHeaders(hpr.Headers) ?? hpr.Headers) is { } safeBlock)
                    throw new CliUsageException($"HAR entry {hi + 1} ({MarkdownSecrets.RedactUrl(hpr.Url)}): {safeBlock}");
            }
        }

        var transport = transportOverrides.ApplyTo(new TransportOptions());
        if (ApiClient.ValidateTransport(transport, har.Log.Entries.First(e => !CassetteCommand.IsOtherScheme(e.Request.Url)).Request.Url) is { } transportProblem)
            throw new CliUsageException(transportProblem);

        // An archive lists a redirect and the request it led to as entries of their own, so following
        // the first would send the second twice.
        var asRecorded = transportOverrides.FollowAsked ? transport : transport with { FollowRedirects = false };

        var results = new List<HarResult>();
        var clock = Stopwatch.StartNew();
        int index = 0;
        foreach (var entry in har.Log.Entries)
        {
            index++;
            if (CassetteCommand.IsOtherScheme(entry.Request.Url)) continue;
            var pr = HarReader.ToParsedRequest(entry);
            string label = $"entry {index}: {pr.Method} {MarkdownSecrets.RedactUrl(pr.Url)}";
            // Sending it empty would be another request than the recorded one, and a pass for it no
            // answer about the recorded one.
            if (HarReader.MissingBody(entry) is { } missing)
            {
                results.Add(new(label, pr.Method, pr.Url,
                    new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, $"Not replayed: {missing}.") }, null, 0));
                continue;
            }
            // A recorded method that is not a valid token ("G ET") is that entry's failure, not the run's.
            HttpMethod method;
            try { method = new HttpMethod(pr.Method.Trim()); }
            catch (Exception ex) when (ex is ArgumentException or FormatException)
            {
                results.Add(new(label, pr.Method, pr.Url,
                    new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, $"Invalid request: '{pr.Method}' is not an HTTP method.") }, null, 0));
                continue;
            }
            var request = new ApiRequest
            {
                Method = method,
                Url = pr.Url,
                Headers = services.Profile?.WithStandingHeaders(pr.Headers) ?? pr.Headers,
                Body = pr.Body,
                BodyBytes = pr.BodyBytes,
                // The recorded body had no type of its own: "" keeps one from being made up for it.
                ContentType = pr.ContentType ?? (pr.Body is not null || pr.BodyBytes is not null ? "" : null)
            };
            string host = TokenService.HostOf(pr.Url);
            int recorded = entry.Response.Status;
            var response = services.Client.SendAsync(request, cert,
                transport: recorded is >= 300 and < 400 ? asRecorded : transport,
                trustServerCertificate: predicates.For(host),
                cancellationToken: services.Cancel).GetAwaiter().GetResult();
            // A transport failure produced no response to compare; it fails on its own terms below.
            DiffResult? diff = diffOptions is not null && response.Error is null
                ? ResponseDiff.WithoutCredentials(ResponseDiff.Compare(DiffBaseline.FromEntry(entry), DiffBaseline.AsRecorded(entry, response), diffOptions))
                : null;
            results.Add(new(label, pr.Method, pr.Url, response, diff, recorded));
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
        bool EntryPassed(HarResult r) =>
            diffOptions is not null ? r.Diff is { Identical: true }
                : r.Response.IsSuccess || (r.Response.Error is null && r.Recorded is >= 300 and < 400 && r.Response.StatusCode == r.Recorded);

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
                    w.WriteString("url", MarkdownSecrets.RedactUrl(r.Url));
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
                var (label, r, entryDiff) = (result.Label, result.Response, result.Diff);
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
                r.Response.Error?.Message ?? (r.Diff is { Identical: false } diff
                    ? DiffText.Format(diff with { Body = ResponseDiff.WithoutSecrets(diff.Body, r.Response.ContentType) }) : null),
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
