using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class FuzzCommand
{
    public static string Help => HelpText.For("fuzz");

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? wordlist = args.Value("-w", "--wordlist");
        string? methodsRaw = args.Value("-X", "--methods");
        var headers = args.Values("-H", "--header");
        string? bearer = args.Value("--bearer");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? timeoutRaw = args.Value("--timeout");
        string? envName = args.Value("--env");
        var varOverrides = args.Values("--var");
        bool strictVars = args.Flag("--strict-vars");
        bool noAutoToken = args.Flag("--no-auto-token");
        string? concurrencyRaw = args.Value("--concurrency");
        string? delayRaw = args.Value("--delay");
        string? hideRaw = args.Value("--hide");
        string? matchRaw = args.Value("--match");
        bool all = args.Flag("--all");
        bool json = args.Flag("--json");
        string? outFile = args.Value("-o", "--output");
        string? saveCollection = args.Value("--save-collection");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool quiet = args.Flag("-q", "--quiet");
        bool rawEngine = args.Flag("--raw-engine");
        string? harPath = args.Value("--har");
        bool harIncludeSecrets = args.Flag("--har-include-secrets");
        // --show-redirects is accepted and has nothing to report: probes never follow redirects.
        var transportOverrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        // Resolve the certificate (store or file) before Positionals() rejects its options.
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        string baseUrl = positionals[0];
        var match = matchRaw is null ? null : ParseCodes(matchRaw, "--match");
        var hide = hideRaw is null ? null : ParseCodes(hideRaw, "--hide");

        // An explicit --workspace that doesn't exist is an error — unless --save-collection is
        // creating it (a discovery write starts from an empty workspace).
        if (workspace is not null && saveCollection is null && !WorkspaceStore.Exists(workspace))
            throw new CliDataException($"Workspace not found: {workspace}");

        // --har's directory must exist before the first probe goes out, not merely before the write.
        if (harPath is not null)
        {
            if (rawEngine)
                throw new CliUsageException("--raw-engine cannot be combined with --har (HAR capture requires full response bodies and headers).");
            var harDir = Path.GetDirectoryName(Path.GetFullPath(harPath));
            if (!Directory.Exists(harDir)) throw new CliUsageException($"--har directory does not exist: {harDir}");
        }

        int timeout = ParsePositive(timeoutRaw, 100, "--timeout");
        int concurrency = ParsePositive(concurrencyRaw, 8, "--concurrency");
        int delay = ParseNonNegative(delayRaw, 0, "--delay");
        var methods = (methodsRaw ?? "GET").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(m => m.ToUpperInvariant()).ToArray();
        MethodOption.RequireList(methodsRaw, "-X/--methods", methods.Length);
        if (services.SafeMode)
        {
            foreach (var m in methods)
                if (SafeModePolicy.DescribeHttpBlock(m) is { } safeBlock)
                    throw new CliUsageException(safeBlock);
        }

        // ---- variables ----
        var state = LoadState(workspace, services, stderr);
        var tokensAtLoad = CliWorkspace.TokensAtLoad(state);
        // Every probe targets the same base URL, so one predicate covers the whole run — and,
        // unlike a fresh lambda per probe, lets probes to the same host share a pooled connection.
        var predicates = new TrustPredicates(state);
        var vars = CliWorkspace.BuildVars(state, envName, varOverrides);
        var unresolved = new List<string>();
        string R(string s, Func<string, string?>? environment = null)
        {
            var (resolved, missing) = VariableResolver.Resolve(s ?? "", vars, environment);
            foreach (var m in missing) if (!unresolved.Contains(m)) unresolved.Add(m);
            return resolved;
        }
        baseUrl = R(baseUrl);

        // Probes never follow redirects — a 3xx is a discovery signal, not something to chase — so
        // that is the baseline the flags apply over. Every probe shares this host, so one check
        // against the base URL settles whether the combination is usable at all.
        var transport = transportOverrides.ApplyTo(
            new TransportOptions { FollowRedirects = false, IgnoreServerCertificateErrors = insecure });
        if (ApiClient.ValidateTransport(transport, baseUrl) is { } transportProblem)
            throw new CliUsageException(transportProblem);

        // ---- wordlist ----
        string listText;
        // A public wordlist can hold lines in other encodings: such a byte is asked for as it is in the list.
        if (wordlist == "-") listText = input.ReadToEnd().Replace(InputText.BadByte, '%');
        else if (wordlist is null) listText = BuiltInWordlist.Text;   // no -w: use the built-in starter list
        else if (!File.Exists(wordlist)) throw new CliDataException($"Wordlist not found: {wordlist}");
        else
        {
            using var list = new StreamReader(wordlist, InputText.Utf8, detectEncodingFromByteOrderMarks: true);
            listText = list.ReadToEnd().Replace(InputText.BadByte, '%');
        }
        var entries = EndpointList.Parse(listText);
        if (entries.Count == 0) throw new CliDataException("The wordlist has no endpoints (only blanks/comments).");
        if (services.SafeMode)
        {
            // A line of a wordlist can name a method of its own.
            var refused = entries.Where(e => e.Method is not null && SafeModePolicy.DescribeHttpBlock(e.Method) is not null).ToList();
            if (refused.Count > 0 && wordlist is not null)
                throw new CliUsageException($"The wordlist has '{refused[0].Method} {refused[0].Path}'{(refused.Count > 1 ? $" and {refused.Count - 1} more like it" : "")}. {SafeModePolicy.DescribeHttpBlock(refused[0].Method!)}");
            if (refused.Count > 0)
            {
                entries = entries.Except(refused).ToList();
                if (!quiet) stderr.WriteLine($"note: safe mode leaves out {refused.Count} entries of the built-in list that are not read-only");
            }
        }
        // {{env:NAME}} stays as written here: wordlists are downloaded, and a line of one must not
        // be able to send this machine's environment variables to the server.
        // Nor does a line that names another server get anything meant for this one: the workspace's
        // variables, the headers that sign in, or the client certificate.
        bool Elsewhere(string path) => path.StartsWith("http", StringComparison.OrdinalIgnoreCase) &&
            RequestGuards.OriginChanged(baseUrl, UrlHelper.Combine(baseUrl, path)) is not null;
        if (listText.Contains("{{", StringComparison.Ordinal))
            entries = entries.Select(e => Elsewhere(e.Path) ? e : e with { Path = R(e.Path, environment: _ => null) }).ToList();
        int elsewhere = entries.Count(e => Elsewhere(e.Path));
        if (wordlist is null && !quiet)
            stderr.WriteLine($"note: no wordlist given — using the built-in starter list ({entries.Count} endpoints; pass -w <file> for a thorough sweep)");

        // ---- headers / auth ----
        var headerPairs = new List<KeyValuePair<string, string>>();
        foreach (var raw in headers)
        {
            int colon = raw.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
            headerPairs.Add(new(R(raw[..colon].Trim()), R(raw[(colon + 1)..].Trim())));
        }
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", headerPairs) is { } overrideBlock)
            throw new CliUsageException(overrideBlock);
        if (bearer is not null) AddressCredentials.Add(headerPairs, "Bearer " + R(bearer));
        if (unresolved.Count > 0)
        {
            // A wordlist of template expressions ({{7*7}}) has as many of these as it has lines.
            string tokens = string.Join(", ", unresolved.Take(10).Select(u => "{{" + u + "}}")) +
                            (unresolved.Count > 10 ? $" and {unresolved.Count - 10} more" : "");
            if (strictVars) throw new CliDataException($"Unresolved variables: {tokens}");
            stderr.WriteLine($"warning: unresolved variables: {tokens}");
        }
        if (elsewhere > 0 && !quiet && (cert is not null || headerPairs.Any(h => SecretHeaders.IsSecret(h.Key))))
            stderr.WriteLine($"note: {elsewhere} line{(elsewhere == 1 ? " of the wordlist names" : "s of the wordlist name")} another server; the credentials given for the base URL are not sent there");

        RawHttpProbeClient? rawProbe = null;
        if (rawEngine)
        {
            if (RawHttpProbeClient.CanHandleTransport(baseUrl, transport))
            {
                string? primaryHost = Uri.TryCreate(baseUrl, UriKind.Absolute, out var bu) ? bu.IdnHost : null;
                rawProbe = new RawHttpProbeClient(cert, transport, host => predicates.For(host), concurrency, primaryHost);
            }
            else if (!json && !quiet)
            {
                stderr.WriteLine("note: --raw-engine does not support the active transport options (proxy, HTTP/2/3, --offline, --ca-file, --pinnedpubkey, --resolve, --connect-to, --interface, --unix-socket, --named-pipe, --revocation, or retries); using the standard HTTP client.");
            }
        }

        var plan = new FuzzPlan
        {
            BaseUrl = baseUrl,
            Entries = entries,
            Methods = methods,
            Headers = headerPairs,
            Concurrency = concurrency,
            DelayMs = delay,
            DiscardBody = harPath is null && (noAutoToken || rawProbe is not null)
        };

        // The send delegate owns transport: per-request auto-token attach + capture, the cert,
        // insecure, and the timeout.
        var captureLock = new object();
        // A pinned server-certificate thumbprint lets a probe through even without --insecure;
        // --insecure (above) already trusts anything and is untouched.
        var harEntries = harPath is not null ? new List<HarEntry>() : null;
        async Task<ApiResponse> Send(ApiRequest request, CancellationToken ct)
        {
            bool away = elsewhere > 0 && Elsewhere(request.Url);
            var reqHeaders = request.Headers.Where(h => !away || !SecretHeaders.IsSecret(h.Key)).ToList();
            if (!noAutoToken) { lock (captureLock) TokenService.AutoAttach(state, request.Url, reqHeaders, out _); }
            var probe = request with { Headers = reqHeaders, Timeout = TimeSpan.FromSeconds(timeout) };
            ApiResponse response;
            if (rawProbe is not null && !away && rawProbe.CanHandleProbe(probe))
            {
                response = await rawProbe.ProbeAsync(probe, ct);
            }
            else
            {
                response = await services.Client.SendAsync(probe, away ? null : cert,
                    transport: transport,
                    trustServerCertificate: predicates.For(TokenService.HostOf(request.Url)),
                    cancellationToken: ct);
            }
            if (!noAutoToken && !plan.DiscardBody && response.Error is null)
                lock (captureLock) TokenService.Capture(state, response.FinalUrl(request.Url), response.Body, response.ContentType, response.Headers);
            // Probes never follow redirects, so one entry per probe (no redirect hops to unfold).
            if (harEntries is not null)
                lock (captureLock) harEntries.Add(HarWriter.FromExchange(probe, response, harIncludeSecrets));
            return response;
        }

        int lastReported = 0;
        var progressLock = new object();
        var progress = quiet ? null : new InlineProgress<FuzzProgress>(p =>
        {
            // Workers report from concurrent threads with no SynchronizationContext on a console,
            // so serialize the counter update and the \r write to stop them interleaving.
            lock (progressLock)
            {
                if (p.Completed - lastReported >= 10 || p.Completed == p.Total)
                { lastReported = p.Completed; stderr.Write($"\r  probing {p.Completed}/{p.Total}…"); stderr.Flush(); }
            }
        });

        services.Log.Debug($"fuzz {MarkdownSecrets.RedactUrl(baseUrl)} · {entries.Count} entries × {methods.Length} method(s) · concurrency {concurrency}" + (rawProbe is not null ? " · raw-engine" : ""));
        FuzzReport report;
        using (rawProbe)
        {
            report = EndpointFuzzer.RunAsync(plan, Send, progress, services.Cancel).GetAwaiter().GetResult();
        }
        if (!quiet) stderr.WriteLine();
        bool failed = report.AllErrored;
        if (report.Total < report.Planned)
        {
            stderr.WriteLine($"cancelled after {report.Total} of {report.Planned} probes; what they found is below.");
            failed = true;
        }

        // ---- persist the discovered collection, and the tokens the probes captured ----
        // Into the workspace as it is now: a scan takes minutes, and anything another process saved
        // meanwhile is kept.
        if (saveCollection is not null)
        {
            // A saved request resolves {{env:NAME}} when it is run, and {{name}} for any host, which a line
            // of a wordlist must not bring about any more than the scan itself.
            bool FillsIn(FuzzResult r) => ReadsEnvironment(r.Path) || (r.Path.Contains("{{", StringComparison.Ordinal) && Elsewhere(r.Path));
            var found = report.Results.Where(r => FuzzClassifier.IsDiscovery(r.Outcome)).ToList();
            var left = found.Where(FillsIn).ToList();
            if (left.Count > 0)
                stderr.WriteLine($"warning: not saved in '{saveCollection}', because running it would send an environment variable, or a variable to another host: " +
                    string.Join(", ", left.Take(10).Select(r => $"{r.Method} {r.Path}")) + (left.Count > 10 ? $" and {left.Count - 10} more" : ""));
            try
            {
                CliWorkspace.Update(workspace, services.LiveStatePath,
                    fresh =>
                    {
                        SaveDiscovered(fresh, found.Where(r => !FillsIn(r)), baseUrl, r => Elsewhere(r.Path) ? null : cert?.Thumbprint, saveCollection);
                        CliWorkspace.ApplyNewTokens(state, fresh, tokensAtLoad);
                    }, stderr, createIfMissing: true);
            }
            catch (Exception ex)
            {
                stderr.WriteLine($"error: could not save the collection '{saveCollection}': {ex.Message}");
                failed = true;
            }
        }

        // The scan is done, so a file that cannot be written must not take the results with it.
        bool Write(string path, Func<string> text)
        {
            try { File.WriteAllText(path, text()); return true; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
            {
                stderr.WriteLine($"error: could not write {path}: {ex.Message}");
                failed = true;
                return false;
            }
        }

        // ---- output ----
        var shown = Filter(report.Results, all, match, hide);
        if (json)
        {
            string js = BuildJson(report, shown);
            if (outFile is not null && Write(outFile, () => js)) stderr.WriteLine($"wrote {outFile}");
            else stdout.WriteLine(js);
        }
        else
        {
            foreach (var r in shown.OrderByDescending(r => FuzzClassifier.IsDiscovery(r.Outcome)).ThenBy(r => r.StatusCode ?? 999))
                stdout.WriteLine(
                    $"{Label(r.Outcome),-8} {(r.StatusCode?.ToString() ?? "ERR"),4}  {r.Method,-6} {OutputText.Size(r.SizeBytes),9}  {MarkdownSecrets.RedactUrl(r.Path)}{(r.Error is not null ? $"  ({r.Error})" : "")}");
            stdout.WriteLine($"----\n{report.Total} probed · {report.Discovered} discovered · " +
                string.Join(" · ", report.CountsByOutcome.OrderBy(k => k.Key).Select(k => $"{Label(k.Key)} {k.Value}")));
            if (outFile is not null)
            {
                // A line without a method is probed with GET, or with -X, the next time.
                var lines = report.Results.Where(r => FuzzClassifier.IsDiscovery(r.Outcome)).Select(r => r.Method == "GET" ? r.Path : r.Method + " " + r.Path).Distinct();
                if (Write(outFile, () => string.Concat(lines.Select(line => line + Environment.NewLine)))) stderr.WriteLine($"wrote discovered paths to {outFile}");
            }
        }

        if (harPath is not null && harEntries is not null && Write(harPath, () => HarWriter.Write(harEntries, HarCreatorVersion())) && !quiet)
            stderr.WriteLine($"wrote HAR to {harPath} ({harEntries.Count} entr{(harEntries.Count == 1 ? "y" : "ies")})");

        return failed ? ExitCodes.Failure : ExitCodes.Ok;
    }

    private static AppState LoadState(string? workspace, CliServices services, TextWriter stderr) =>
        workspace is not null && !WorkspaceStore.Exists(workspace) ? new AppState()
        : workspace is null && !WorkspaceStore.Exists(services.LiveStatePath) ? new AppState()
        : CliWorkspace.Load(workspace, services.LiveStatePath, stderr);

    private static bool ReadsEnvironment(string path) =>
        VariableResolver.EnvironmentTokens([path]).Count > 0;

    private static void SaveDiscovered(AppState state, IEnumerable<FuzzResult> found, string baseUrl,
        Func<FuzzResult, string?> certThumbprint, string name)
    {
        var folder = state.Collections.FirstOrDefault(c => c.IsFolder && c.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (folder is null) { folder = new CollectionNode { Name = name, IsFolder = true }; state.Collections.Add(folder); }
        foreach (var r in found)
        {
            var model = new RequestModel { Method = r.Method, BaseUrl = baseUrl, Path = r.Path, CertThumbprint = certThumbprint(r) };
            folder.Children.Add(new CollectionNode { Name = $"{r.Method} {r.Path}", IsFolder = false, Request = model });
        }
    }

    private static IReadOnlyList<FuzzResult> Filter(IReadOnlyList<FuzzResult> results, bool all, HashSet<int>? match, HashSet<int>? hide)
    {
        if (all) return results;
        if (match is not null) return results.Where(r => r.StatusCode is { } s && match.Contains(s)).ToList();
        if (hide is not null) return results.Where(r => r.StatusCode is not { } s || !hide.Contains(s)).ToList();
        // Default view: hide the noise — 404s and transport errors.
        return results.Where(r => r.Outcome is not (FuzzOutcome.NotFound or FuzzOutcome.Error)).ToList();
    }

    /// <summary>Status codes separated by commas; 2xx stands for a hundred of them.</summary>
    private static HashSet<int> ParseCodes(string csv, string option)
    {
        var codes = new HashSet<int>();
        foreach (var one in csv.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (one is [>= '1' and <= '9', 'x' or 'X', 'x' or 'X']) codes.UnionWith(Enumerable.Range((one[0] - '0') * 100, 100));
            else if (int.TryParse(one, out int code) && code is >= 100 and <= 999) codes.Add(code);
            else throw new CliUsageException($"{option} expects status codes such as 200,401 or 2xx, got '{one}'.");
        }
        return codes.Count > 0 ? codes : throw new CliUsageException($"{option} expects status codes such as 200,401 or 2xx.");
    }

    private static string BuildJson(FuzzReport report, IReadOnlyList<FuzzResult> shown) =>
        CliJson.WriteIndented(w =>
        {
            w.WriteStartObject();
            w.WriteStartArray("results");
            foreach (var r in shown)
            {
                w.WriteStartObject();
                w.WriteString("method", r.Method);
                w.WriteString("path", MarkdownSecrets.RedactUrl(r.Path));
                w.WriteString("url", MarkdownSecrets.RedactUrl(r.Url));
                CliJson.WriteNullableInt(w, "status", r.StatusCode);
                w.WriteString("outcome", r.Outcome.ToString());
                w.WriteBoolean("discovered", FuzzClassifier.IsDiscovery(r.Outcome));
                w.WriteNumber("sizeBytes", r.SizeBytes);
                w.WriteNumber("elapsedMs", Math.Round(r.Elapsed.TotalMilliseconds));
                CliJson.WriteNullableString(w, "error", r.Error);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteStartObject("summary");
            w.WriteNumber("total", report.Total);
            w.WriteNumber("discovered", report.Discovered);
            if (report.Total < report.Planned) w.WriteNumber("cancelledOf", report.Planned);
            w.WriteStartObject("byOutcome");
            foreach (var kv in report.CountsByOutcome)
                w.WriteNumber(kv.Key.ToString(), kv.Value);
            w.WriteEndObject();
            w.WriteEndObject();
            w.WriteEndObject();
        });

    private static string Label(FuzzOutcome o) => o switch
    {
        FuzzOutcome.Found => "found",
        FuzzOutcome.Redirect => "redirect",
        FuzzOutcome.Unauthorized => "auth",
        FuzzOutcome.MethodNotAllowed => "method",
        FuzzOutcome.NotFound => "404",
        FuzzOutcome.ServerError => "5xx",
        FuzzOutcome.OtherStatus => "other",
        _ => "error"
    };

    private static int ParsePositive(string? raw, int fallback, string opt)
    {
        if (raw is null) return fallback;
        if (!int.TryParse(raw, out var n) || n <= 0) throw new CliUsageException($"{opt} expects a positive number, got '{raw}'.");
        return n;
    }

    private static int ParseNonNegative(string? raw, int fallback, string opt)
    {
        if (raw is null) return fallback;
        if (!int.TryParse(raw, out var n) || n < 0) throw new CliUsageException($"{opt} expects a non-negative number, got '{raw}'.");
        return n;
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
