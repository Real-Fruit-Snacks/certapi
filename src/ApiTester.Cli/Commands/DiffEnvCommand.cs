using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class DiffEnvCommand
{
    public static string Help => HelpText.For("diff-env");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        string? collectionOpt = args.Value("--collection");
        string? openApiPath = args.Value("--openapi");
        var pathsComma = args.Values("--paths");
        var pathsSingle = args.Values("--path");
        string? leftEnvName = args.Value("--left");
        string? rightEnvName = args.Value("--right");
        string? leftUrl = args.Value("--left-url");
        string? rightUrl = args.Value("--right-url");
        var varSpecs = args.Values("--var");

        string? leftCertQuery = args.Value("--left-cert");
        string? rightCertQuery = args.Value("--right-cert");
        string? leftCertFile = args.Value("--left-cert-file");
        string? rightCertFile = args.Value("--right-cert-file");
        string? leftCertPw = args.Value("--left-cert-password");
        string? rightCertPw = args.Value("--right-cert-password");
        string? leftKeyFile = args.Value("--left-key-file");
        string? rightKeyFile = args.Value("--right-key-file");
        CertificateFileOptions.Require(leftCertFile, leftCertPw, leftKeyFile, "left-");
        CertificateFileOptions.Require(rightCertFile, rightCertPw, rightKeyFile, "right-");
        var leftCaFiles = args.Values("--left-ca-file");
        var rightCaFiles = args.Values("--right-ca-file");
        bool leftInsecure = args.Flag("--left-insecure");
        bool rightInsecure = args.Flag("--right-insecure");

        bool includeMutations = args.Flag("--include-mutations");
        string? origin = args.Value("--origin");
        var headerLines = args.Values("-H", "--header");
        var ignorePaths = args.Values("--ignore-path");
        var ignoreHeaders = args.Values("--ignore-header");
        string? samplesRaw = args.Value("--samples");
        string? maxRatioRaw = args.Value("--max-latency-ratio");
        string? concurrencyRaw = args.Value("--concurrency");
        string? timeoutRaw = args.Value("--timeout");
        string failOnRaw = args.Value("--fail-on") ?? "breaking";

        bool json = args.Flag("--json");
        string? junitPath = args.Value("--junit");
        bool ghAnnotations = args.Flag("--github-annotations");
        string? htmlReport = args.Value("--html-report");

        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool sharedInsecure = args.Switch("--insecure", services.Profile?.Insecure);
        var transportOverrides = TransportFlags.Parse(args, out _, environment: services.Environment, services.Profile);
        var sharedCert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count > 1)
            throw new CliUsageException(Help);
        if (positionals.Count == 1)
        {
            if (collectionOpt is not null)
                throw new CliUsageException("Specify the collection path either positionally or with --collection, not both.");
            collectionOpt = positionals[0];
        }

        if (json && ghAnnotations)
            throw new CliUsageException("--json and --github-annotations both write to stdout; give one.");
        if (services.SafeMode && includeMutations)
            throw new CliUsageException("Blocked by --safe-mode: --include-mutations is not permitted in corporate read-only safe mode.");

        if (leftEnvName is null && leftUrl is null)
            throw new CliUsageException("Specify the Left baseline environment with --left <env> and/or --left-url <url>.");
        if (rightEnvName is null && rightUrl is null)
            throw new CliUsageException("Specify the Right candidate environment with --right <env> and/or --right-url <url>.");

        if (leftUrl is not null && (!Uri.TryCreate(leftUrl, UriKind.Absolute, out var lu) || lu.Scheme is not ("http" or "https")))
            throw new CliUsageException($"--left-url expects an absolute http(s) URL, got '{leftUrl}'.");
        if (rightUrl is not null && (!Uri.TryCreate(rightUrl, UriKind.Absolute, out var ru) || ru.Scheme is not ("http" or "https")))
            throw new CliUsageException($"--right-url expects an absolute http(s) URL, got '{rightUrl}'.");

        var failThreshold = failOnRaw.ToLowerInvariant() switch
        {
            "breaking" => DriftFailThreshold.Breaking,
            "warning" => DriftFailThreshold.Warning,
            "any" => DriftFailThreshold.Any,
            _ => throw new CliUsageException($"--fail-on expects breaking, warning, or any; got '{failOnRaw}'.")
        };

        int samples = ParseInt(samplesRaw, 1, 1, EnvironmentDriftRunner.MaxSamples, "--samples");
        int concurrency = ParseInt(concurrencyRaw, 4, 1, EnvironmentDriftRunner.MaxConcurrency, "--concurrency");
        int defaultTimeout = services.Profile?.Timeout is int pt && pt is >= 1 and <= 86400 ? pt : 100;
        int timeoutSec = ParseInt(timeoutRaw, defaultTimeout, 1, 86400, "--timeout");
        double maxLatencyRatio = 2.0;
        if (maxRatioRaw is not null && (!double.TryParse(maxRatioRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out maxLatencyRatio) || maxLatencyRatio <= 1.0))
            throw new CliUsageException($"--max-latency-ratio expects a number > 1.0, got '{maxRatioRaw}'.");

        if (htmlReport is not null)
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(htmlReport));
            if (dir is not null && !Directory.Exists(dir))
                throw new CliUsageException($"--html-report directory does not exist: {dir}");
        }
        if (junitPath is not null)
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(junitPath));
            if (dir is not null && !Directory.Exists(dir))
                throw new CliUsageException($"--junit directory does not exist: {dir}");
        }

        var cliVars = ParseVars(varSpecs);
        var extraHeaders = ParseHeaders(headerLines);

        // Determine source mode: --openapi, --paths/--path, or workspace collections
        var explicitPaths = new List<string>();
        foreach (string group in pathsComma)
        {
            foreach (string p in group.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                explicitPaths.Add(p);
        }
        explicitPaths.AddRange(pathsSingle);

        int sourceCount = (openApiPath is not null ? 1 : 0) + (explicitPaths.Count > 0 ? 1 : 0);
        if (sourceCount > 1)
            throw new CliUsageException("Use one operation source: --openapi, --paths/--path, or a workspace collection.");
        if (sourceCount > 0 && collectionOpt is not null)
            throw new CliUsageException("Collection path cannot be combined with --openapi or --paths.");

        bool needsWorkspace = sourceCount == 0 || leftEnvName is not null || rightEnvName is not null || workspace is not null;
        AppState state;
        if (needsWorkspace)
        {
            string wsPath = workspace ?? services.LiveStatePath;
            if (!WorkspaceStore.Exists(wsPath))
            {
                if (workspace is not null || sourceCount == 0 || leftEnvName is not null || rightEnvName is not null)
                    throw new CliDataException($"Workspace not found: {wsPath}");
                state = new AppState();
            }
            else
            {
                state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
            }
        }
        else
        {
            state = new AppState();
        }

        List<DriftOperation> operations;
        if (openApiPath is not null)
        {
            if (!File.Exists(openApiPath))
                throw new CliDataException($"OpenAPI specification not found: {openApiPath}");
            try
            {
                var leftOut = new List<string>();
                operations = EnvironmentDriftRunner.FromOpenApi(InputFile.ReadText(openApiPath), cliVars, leftOut);
                foreach (string warning in leftOut) stderr.WriteLine("warning: " + warning);
            }
            catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not read OpenAPI specification '{openApiPath}': {ImportText.Reason(ex)}");
            }
            // A document has no such variables, and what looks like one would be filled in.
            operations.RemoveAll(op =>
            {
                var environment = VariableResolver.EnvironmentTokens([op.UrlTemplate]);
                if (environment.Count > 0)
                    stderr.WriteLine($"warning: '{op.Name}' is not compared: the document has {string.Join(", ", environment)} in its path, and a request would send the value of that environment variable to both servers.");
                return environment.Count > 0;
            });
        }
        else if (explicitPaths.Count > 0)
        {
            operations = EnvironmentDriftRunner.FromPaths(explicitPaths);
        }
        else
        {
            operations = EnvironmentDriftRunner.FromWorkspace(state, collectionOpt);
        }

        if (operations.Count == 0)
            throw new CliDataException("No operations found to compare.");
        if (services.SafeMode)
            foreach (var op in operations)
                if (SafeModePolicy.IsSafeHttpMethod(SafeModePolicy.BeforeVariables(op.Method)) &&   // the others are not sent
                    (SafeModePolicy.DescribeHttpBlock("GET", extraHeaders) ?? SafeModePolicy.DescribeHttpBlock("GET", HmacOptions.Beside(op.Headers, op.AuthType, op.AuthScope))) is { } blocked)
                    throw new CliUsageException(blocked);

        bool localMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        var leftCert = ResolveSideCert("left", leftCertQuery, leftCertFile, leftCertPw, leftKeyFile, localMachine, sharedCert, services, stderr);
        var rightCert = ResolveSideCert("right", rightCertQuery, rightCertFile, rightCertPw, rightKeyFile, localMachine, sharedCert, services, stderr);

        var leftVars = BuildSideVars(state, leftEnvName, cliVars);
        var rightVars = BuildSideVars(state, rightEnvName, cliVars);

        var baseTransport = transportOverrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = sharedInsecure });
        var leftTransport = BuildSideTransport(baseTransport, leftCaFiles, leftInsecure);
        var rightTransport = BuildSideTransport(baseTransport, rightCaFiles, rightInsecure);

        if (ApiClient.ValidateTransport(leftTransport, leftUrl ?? "") is { } leftProblem)
            throw new CliUsageException(leftProblem);
        if (ApiClient.ValidateTransport(rightTransport, rightUrl ?? "") is { } rightProblem)
            throw new CliUsageException(rightProblem);

        var predicates = state.TrustedServerCerts.Count > 0 ? new TrustPredicates(state) : null;
        Func<string, Func<X509Certificate2?, bool>?>? trustForHost = predicates is null
            ? null
            // As in batch: a redirect can lead to a host that has a pin from one that has none.
            : host => predicates.For(TrustService.HasPinsForHost(state, host) ? host : "");

        var leftSide = new DriftSideConfig
        {
            Name = CassetteArchive.RedactUrlOrRelative(leftEnvName ?? leftUrl ?? "left"),
            BaseUrl = leftUrl,
            Variables = leftVars,
            ClientCertificate = leftCert,
            Transport = leftTransport,
            TrustForHost = trustForHost,
            ExtraHeaders = extraHeaders
        };
        var rightSide = new DriftSideConfig
        {
            Name = CassetteArchive.RedactUrlOrRelative(rightEnvName ?? rightUrl ?? "right"),
            BaseUrl = rightUrl,
            Variables = rightVars,
            ClientCertificate = rightCert,
            Transport = rightTransport,
            TrustForHost = trustForHost,
            ExtraHeaders = extraHeaders
        };

        var runOptions = new DriftRunOptions
        {
            IncludeMutations = includeMutations,
            SafeMode = services.SafeMode,
            Origin = origin,
            Samples = samples,
            MaxLatencyRatio = maxLatencyRatio,
            Concurrency = concurrency,
            Timeout = TimeSpan.FromSeconds(timeoutSec),
            IgnorePaths = ignorePaths,
            IgnoreHeaders = ignoreHeaders,
            EnvironmentLookup = services.Environment
        };

        var report = EnvironmentDriftRunner.RunAsync(
            services.Client, operations, leftSide, rightSide, runOptions, services.Cancel)
            .GetAwaiter().GetResult();

        if (junitPath is not null)
        {
            string xml = EnvironmentDriftRunner.RenderJUnit(report, failThreshold);
            File.WriteAllText(junitPath, xml, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            stderr.WriteLine($"[ok] JUnit XML report written to {junitPath}");
        }

        if (htmlReport is not null)
        {
            string html = EnvironmentDriftRunner.RenderHtmlReport(report, CliApp.ProductVersion);
            HtmlReportOutput.Write(htmlReport, html, stderr);
        }

        if (json)
        {
            stdout.WriteLine(EnvironmentDriftRunner.SerializeJson(report));
        }
        else if (ghAnnotations)
        {
            string ann = EnvironmentDriftRunner.RenderGitHubAnnotations(report);
            if (!string.IsNullOrEmpty(ann)) stdout.WriteLine(ann);
            stderr.WriteLine(EnvironmentDriftRunner.FormatText(report));
        }
        else
        {
            stdout.WriteLine(EnvironmentDriftRunner.FormatText(report));
        }

        return report.Fails(failThreshold) ? ExitCodes.Failure : ExitCodes.Ok;
    }

    private static X509Certificate2? ResolveSideCert(
        string side,
        string? certQuery,
        string? certFile,
        string? certPw,
        string? keyFile,
        bool localMachine,
        X509Certificate2? fallback,
        CliServices services,
        TextWriter stderr)
    {
        if (certQuery is not null && certFile is not null)
            throw new CliUsageException($"--{side}-cert and --{side}-cert-file are mutually exclusive.");
        if (certFile is not null)
        {
            try { return services.Own(CertificateFileLoader.Load(certFile, certPw, keyFile)); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
        }
        if (certQuery is not null)
        {
            var candidates = services.ListCertificates(localMachine);
            return CertPicker.Resolve(candidates, certQuery, null, null, stderr).Certificate;
        }
        return fallback;
    }

    private static TransportOptions BuildSideTransport(TransportOptions shared, IReadOnlyList<string> extraCaFiles, bool sideInsecure)
    {
        if (extraCaFiles.Count == 0 && !sideInsecure)
            return shared;
        ExtraRootSet? extraRoots = shared.ExtraRoots;
        if (extraCaFiles.Count > 0)
        {
            var mergedCas = new List<string>();
            if (shared.ExtraRoots?.Sources is { Count: > 0 } existing)
                mergedCas.AddRange(existing);
            mergedCas.AddRange(extraCaFiles);
            try { extraRoots = ExtraRootSet.Load(mergedCas); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
        }
        return shared with
        {
            IgnoreServerCertificateErrors = shared.IgnoreServerCertificateErrors || sideInsecure,
            ExtraRoots = extraRoots
        };
    }

    private static Dictionary<string, string> BuildSideVars(AppState state, string? envName, Dictionary<string, string> cliVars)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (envName is not null)
        {
            var env = state.Environments.FirstOrDefault(e => e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase))
                ?? throw new CliDataException($"Environment not found in workspace: '{envName}'.");
            foreach (var v in env.Variables)
            {
                if (!string.IsNullOrWhiteSpace(v.Key))
                    map[v.Key] = v.Value ?? "";
            }
        }
        foreach (var kv in cliVars)
            map[kv.Key] = kv.Value;
        return map;
    }

    private static Dictionary<string, string> ParseVars(IReadOnlyList<string> specs)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string s in specs)
        {
            int eq = s.IndexOf('=');
            if (eq <= 0)
                throw new CliUsageException($"--var expects key=value, got '{s}'.");
            map[s[..eq].Trim()] = s[(eq + 1)..];
        }
        return map;
    }

    private static List<KeyValuePair<string, string>> ParseHeaders(IReadOnlyList<string> lines)
    {
        var list = new List<KeyValuePair<string, string>>();
        foreach (string line in lines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0)
                throw new CliUsageException($"--header expects 'Name: Value', got '{line}'.");
            list.Add(new KeyValuePair<string, string>(line[..colon].Trim(), line[(colon + 1)..].Trim()));
        }
        return list;
    }

    private static int ParseInt(string? raw, int def, int min, int max, string flag)
    {
        if (raw is null) return def;
        if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) || v < min || v > max)
            throw new CliUsageException($"{flag} expects an integer between {min} and {max}, got '{raw}'.");
        return v;
    }
}
