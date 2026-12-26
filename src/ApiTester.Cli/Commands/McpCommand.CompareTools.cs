using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static partial class McpCommand
{
    /// <summary>Differences from a known good answer or between environments.</summary>
    private sealed partial class Session
    {
        // ---- diff_known_good ----
        private ToolDef DiffKnownGoodTool() => new("diff_known_good",
            "Run a saved request and compare its live response against its stored known-good baseline, returning structured status/header/JSON diffs.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["path"],"properties":{
                  "path":{"type":"string","description":"Saved request path (e.g. 'api/Get user')"},
                  "env":{"type":"string","description":"Optional environment name"},
                  "ignorePaths":{"type":"array","items":{"type":"string"},"description":"Optional JSON paths to ignore"}}}
                """u8)!,
            a =>
            {
                string? path = Str(a, "path");
                if (string.IsNullOrWhiteSpace(path)) return Err("path is required");
                try
                {
                    var targets = CliWorkspace.ResolveTargets(state, path, all: false);
                    if (targets.Count != 1) return Err($"'{path}' matched {targets.Count} requests; name one saved request.");
                    var (label, node) = targets[0];
                    ResponseSnapshot? recorded;
                    try { recorded = state.KnownGoodOf(node); }
                    catch (InvalidDataException ex) { return Err(ex.Message); }
                    if (recorded is null) return Err($"'{label}' has no stored known-good baseline.");
                    if (services.SafeMode && node.Request is { } kgReq &&
                        SafeModePolicy.DescribeHttpBlock(SafeModePolicy.BeforeVariables(kgReq.Method)) is { } safeBlock)
                        return PolicyErr(safeBlock);
                    if (node.Request is { } kgReq2 && SavedMethodBlock(kgReq2) is { } roBlock)
                        return PolicyErr(roBlock);
                    var envName = Str(a, "env");
                    var vars = new RunVariables(() => CliWorkspace.BuildVars(state, envName, Array.Empty<string>()));
                    string resolvedUrl = node.Request!.EffectiveUrl(s => VariableResolver.Resolve(s, vars.Current).Result);
                    if (Gate(resolvedUrl) is { } refused) return PolicyErr(refused);
                    if (budget.DryRun) return PreviewResult("diff_known_good", label, node, vars, envName, null);
                    var ctx = new RequestRunContext
                    {
                        State = state, Client = services.Client, Predicates = predicates,
                        FindCertificate = services.FindCertificate, DefaultCertificate = cert, AllowUrl = TrackedGate, RefuseMethod = RefuseMethod,
                        NoAutoToken = noAutoToken, StrictVars = true,
                        Record = false, ShowRedirects = false, TransportOverride = McpTransport, Sent = Record
                    };
                    var outcome = RequestRunner.RunAsync(label, node, ctx, vars, CallCt()).GetAwaiter().GetResult();
                    if (outcome.Response.Error is { } reqErr) return Err(reqErr.Message);
                    var ignorePaths = a.TryGetProperty("ignorePaths", out var ip) && ip.ValueKind == JsonValueKind.Array
                        ? ip.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList()
                        : new List<string>();
                    var diffOpts = new DiffOptions { IgnorePaths = ignorePaths, CompareHeaderValues = true };
                    var diff = ResponseDiff.WithoutCredentials(ResponseDiff.Compare(recorded, ResponseSnapshot.From(outcome.Response), diffOpts));
                    return new ToolResult(CliJson.WriteCompact(w =>
                    {
                        w.WriteStartObject();
                        w.WriteString("path", label);
                        w.WriteBoolean("identical", diff.Identical);
                        w.WriteString("summary", DiffText.Format(diff));
                        w.WriteEndObject();
                    }), false);
                }
                catch (CliDataException ex) { return Err(ex.Message); }
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- diff_env ----
        private ToolDef DiffEnvTool() => new("diff_env",
            "Compare two environments (workspace collections or explicit URL paths) across Left and Right base URLs or workspace environments for status, schema, JSON field, CORS, TLS, and latency regressions. Safe methods only by default; every resolved URL is checked against host and path policies.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"properties":{
                  "leftUrl":{"type":"string","description":"Left environment base URL on an allowed host"},
                  "rightUrl":{"type":"string","description":"Right environment base URL on an allowed host"},
                  "leftEnv":{"type":"string","description":"Left workspace environment name"},
                  "rightEnv":{"type":"string","description":"Right workspace environment name"},
                  "paths":{"type":"array","items":{"type":"string"},"description":"Optional relative paths (e.g. ['/v1/health']) instead of workspace collections (max 50)"},
                  "includeMutations":{"type":"boolean","description":"Include POST/PUT/PATCH/DELETE (blocked under --read-only / --safe-mode; default false)"},
                  "origin":{"type":"string","description":"Optional Origin header for CORS drift checks"},
                  "samples":{"type":"integer","description":"Samples per operation (1..10, default 1)"},
                  "ignorePaths":{"type":"array","items":{"type":"string"}},
                  "ignoreHeaders":{"type":"array","items":{"type":"string"}}}}
                """u8)!,
            a =>
            {
                string? leftUrl = Str(a, "leftUrl");
                string? rightUrl = Str(a, "rightUrl");
                string? leftEnvName = Str(a, "leftEnv");
                string? rightEnvName = Str(a, "rightEnv");
                bool includeMutations = a.TryGetProperty("includeMutations", out var im) && im.ValueKind == JsonValueKind.True;
                if (includeMutations)
                {
                    if (services.SafeMode) return PolicyErr(SafeModePolicy.DescribeBlockedAction("diff_env includeMutations"));
                    if (dlp.CheckAction("diff_env includeMutations") is { } roBlock) return PolicyErr(roBlock);
                }
                string? origin = Str(a, "origin");
                if (origin is not null && HeaderValues.Problem("Origin", origin) is { } originProb)
                    return Err(originProb);
                if (leftUrl is not null && HostGate(leftUrl) is { } lRef) return PolicyErr(lRef);
                if (rightUrl is not null && HostGate(rightUrl) is { } rRef) return PolicyErr(rRef);

                int samples = a.TryGetProperty("samples", out var sEl) && sEl.TryGetInt32(out int sv) ? sv : 1;
                if (samples is < 1 or > 10) return Err("samples must be between 1 and 10");

                var pathList = new List<string>();
                if (a.TryGetProperty("paths", out var pEl) && pEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in pEl.EnumerateArray())
                        if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                            pathList.Add(item.GetString()!.Trim());
                }
                if (pathList.Count > 50) return Err("diff_env accepts at most 50 paths per call");

                static bool ReadsEnvironment(string value) => VariableResolver.EnvironmentTokens([value]).Count > 0;

                Dictionary<string, string> BuildSideVars(string? envName, string? overrideBaseUrl)
                {
                    if (string.IsNullOrWhiteSpace(envName))
                        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var vars = CliWorkspace.BuildVars(state, envName, Array.Empty<string>());
                    if (overrideBaseUrl is not null)
                    {
                        // Strip secret environment variables when the agent overrides the target base URL.
                        var env = state.Environments.FirstOrDefault(e =>
                            e.Id.Equals(envName, StringComparison.OrdinalIgnoreCase) ||
                            e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase));
                        if (env is not null)
                            foreach (var v in env.Variables)
                                if (v.Secret) vars.Remove(v.Key.Trim());
                    }
                    return vars;
                }

                var leftVars = BuildSideVars(leftEnvName, leftUrl);
                var rightVars = BuildSideVars(rightEnvName, rightUrl);

                List<DriftOperation> ops;
                if (pathList.Count > 0)
                {
                    if (string.IsNullOrWhiteSpace(leftUrl) || string.IsNullOrWhiteSpace(rightUrl))
                        return Err("paths requires both leftUrl and rightUrl");
                    ops = EnvironmentDriftRunner.FromPaths(pathList);
                }
                else
                {
                    var rawOps = EnvironmentDriftRunner.FromWorkspace(state);
                    if (rawOps.Count == 0)
                        return Err("No saved requests in workspace and no paths provided");
                    string? activeEnvName = string.IsNullOrWhiteSpace(state.ActiveEnvironmentId)
                        ? null
                        : state.Environments.FirstOrDefault(e =>
                            e.Id.Equals(state.ActiveEnvironmentId, StringComparison.OrdinalIgnoreCase) ||
                            e.Name.Equals(state.ActiveEnvironmentId, StringComparison.OrdinalIgnoreCase))?.Name;
                    var baselineVars = activeEnvName is not null
                        ? CliWorkspace.BuildVars(state, activeEnvName, Array.Empty<string>())
                        : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    ops = new List<DriftOperation>(rawOps.Count);
                    foreach (var op in rawOps)
                    {
                        string? baseOrig = ResolveBaselineUrl(op, baselineVars);
                        string? leftOrig = (leftEnvName is not null ? ResolveBaselineUrl(op, leftVars) : null) ?? baseOrig;
                        string? rightOrig = (rightEnvName is not null ? ResolveBaselineUrl(op, rightVars) : null) ?? baseOrig;
                        bool crossOrigin =
                            (leftUrl is not null && (leftOrig is null || RequestGuards.OriginChanged(leftOrig, leftUrl) is not null)) ||
                            (rightUrl is not null && (rightOrig is null || RequestGuards.OriginChanged(rightOrig, rightUrl) is not null));
                        if (crossOrigin)
                        {
                            // Prevent cross-origin / scheme-downgrade exfiltration of saved workspace credentials,
                            // secret headers, secret query parameters (on both UrlTemplate and BaseUrlTemplate), and saved request bodies.
                            ops.Add(new DriftOperation
                            {
                                Name = op.Name,
                                Method = op.Method,
                                UrlTemplate = StripSecretQueryParams(op.UrlTemplate),
                                BaseUrlTemplate = op.BaseUrlTemplate is null ? null : StripSecretQueryParams(op.BaseUrlTemplate),
                                QueryParams = op.QueryParams.Where(q => !IsSecretQueryName(q.Key) && !ReadsEnvironment(q.Value)).ToList(),
                                DefaultPathParams = op.DefaultPathParams,
                                Headers = op.Headers.Where(h => !SecretHeaders.IsSecret(h.Key) && !ReadsEnvironment(h.Value)).ToList(),
                                AuthType = "None",
                                AuthUserTemplate = null,
                                AuthSecretTemplate = null,
                                AuthScope = null,
                                BodyTemplate = null,
                                ContentType = op.ContentType,
                                DeclaredResponseStatuses = op.DeclaredResponseStatuses,
                                ResponseSchemas = op.ResponseSchemas,
                                SchemaRoot = op.SchemaRoot
                            });
                        }
                        else
                        {
                            ops.Add(op);
                        }
                    }
                }

                foreach (var op in ops)
                    if (EnvironmentDriftRunner.IsSafeMethod(SafeModePolicy.BeforeVariables(op.Method)) && dlp.CheckMethodOverride(HmacOptions.Beside(op.Headers, op.AuthType, op.AuthScope)) is { } overrideBlock)
                        return PolicyErr($"{op.Name}: {overrideBlock}");

                var transport = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                // Paths come from the agent, and {{env:NAME}} in one is not its to read.
                Func<string, string?>? environment = pathList.Count > 0 ? _ => null : null;
                var leftSide = new DriftSideConfig
                {
                    EnvironmentLookup = environment,
                    Name = leftEnvName ?? CassetteArchive.RedactUrlOrRelative(leftUrl ?? "left"),
                    BaseUrl = leftUrl,
                    Variables = leftVars,
                    ClientCertificate = cert,
                    Transport = transport,
                    TrustForHost = host => predicates.For(host)
                };
                var rightSide = new DriftSideConfig
                {
                    EnvironmentLookup = environment,
                    Name = rightEnvName ?? CassetteArchive.RedactUrlOrRelative(rightUrl ?? "right"),
                    BaseUrl = rightUrl,
                    Variables = rightVars,
                    ClientCertificate = cert,
                    Transport = transport,
                    TrustForHost = host => predicates.For(host)
                };

                var ignorePaths = new List<string>();
                if (a.TryGetProperty("ignorePaths", out var ipEl) && ipEl.ValueKind == JsonValueKind.Array)
                    foreach (var x in ipEl.EnumerateArray())
                        if (x.ValueKind == JsonValueKind.String && x.GetString() is { } s) ignorePaths.Add(s);
                var ignoreHeaders = new List<string>();
                if (a.TryGetProperty("ignoreHeaders", out var ihEl) && ihEl.ValueKind == JsonValueKind.Array)
                    foreach (var x in ihEl.EnumerateArray())
                        if (x.ValueKind == JsonValueKind.String && x.GetString() is { } s) ignoreHeaders.Add(s);

                var exchanges = new List<(ApiRequest, ApiResponse)>();
                var runOpts = new DriftRunOptions
                {
                    IncludeMutations = includeMutations,
                    SafeMode = services.SafeMode || dlp.ReadOnly,
                    Origin = origin,
                    Samples = samples,
                    Concurrency = 4,
                    Timeout = TimeSpan.FromSeconds(timeout),
                    IgnorePaths = ignorePaths,
                    IgnoreHeaders = ignoreHeaders,
                    AllowUrl = TrackedGate,
                    Sent = (request, response) => { lock (exchanges) exchanges.Add((request, response)); }
                };
                if (budget.DryRun)
                {
                    var plannedOps = new JsonArray();
                    string? firstLeft = null;
                    foreach (var saved in ops)
                    {
                        var op = EnvironmentDriftRunner.WithMethod(saved, leftSide, rightSide, runOpts, out string? leftProblem, out string? rightProblem);
                        if ((leftProblem ?? rightProblem) is { } methodProblem) return Err($"{op.Name}: {methodProblem}");
                        if (!EnvironmentDriftRunner.IsSafeMethod(op.Method) && !runOpts.IncludeMutations)
                            continue;
                        string lResolved = EnvironmentDriftRunner.ResolveOperationUrl(op, leftSide, null);
                        string rResolved = EnvironmentDriftRunner.ResolveOperationUrl(op, rightSide, null);
                        if (!Uri.TryCreate(lResolved, UriKind.Absolute, out var lUri) || lUri.Scheme is not ("http" or "https"))
                            return Err($"Left URL is invalid: '{CassetteArchive.RedactUrlOrRelative(lResolved)}'");
                        if (!Uri.TryCreate(rResolved, UriKind.Absolute, out var rUri) || rUri.Scheme is not ("http" or "https"))
                            return Err($"Right URL is invalid: '{CassetteArchive.RedactUrlOrRelative(rResolved)}'");
                        if (Gate(lResolved) is { } lBlock) return PolicyErr($"{op.Name} (left): {lBlock}");
                        if (Gate(rResolved) is { } rBlock) return PolicyErr($"{op.Name} (right): {rBlock}");
                        firstLeft ??= lResolved;
                        plannedOps.Add((JsonNode)new JsonObject
                        {
                            ["name"] = CassetteArchive.RedactUrlOrRelative(op.Name),
                            ["method"] = op.Method,
                            ["leftUrl"] = MarkdownSecrets.RedactUrl(lResolved),
                            ["rightUrl"] = MarkdownSecrets.RedactUrl(rResolved)
                        });
                    }
                    var dryPayload = new JsonObject
                    {
                        ["dryRun"] = true,
                        ["action"] = "diff_env",
                        ["operations"] = plannedOps,
                        ["wouldSend"] = new JsonObject
                        {
                            ["method"] = "GET",
                            ["url"] = MarkdownSecrets.RedactUrl(firstLeft ?? leftUrl ?? rightUrl ?? "workspace"),
                            ["operationCount"] = plannedOps.Count,
                            ["certThumbprint"] = cert?.Thumbprint
                        }
                    };
                    return new ToolResult(dryPayload.ToJsonString(), IsError: false);
                }
                notifier?.Progress(0, 2, $"Comparing {ops.Count} operation(s) across environments");
                var report = EnvironmentDriftRunner.RunAsync(services.Client, ops, leftSide, rightSide, runOpts, CallCt())
                    .GetAwaiter().GetResult();
                RecordAll(exchanges);
                notifier?.Progress(2, 2, "Environment drift comparison complete");
                return new ToolResult(EnvironmentDriftRunner.SerializeJson(report), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true) };
    }
}
