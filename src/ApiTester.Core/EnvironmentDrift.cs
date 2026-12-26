using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

public enum DriftSeverity
{
    None = 0,
    Info = 1,
    Warning = 2,
    Breaking = 3
}

public enum DriftFailThreshold
{
    Breaking = 0,
    Warning = 1,
    Any = 2
}

public sealed class DriftFinding
{
    public string Severity { get; init; } = "info";
    public string Category { get; init; } = "";
    public string Message { get; init; } = "";
    public string? Path { get; init; }
    public string? LeftValue { get; init; }
    public string? RightValue { get; init; }
}

public sealed class DriftOperationResult
{
    public string Name { get; init; } = "";
    public string Method { get; init; } = "GET";
    public string LeftUrl { get; init; } = "";
    public string RightUrl { get; init; } = "";
    public bool Skipped { get; init; }
    public string? SkipReason { get; init; }
    public string HighestSeverity { get; set; } = "none";
    public int? LeftStatus { get; set; }
    public int? RightStatus { get; set; }
    public string? LeftTlsProtocol { get; set; }
    public string? RightTlsProtocol { get; set; }
    public string? LeftError { get; set; }
    public string? RightError { get; set; }
    public double LeftP50Ms { get; set; }
    public double LeftP99Ms { get; set; }
    public double RightP50Ms { get; set; }
    public double RightP99Ms { get; set; }
    public int Samples { get; set; }
    public List<DriftFinding> Findings { get; init; } = new();
}

public sealed class DriftReport
{
    public string LeftName { get; init; } = "left";
    public string RightName { get; init; } = "right";
    public DateTimeOffset GeneratedUtc { get; init; } = DateTimeOffset.UtcNow;
    public int TotalOperations { get; set; }
    public int ComparedCount { get; set; }
    public int SkippedCount { get; set; }
    public int ParityCount { get; set; }
    public int BreakingCount { get; set; }
    public int WarningCount { get; set; }
    public int InfoCount { get; set; }
    public double ElapsedMs { get; set; }
    public List<DriftOperationResult> Operations { get; init; } = new();

    public bool Fails(DriftFailThreshold threshold) => threshold switch
    {
        DriftFailThreshold.Any => BreakingCount > 0 || WarningCount > 0 || InfoCount > 0,
        DriftFailThreshold.Warning => BreakingCount > 0 || WarningCount > 0,
        _ => BreakingCount > 0
    };
}

/// <summary>One concrete operation to evaluate against both Left and Right environments.</summary>
public sealed class DriftOperation
{
    private string? _filledIn;

    public required string Name { get; init; }
    /// <summary>The method (that of a saved request may contain <c>{{variables}}</c>).</summary>
    public required string Method { get => _filledIn ?? field; init; }
    /// <summary>URL or relative path template (may contain <c>{{variables}}</c> or OpenAPI <c>{param}</c>).</summary>
    public required string UrlTemplate { get; init; }
    public string? BaseUrlTemplate { get; init; }
    public IReadOnlyList<KeyValuePair<string, string>> QueryParams { get; init; } = Array.Empty<KeyValuePair<string, string>>();
    public IReadOnlyDictionary<string, string>? DefaultPathParams { get; init; }
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = Array.Empty<KeyValuePair<string, string>>();
    public string? AuthType { get; init; }
    public string? AuthUserTemplate { get; init; }
    public string? AuthSecretTemplate { get; init; }
    public string? AuthScope { get; init; }
    public string? BodyTemplate { get; init; }
    public string? ContentType { get; init; }
    /// <summary>All status keys explicitly declared under OpenAPI <c>responses</c> (including bodyless codes like <c>204</c>).</summary>
    public IReadOnlySet<string>? DeclaredResponseStatuses { get; init; }
    /// <summary>Optional OpenAPI response schemas keyed by status code ("200", "2XX", "default").</summary>
    public IReadOnlyDictionary<string, JsonElement>? ResponseSchemas { get; init; }
    /// <summary>Root OpenAPI document element for resolving <c>$ref</c> pointers inside <see cref="ResponseSchemas"/>.</summary>
    public JsonElement? SchemaRoot { get; init; }

    /// <summary>The same operation with the variables of its method filled in.</summary>
    internal DriftOperation WithMethod(string method)
    {
        var copy = (DriftOperation)MemberwiseClone();
        copy._filledIn = method;
        return copy;
    }
}

/// <summary>Per-side connection, variable, and mTLS settings for <see cref="EnvironmentDriftRunner"/>.</summary>
public sealed class DriftSideConfig
{
    public required string Name { get; init; }
    public string? BaseUrl { get; init; }
    public IReadOnlyDictionary<string, string> Variables { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public X509Certificate2? ClientCertificate { get; init; }
    public TransportOptions Transport { get; init; } = new();
    public Func<string, Func<X509Certificate2?, bool>?>? TrustForHost { get; init; }
    public IReadOnlyList<KeyValuePair<string, string>> ExtraHeaders { get; init; } = Array.Empty<KeyValuePair<string, string>>();
    /// <summary>Optional per-side transform applied to each <see cref="DriftOperation"/> before resolving
    /// its URL, headers, and auth for this side (for example, cross-origin secret stripping on one side only).</summary>
    public Func<DriftOperation, DriftOperation>? PrepareOperation { get; init; }
    /// <summary>Optional per-side override for <c>{{env:NAME}}</c> lookup; when set, supersedes
    /// <see cref="DriftRunOptions.EnvironmentLookup"/> for this side.</summary>
    public Func<string, string?>? EnvironmentLookup { get; init; }
}

public sealed class DriftRunOptions
{
    public bool IncludeMutations { get; init; }
    public bool SafeMode { get; init; }
    public string? Origin { get; init; }
    public int Samples { get; init; } = 1;
    public double MaxLatencyRatio { get; init; } = 2.0;
    public double MinLatencyDeltaMs { get; init; } = 5.0;
    public int Concurrency { get; init; } = 4;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(100);
    public IReadOnlyList<string> IgnorePaths { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> IgnoreHeaders { get; init; } = Array.Empty<string>();
    public Func<string, string?>? EnvironmentLookup { get; init; }
    /// <summary>Optional URL gate (e.g. MCP host allowlist + path policy) checked per side before sending.</summary>
    public Func<string, string?>? AllowUrl { get; init; }
    /// <summary>Called with the first exchange of each operation and side, as it was sent. Operations run
    /// side by side, and so do these calls.</summary>
    public Action<ApiRequest, ApiResponse>? Sent { get; init; }
}

/// <summary>Cross-environment API contract drift and regression engine (<c>certapi diff-env</c>).
/// Compares two environments (e.g., staging vs production or blue vs green) across a workspace
/// collection, OpenAPI 3.x spec, or explicit path list, classifying status/schema/field/CORS/TLS/
/// latency regressions with strict default secret redaction.</summary>
public static class EnvironmentDriftRunner
{
    public const int MaxConcurrency = 32;
    public const int MaxSamples = 50;

    private static readonly HashSet<string> SafeMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "HEAD", "OPTIONS"
    };

    private static readonly HashSet<string> OpenApiHttpMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "get", "post", "put", "patch", "delete", "head", "options", "trace"
    };

    public static bool IsSafeMethod(string? method) =>
        !string.IsNullOrWhiteSpace(method) && SafeMethods.Contains(method.Trim());

    /// <summary>Collects operations from a workspace (optionally narrowed to a collection/folder path).</summary>
    public static List<DriftOperation> FromWorkspace(AppState state, string? collectionPath = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        var ops = new List<DriftOperation>();
        string? filter = string.IsNullOrWhiteSpace(collectionPath)
            ? null
            : collectionPath.Trim().Trim('/');

        void Walk(IEnumerable<CollectionNode> nodes, string prefix, string? inheritedBaseUrl)
        {
            foreach (var node in nodes)
            {
                string label = string.IsNullOrEmpty(prefix) ? node.Name : $"{prefix}/{node.Name}";
                string? effBase = !string.IsNullOrWhiteSpace(node.DefaultBaseUrl) ? node.DefaultBaseUrl : inheritedBaseUrl;
                if (node.IsFolder)
                {
                    Walk(node.Children, label, effBase);
                    continue;
                }

                if (filter is not null &&
                    !label.Equals(filter, StringComparison.OrdinalIgnoreCase) &&
                    !label.StartsWith(filter + "/", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (node.Request is not { } req) continue;
                var reqHeaders = MergeHeaders(Array.Empty<KeyValuePair<string, string>>(), req.Headers);
                string baseToUse = !string.IsNullOrWhiteSpace(req.BaseUrl) ? req.BaseUrl! : (effBase ?? "");
                var enabledParams = req.EnabledParams().ToList();

                ops.Add(new DriftOperation
                {
                    Name = CassetteArchive.RedactUrlOrRelative(label),
                    Method = string.IsNullOrWhiteSpace(req.Method) ? "GET" : FolderWorkspace.InCapitals(req.Method.Trim()),
                    BaseUrlTemplate = string.IsNullOrWhiteSpace(baseToUse) ? null : baseToUse,
                    UrlTemplate = req.Path ?? "",
                    QueryParams = enabledParams,
                    Headers = reqHeaders,
                    AuthType = NormalizeDriftAuthType(req.AuthType),
                    AuthUserTemplate = req.AuthUser,
                    AuthSecretTemplate = req.AuthSecret,
                    AuthScope = req.AuthScope,
                    BodyTemplate = string.IsNullOrEmpty(req.Body) ? null : req.Body,
                    ContentType = string.IsNullOrWhiteSpace(req.ContentType) ? null : req.ContentType
                });
            }
        }

        Walk(state.Collections, "", null);
        return ops;
    }

    /// <summary>Parses an OpenAPI 3.x / Swagger 2.0 JSON specification into <see cref="DriftOperation"/>s
    /// retaining cloned response sub-schemas AND the root <see cref="JsonElement"/> so that a response is
    /// checked with the schemas its <c>$ref</c>s reach, as <see cref="OpenApiSchemas"/> writes them.</summary>
    /// <param name="warnings">Gets what the document has and the list has not.</param>
    public static List<DriftOperation> FromOpenApi(string openApiJson, IReadOnlyDictionary<string, string>? pathParamVars = null, List<string>? warnings = null)
    {
        if (string.IsNullOrWhiteSpace(openApiJson))
            throw new FormatException("OpenAPI specification is empty.");
        string start = openApiJson.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (start.Length > 0 && start[0] != '{')
            throw new FormatException("OpenAPI specification must be JSON (YAML is not supported directly).");

        using var doc = JsonDocument.Parse(openApiJson, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        JsonElement root = doc.RootElement.Clone();
        var ops = new List<DriftOperation>();
        string specBasePath = ExtractOpenApiBasePath(root);
        var serverDefaults = ExtractOpenApiServerDefaults(root);

        if (!root.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object)
            return ops;

        List<string> elsewhere = new(), unknown = new();
        foreach (var pathProp in paths.EnumerateObject())
        {
            string rawPath = pathProp.Name;
            if (pathProp.Value.ValueKind != JsonValueKind.Object) continue;
            var item = OpenApiImporter.PathItem(pathProp.Value, root, out string? missing);
            if (missing is not null) elsewhere.Add($"{rawPath} ({missing})");
            unknown.AddRange(OpenApiImporter.OtherOperations(item).Select(method => method + " " + rawPath));

            // Collect path-level parameter defaults if present
            var pathDefaults = ExtractParamExamples(item, root);

            foreach (var opProp in item.EnumerateObject())
            {
                if (!OpenApiHttpMethods.Contains(opProp.Name) || opProp.Value.ValueKind != JsonValueKind.Object)
                    continue;

                var opEl = opProp.Value;
                string method = opProp.Name.ToUpperInvariant();
                string opName = opEl.TryGetProperty("operationId", out var oid) && oid.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(oid.GetString())
                    ? oid.GetString()!
                    : $"{method} {rawPath}";

                var opDefaults = new Dictionary<string, string>(serverDefaults, StringComparer.OrdinalIgnoreCase);
                foreach (var kv in pathDefaults)
                    opDefaults[kv.Key] = kv.Value;
                foreach (var kv in ExtractParamExamples(opEl, root))
                    opDefaults[kv.Key] = kv.Value;
                if (pathParamVars is not null)
                {
                    foreach (var kv in pathParamVars)
                        if (!string.IsNullOrEmpty(kv.Value)) opDefaults[kv.Key] = kv.Value;
                }

                string fullTemplate = CombinePathPrefix(specBasePath, rawPath);

                var declaredStatuses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var schemas = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
                if (opEl.TryGetProperty("responses", out var responses) && responses.ValueKind == JsonValueKind.Object)
                {
                    foreach (var r in responses.EnumerateObject())
                    {
                        declaredStatuses.Add(r.Name);
                        JsonElement respObj = DerefLocal(r.Value, root);
                        if (ExtractJsonSchema(respObj) is { } s)
                            schemas[r.Name] = s.Clone();
                    }
                }

                ops.Add(new DriftOperation
                {
                    Name = CassetteArchive.RedactUrlOrRelative(opName),
                    Method = method,
                    UrlTemplate = fullTemplate,
                    DefaultPathParams = opDefaults.Count > 0 ? opDefaults : null,
                    DeclaredResponseStatuses = declaredStatuses.Count > 0 ? declaredStatuses : null,
                    ResponseSchemas = schemas.Count > 0 ? schemas : null,
                    SchemaRoot = schemas.Count > 0 ? root : null
                });
            }
        }
        if (elsewhere.Count > 0)
            warnings?.Add("these paths are not compared, because what their $ref names is not in this document: " + ImportText.Listed(elsewhere));
        if (unknown.Count > 0)
            warnings?.Add("these operations are not compared, because certapi does not know their method: " + ImportText.Listed(unknown));

        return ops;
    }

    /// <summary>Builds operations from an explicit list of paths or <c>METHOD /path</c> specs.</summary>
    public static List<DriftOperation> FromPaths(IEnumerable<string> pathSpecs)
    {
        var ops = new List<DriftOperation>();
        foreach (string raw in pathSpecs)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string line = raw.Trim();
            string method = "GET";
            string target = line;
            int sp = line.IndexOf(' ');
            if (sp > 0)
            {
                string candidate = line[..sp].Trim();
                if (candidate.Length is >= 3 and <= 10 && candidate.All(char.IsLetter))
                {
                    method = candidate.ToUpperInvariant();
                    target = line[(sp + 1)..].Trim();
                }
            }
            if (string.IsNullOrWhiteSpace(target)) continue;
            ops.Add(new DriftOperation
            {
                Name = $"{method} {CassetteArchive.RedactUrlOrRelative(target)}",
                Method = method,
                UrlTemplate = target
            });
        }
        return ops;
    }

    /// <summary>Executes all operations against both Left and Right sides and computes the full drift report.</summary>
    public static async Task<DriftReport> RunAsync(
        ApiClient client,
        IReadOnlyList<DriftOperation> operations,
        DriftSideConfig left,
        DriftSideConfig right,
        DriftRunOptions options,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(operations);
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        options ??= new DriftRunOptions();

        if (options.SafeMode && options.IncludeMutations)
            throw new InvalidOperationException("Cannot run with --include-mutations while --safe-mode is active.");

        int concurrency = Math.Clamp(options.Concurrency, 1, MaxConcurrency);
        int samples = Math.Clamp(options.Samples, 1, MaxSamples);
        var sw = System.Diagnostics.Stopwatch.StartNew();

        var results = new DriftOperationResult[operations.Count];
        using var gate = new SemaphoreSlim(concurrency, concurrency);
        var tasks = new Task[operations.Count];

        for (int i = 0; i < operations.Count; i++)
        {
            int idx = i;
            var op = operations[idx];
            tasks[idx] = Task.Run(async () =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    results[idx] = await EvaluateOperationAsync(client, op, left, right, options, samples, ct).ConfigureAwait(false);
                }
                finally
                {
                    gate.Release();
                }
            }, ct);
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        sw.Stop();

        var report = new DriftReport
        {
            LeftName = CassetteArchive.RedactUrlOrRelative(left.Name),
            RightName = CassetteArchive.RedactUrlOrRelative(right.Name),
            GeneratedUtc = DateTimeOffset.UtcNow,
            TotalOperations = operations.Count,
            ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 2)
        };

        foreach (var r in results)
        {
            report.Operations.Add(r);
            if (r.Skipped)
            {
                report.SkippedCount++;
                continue;
            }
            report.ComparedCount++;
            switch (r.HighestSeverity)
            {
                case "breaking": report.BreakingCount++; break;
                case "warning": report.WarningCount++; break;
                case "info": report.InfoCount++; break;
                default: report.ParityCount++; break;
            }
        }

        return report;
    }

    private static async Task<DriftOperationResult> EvaluateOperationAsync(
        ApiClient client,
        DriftOperation op,
        DriftSideConfig left,
        DriftSideConfig right,
        DriftRunOptions options,
        int samples,
        CancellationToken ct)
    {
        op = WithMethod(op, left, right, options, out string? leftProblem, out string? rightProblem);
        var leftOp = left.PrepareOperation is { } prepLeft ? prepLeft(op) : op;
        var rightOp = right.PrepareOperation is { } prepRight ? prepRight(op) : op;
        var leftEnvLookup = left.EnvironmentLookup ?? options.EnvironmentLookup;
        var rightEnvLookup = right.EnvironmentLookup ?? options.EnvironmentLookup;

        string leftUrl = ResolveOperationUrl(leftOp, left, leftEnvLookup);
        string rightUrl = ResolveOperationUrl(rightOp, right, rightEnvLookup);
        string safeLeftUrl = HarWriter.RecordedUrl(leftUrl, includeSecrets: false);
        string safeRightUrl = HarWriter.RecordedUrl(rightUrl, includeSecrets: false);
        string safeOpName = CassetteArchive.RedactUrlOrRelative(op.Name);

        if ((leftProblem ?? rightProblem) is not null)
            return TransportFailureResult(op, safeLeftUrl, safeRightUrl, leftProblem, rightProblem);

        if (!IsSafeMethod(op.Method) && !options.IncludeMutations)
        {
            return new DriftOperationResult
            {
                Name = safeOpName,
                Method = op.Method,
                LeftUrl = safeLeftUrl,
                RightUrl = safeRightUrl,
                Skipped = true,
                // The answer to TRACE is the request itself, which differs between any two servers.
                SkipReason = (op.Method.Equals("TRACE", StringComparison.OrdinalIgnoreCase) ? "TRACE" : "mutating method") +
                             " skipped by default (pass --include-mutations to run)",
                HighestSeverity = "none"
            };
        }

        if (!Uri.TryCreate(leftUrl, UriKind.Absolute, out var leftUri) || leftUri.Scheme is not ("http" or "https"))
            return TransportFailureResult(op, safeLeftUrl, safeRightUrl, $"Left URL is invalid: '{safeLeftUrl}'", null);
        if (!Uri.TryCreate(rightUrl, UriKind.Absolute, out var rightUri) || rightUri.Scheme is not ("http" or "https"))
            return TransportFailureResult(op, safeLeftUrl, safeRightUrl, null, $"Right URL is invalid: '{safeRightUrl}'");

        if (options.AllowUrl is { } gate)
        {
            if (gate(leftUrl) is { } leftRefused)
                return TransportFailureResult(op, safeLeftUrl, safeRightUrl, leftRefused, null);
            if (gate(rightUrl) is { } rightRefused)
                return TransportFailureResult(op, safeLeftUrl, safeRightUrl, null, rightRefused);
        }

        ApiRequest leftReq;
        try { leftReq = BuildRequest(leftOp, leftUrl, left, options); }
        catch (InvalidOperationException ex) { return TransportFailureResult(op, safeLeftUrl, safeRightUrl, ex.Message, null); }

        ApiRequest rightReq;
        try { rightReq = BuildRequest(rightOp, rightUrl, right, options); }
        catch (InvalidOperationException ex) { return TransportFailureResult(op, safeLeftUrl, safeRightUrl, null, ex.Message); }

        // Judged as it goes out: what a variable stands for is known only now.
        if (options.SafeMode && (SafeModePolicy.DescribeHttpBlock(leftReq.Method.Method, HmacOptions.Beside(leftReq.Headers, leftReq.Hmac)) ??
                                 SafeModePolicy.DescribeHttpBlock(rightReq.Method.Method, HmacOptions.Beside(rightReq.Headers, rightReq.Hmac))) is { } blocked)
            return TransportFailureResult(op, safeLeftUrl, safeRightUrl, blocked, null);

        var leftHist = new HdrHistogram();
        var rightHist = new HdrHistogram();
        ApiResponse? leftResp = null;
        ApiResponse? rightResp = null;
        int leftLaterErrors = 0;
        int rightLaterErrors = 0;
        int leftLaterStatusClassChanges = 0;
        int rightLaterStatusClassChanges = 0;
        int? leftBaseStatusClass = null;
        int? rightBaseStatusClass = null;
        string? rightLaterFailureSample = null;
        string? leftLaterFailureSample = null;

        for (int s = 0; s < samples; s++)
        {
            ct.ThrowIfCancellationRequested();
            var tLeft = client.SendAsync(
                leftReq, left.ClientCertificate, left.Transport with { FailDropped = true },
                trustServerCertificate: left.TrustForHost?.Invoke(leftUri.Host),
                cancellationToken: ct);
            var tRight = client.SendAsync(
                rightReq, right.ClientCertificate, right.Transport with { FailDropped = true },
                trustServerCertificate: right.TrustForHost?.Invoke(rightUri.Host),
                cancellationToken: ct);

            await Task.WhenAll(tLeft, tRight).ConfigureAwait(false);
            var lr = await tLeft.ConfigureAwait(false);
            var rr = await tRight.ConfigureAwait(false);

            if (lr.Error is null) leftHist.RecordMs(lr.Elapsed.TotalMilliseconds);
            if (rr.Error is null) rightHist.RecordMs(rr.Elapsed.TotalMilliseconds);

            if (s == 0)
            {
                leftResp = lr;
                rightResp = rr;
                options.Sent?.Invoke(leftReq, lr);
                options.Sent?.Invoke(rightReq, rr);
                leftBaseStatusClass = lr.StatusCode is { } lc ? lc / 100 : null;
                rightBaseStatusClass = rr.StatusCode is { } rc ? rc / 100 : null;
            }
            else
            {
                if (lr.Error is not null)
                {
                    leftLaterErrors++;
                    leftLaterFailureSample ??= lr.Error.Message;
                }
                else if (leftBaseStatusClass is { } lbc && lr.StatusCode is { } lc && lc / 100 != lbc)
                {
                    leftLaterStatusClassChanges++;
                    leftLaterFailureSample ??= $"HTTP {lc}";
                }

                if (rr.Error is not null)
                {
                    rightLaterErrors++;
                    rightLaterFailureSample ??= rr.Error.Message;
                }
                else if (rightBaseStatusClass is { } rbc && rr.StatusCode is { } rc && rc / 100 != rbc)
                {
                    rightLaterStatusClassChanges++;
                    rightLaterFailureSample ??= $"HTTP {rc}";
                }
            }
        }

        // Fallback histogram entries if all samples errored on one side
        if (leftHist.TotalCount == 0 && leftResp is not null) leftHist.RecordMs(leftResp.Elapsed.TotalMilliseconds);
        if (rightHist.TotalCount == 0 && rightResp is not null) rightHist.RecordMs(rightResp.Elapsed.TotalMilliseconds);

        var res = CompareResponses(
            op, leftUri, rightUri, safeLeftUrl, safeRightUrl,
            leftResp!, rightResp!, leftHist, rightHist, samples, options);

        if (rightLaterErrors > 0 || rightLaterStatusClassChanges > 0)
        {
            int count = rightLaterErrors + rightLaterStatusClassChanges;
            res.Findings.Add(new DriftFinding
            {
                Severity = "breaking",
                Category = "stability",
                Message = Redact($"Right had {count} unstable/failing sample(s) out of {samples} (e.g., {rightLaterFailureSample}).")
            });
            res.HighestSeverity = "breaking";
        }
        if (leftLaterErrors > 0 || leftLaterStatusClassChanges > 0)
        {
            int count = leftLaterErrors + leftLaterStatusClassChanges;
            res.Findings.Add(new DriftFinding
            {
                Severity = "breaking",
                Category = "stability",
                Message = Redact($"Left had {count} unstable/failing sample(s) out of {samples} (e.g., {leftLaterFailureSample}).")
            });
            res.HighestSeverity = "breaking";
        }

        return res;
    }

    /// <summary>Pure comparison between Left and Right <see cref="ApiResponse"/>s (plus HDR latency
    /// histograms and optional OpenAPI response schema with root <c>$ref</c>s).</summary>
    public static DriftOperationResult CompareResponses(
        DriftOperation op,
        Uri leftUri,
        Uri rightUri,
        string safeLeftUrl,
        string safeRightUrl,
        ApiResponse left,
        ApiResponse right,
        HdrHistogram leftHist,
        HdrHistogram rightHist,
        int samples,
        DriftRunOptions options)
    {
        var result = new DriftOperationResult
        {
            Name = CassetteArchive.RedactUrlOrRelative(op.Name),
            Method = op.Method,
            LeftUrl = safeLeftUrl,
            RightUrl = safeRightUrl,
            LeftStatus = left.StatusCode,
            RightStatus = right.StatusCode,
            LeftTlsProtocol = left.Connection?.TlsProtocol,
            RightTlsProtocol = right.Connection?.TlsProtocol,
            LeftError = left.Error is null ? null : Redact(left.Error.Message),
            RightError = right.Error is null ? null : Redact(right.Error.Message),
            LeftP50Ms = Math.Round(leftHist.PercentileMs(50), 2),
            LeftP99Ms = Math.Round(leftHist.PercentileMs(99), 2),
            RightP50Ms = Math.Round(rightHist.PercentileMs(50), 2),
            RightP99Ms = Math.Round(rightHist.PercentileMs(99), 2),
            Samples = samples
        };

        DriftSeverity maxSev = DriftSeverity.None;
        void AddFinding(DriftSeverity sev, string category, string message, string? path = null, string? lv = null, string? rv = null)
        {
            if (sev > maxSev) maxSev = sev;
            result.Findings.Add(new DriftFinding
            {
                Severity = SeverityString(sev),
                Category = category,
                Message = Redact(message),
                Path = path,
                LeftValue = lv is null ? null : Redact(lv),
                RightValue = rv is null ? null : Redact(rv)
            });
        }

        // 1. Transport errors
        if (left.Error is not null || right.Error is not null)
        {
            if (left.Error is not null && right.Error is null)
                AddFinding(DriftSeverity.Breaking, "transport", $"Left failed ({left.Error.Message}) while Right returned {right.StatusCode}.");
            else if (left.Error is null && right.Error is not null)
                AddFinding(DriftSeverity.Breaking, "transport", $"Right failed ({right.Error.Message}) while Left returned {left.StatusCode}.");
            else
                AddFinding(DriftSeverity.Breaking, "transport", $"Both environments failed (Left: {left.Error!.Message}; Right: {right.Error!.Message}).");

            result.HighestSeverity = SeverityString(maxSev);
            return result;
        }

        // 2. TLS / Scheme Downgrade check
        if (leftUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
            rightUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
        {
            AddFinding(DriftSeverity.Breaking, "tls", "Scheme downgraded from https to http.", lv: "https", rv: "http");
        }
        else if (TryParseTlsRank(left.Connection?.TlsProtocol, out int lRank) &&
                 TryParseTlsRank(right.Connection?.TlsProtocol, out int rRank) &&
                 rRank < lRank)
        {
            AddFinding(DriftSeverity.Breaking, "tls",
                $"TLS protocol downgraded from {left.Connection!.TlsProtocol} to {right.Connection!.TlsProtocol}.",
                lv: left.Connection.TlsProtocol, rv: right.Connection.TlsProtocol);
        }

        // 3. HTTP Status comparison
        int ls = left.StatusCode ?? 0;
        int rs = right.StatusCode ?? 0;
        if (ls != rs)
        {
            bool classChanged = (ls / 100) != (rs / 100);
            AddFinding(
                classChanged ? DriftSeverity.Breaking : DriftSeverity.Warning,
                "status",
                classChanged
                    ? $"HTTP status class changed: {ls} -> {rs}."
                    : $"HTTP status changed within class: {ls} -> {rs}.",
                lv: ls.ToString(CultureInfo.InvariantCulture),
                rv: rs.ToString(CultureInfo.InvariantCulture));
        }

        // 4. CORS Access-Control-Allow-Origin check:
        // Flagged ONLY when --origin was sent OR Left returned Access-Control-Allow-Origin and Right dropped/narrowed it.
        string? leftAcao = FindHeader(left.Headers, "Access-Control-Allow-Origin");
        string? rightAcao = FindHeader(right.Headers, "Access-Control-Allow-Origin");
        if (!string.IsNullOrWhiteSpace(options.Origin))
        {
            bool leftAllows = CorsOriginMatches(leftAcao, options.Origin);
            bool rightAllows = CorsOriginMatches(rightAcao, options.Origin);
            if (leftAllows && !rightAllows)
            {
                AddFinding(DriftSeverity.Breaking, "cors",
                    $"CORS Access-Control-Allow-Origin dropped or no longer matches origin '{options.Origin}'.",
                    path: "header:Access-Control-Allow-Origin",
                    lv: leftAcao ?? "(none)",
                    rv: rightAcao ?? "(none)");
            }
            else if (!leftAllows && !rightAllows && leftAcao != rightAcao)
            {
                AddFinding(DriftSeverity.Warning, "cors",
                    $"CORS Access-Control-Allow-Origin header drifted: '{leftAcao ?? "(none)"}' -> '{rightAcao ?? "(none)"}'.",
                    path: "header:Access-Control-Allow-Origin",
                    lv: leftAcao ?? "(none)",
                    rv: rightAcao ?? "(none)");
            }
        }
        else if (!string.IsNullOrEmpty(leftAcao))
        {
            if (string.IsNullOrEmpty(rightAcao))
            {
                AddFinding(DriftSeverity.Breaking, "cors",
                    "CORS Access-Control-Allow-Origin header was present on Left and dropped on Right.",
                    path: "header:Access-Control-Allow-Origin",
                    lv: leftAcao,
                    rv: "(none)");
            }
            else if (!string.Equals(leftAcao.Trim(), rightAcao.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                bool widenedToWildcard = rightAcao.Trim() == "*" && leftAcao.Trim() != "*";
                AddFinding(widenedToWildcard ? DriftSeverity.Warning : DriftSeverity.Breaking, "cors",
                    widenedToWildcard
                        ? $"CORS Access-Control-Allow-Origin widened from '{leftAcao}' to '{rightAcao}'."
                        : $"CORS Access-Control-Allow-Origin narrowed/changed from '{leftAcao}' to '{rightAcao}'.",
                    path: "header:Access-Control-Allow-Origin",
                    lv: leftAcao,
                    rv: rightAcao);
            }
        }

        // 5. Structural Diff via ResponseDiff (headers + JSON/text body)
        var ignoredHeaders = new HashSet<string>(DiffOptions.DefaultIgnoredHeaders, StringComparer.OrdinalIgnoreCase)
        {
            "Content-Length", "Connection", "Keep-Alive", "Transfer-Encoding", "Access-Control-Allow-Origin"
        };
        foreach (string ih in options.IgnoreHeaders)
            if (!string.IsNullOrWhiteSpace(ih)) ignoredHeaders.Add(ih.Trim());

        var diffOpts = new DiffOptions
        {
            IgnorePaths = options.IgnorePaths,
            IgnoreHeaders = ignoredHeaders.ToList(),
            CompareHeaderValues = true
        };

        var diff = ResponseDiff.Compare(
            RedactedSnapshot(left),
            RedactedSnapshot(right),
            diffOpts);

        foreach (var hd in diff.Headers)
        {
            bool isCt = hd.Name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase);
            bool jsonToNonJson = isCt &&
                (hd.Before?.Contains("json", StringComparison.OrdinalIgnoreCase) ?? false) &&
                !(hd.After?.Contains("json", StringComparison.OrdinalIgnoreCase) ?? false);

            string lv = SecretHeaders.IsSecret(hd.Name) && hd.Before is not null ? "[REDACTED]" : (hd.Before ?? "(absent)");
            string rv = SecretHeaders.IsSecret(hd.Name) && hd.After is not null ? "[REDACTED]" : (hd.After ?? "(absent)");
            AddFinding(
                jsonToNonJson ? DriftSeverity.Breaking : DriftSeverity.Warning,
                "header",
                $"Header '{hd.Name}' changed: {lv} -> {rv}.",
                path: $"header:{hd.Name}",
                lv: lv,
                rv: rv);
        }

        foreach (var bd in diff.Body)
        {
            string p = string.IsNullOrEmpty(bd.Path) ? "$" : bd.Path;
            bool secretField = IsSecretJsonPath(p);
            string? before = bd.Before is null ? null : (secretField ? "[REDACTED]" : bd.Before);
            string? after = bd.After is null ? null : (secretField ? "[REDACTED]" : bd.After);
            switch (bd.Kind)
            {
                case DiffKind.Removed:
                    AddFinding(DriftSeverity.Breaking, "schema", $"Field removed at {p}.", p, before, null);
                    break;
                case DiffKind.TypeChanged:
                    AddFinding(DriftSeverity.Breaking, "schema", $"JSON type changed at {p}: {before} -> {after}.", p, before, after);
                    break;
                case DiffKind.Added:
                    AddFinding(DriftSeverity.Warning, "schema", $"Unexpected field added at {p}.", p, null, after);
                    break;
                case DiffKind.Changed:
                    AddFinding(DriftSeverity.Info, "value", $"Value changed at {p}.", p, before, after);
                    break;
            }
        }

        // 6. OpenAPI JSON Schema validation with full root $ref resolution. An answer to HEAD, a 204, a
        // 205 and a 304 have no body whatever the document declares for it.
        bool neverHasBody = op.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) || rs is 204 or 205 or 304;
        if (!neverHasBody && op.ResponseSchemas is { Count: > 0 } && op.SchemaRoot is { } schemaRoot && rs > 0)
        {
            if (FindOpenApiSchema(op.ResponseSchemas, op.DeclaredResponseStatuses, rs) is { } expectedSchema)
            {
                if (right.Body is { Length: > 0 })
                {
                    try
                    {
                        using var bodyDoc = Utf8Json.Parse(ResponseCharset.ToUtf8(right.Body, right.ContentType));
                        if (JsonSchemaCheck.FirstError(new OpenApiSchemas(schemaRoot).Standalone(expectedSchema), bodyDoc.RootElement) is { } err)
                        {
                            AddFinding(DriftSeverity.Breaking, "openapi-schema",
                                $"Right response violates OpenAPI schema for HTTP {rs}: {RedactSchemaError(err)}");
                        }
                    }
                    catch (JsonException ex)
                    {
                        AddFinding(DriftSeverity.Breaking, "openapi-schema",
                            $"Right response for HTTP {rs} is not valid JSON matching OpenAPI schema: {ex.Message}");
                    }
                }
                else
                {
                    AddFinding(DriftSeverity.Breaking, "openapi-schema",
                        $"Right response for HTTP {rs} has empty body but OpenAPI declares a JSON schema.");
                }
            }
        }

        // 7. p99 Latency Regression check (only when Samples >= 3 via HdrHistogram)
        if (samples >= 3 && result.LeftP99Ms > 0)
        {
            double ratio = result.RightP99Ms / result.LeftP99Ms;
            double delta = result.RightP99Ms - result.LeftP99Ms;
            if (ratio > options.MaxLatencyRatio && delta >= options.MinLatencyDeltaMs)
            {
                AddFinding(DriftSeverity.Warning, "latency",
                    $"p99 latency regressed {ratio:0.0}x ({result.LeftP99Ms:0.#} ms -> {result.RightP99Ms:0.#} ms, threshold {options.MaxLatencyRatio:0.#}x).",
                    lv: $"{result.LeftP99Ms:0.#} ms",
                    rv: $"{result.RightP99Ms:0.#} ms");
            }
        }

        result.HighestSeverity = SeverityString(maxSev);
        return result;
    }

    public static string SerializeJson(DriftReport report) =>
        ReportWriter.Write(report, ReportJson.Drift, indented: true, skipNulls: true);

    public static string FormatText(DriftReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Cross-environment drift: {Redact(report.LeftName)} -> {Redact(report.RightName)}");
        sb.AppendLine($"Operations: {report.TotalOperations} total | {report.ComparedCount} compared | {report.SkippedCount} skipped");
        sb.AppendLine($"Summary:    {report.ParityCount} parity | {report.BreakingCount} breaking | {report.WarningCount} warning | {report.InfoCount} info ({report.ElapsedMs:0.#} ms)");

        foreach (var op in report.Operations)
        {
            if (op.Skipped)
            {
                sb.AppendLine($"  [i] SKIP     {op.Method,-7} {Label(op)} — {op.SkipReason}");
                continue;
            }
            string tok = op.HighestSeverity switch
            {
                "breaking" => "[x] BREAKING",
                "warning" => "[!] WARNING ",
                "info" => "[i] INFO    ",
                _ => "[ok] PARITY "
            };
            string statusPair = $"{op.LeftStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"}->{op.RightStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"}";
            string timing = op.Samples >= 3
                ? $"p99 {op.LeftP99Ms:0.#}ms->{op.RightP99Ms:0.#}ms"
                : $"{op.LeftP50Ms:0.#}ms->{op.RightP50Ms:0.#}ms";
            sb.AppendLine($"  {tok} {op.Method,-7} {Label(op)} ({statusPair}, {timing})");
            foreach (var f in op.Findings)
                sb.AppendLine($"      - [{f.Severity}] ({f.Category}) {ApiResponse.PrintableText(Redact(f.Message))}");
        }
        return sb.ToString().TrimEnd();
    }

    public static string RenderJUnit(DriftReport report, DriftFailThreshold threshold)
    {
        int failures = report.Operations.Count(op => !op.Skipped && OperationFails(op, threshold));
        string total = (report.ElapsedMs / 1000.0).ToString("0.###", CultureInfo.InvariantCulture);

        var text = new StringWriter();
        var xml = new IndentedXml(text).Declaration();
        xml.Start("testsuites").Attribute("name", "certapi diff-env").Attribute("tests", report.Operations.Count)
            .Attribute("failures", failures).Attribute("errors", 0).Attribute("time", total);
        xml.Start("testsuite").Attribute("name", CleanXml($"certapi diff-env: {Redact(report.LeftName)} -> {Redact(report.RightName)}"))
            .Attribute("tests", report.Operations.Count).Attribute("skipped", report.SkippedCount).Attribute("time", total)
            .Attribute("timestamp", report.GeneratedUtc.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture))
            .Attribute("failures", failures).Attribute("errors", 0);

        foreach (var op in report.Operations)
        {
            xml.Start("testcase").Attribute("name", CleanXml($"{op.Method} {Label(op)}"))
                .Attribute("classname", CleanXml($"certapi.diff_env.{SanitizeClass(Redact(report.RightName))}"))
                .Attribute("time", (op.RightP50Ms / 1000.0).ToString("0.###", CultureInfo.InvariantCulture));

            if (op.Skipped)
            {
                xml.Start("skipped").Attribute("message", CleanXml(op.SkipReason ?? "skipped")).End();
            }
            else if (OperationFails(op, threshold))
            {
                string msg = op.Findings.Count > 0
                    ? string.Join("; ", op.Findings.Take(5).Select(f => $"[{f.Severity}] {Redact(f.Message)}"))
                    : $"Drift severity: {op.HighestSeverity}";
                var detail = new StringBuilder();
                detail.AppendLine($"Left:  {op.Method} {op.LeftUrl} -> {op.LeftStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"}");
                detail.AppendLine($"Right: {op.Method} {op.RightUrl} -> {op.RightStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"}");
                foreach (var f in op.Findings)
                    detail.AppendLine($"- [{f.Severity}] ({f.Category}) {Redact(f.Message)}");
                xml.Start("failure").Attribute("message", CleanXml(msg)).Attribute("type", CleanXml(op.HighestSeverity))
                    .Text(CleanXml(detail.ToString().TrimEnd())).End();
            }

            xml.Start("system-out").Text(CleanXml(
                $"Left {op.LeftUrl} ({op.LeftStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"}) vs Right {op.RightUrl} ({op.RightStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"})")).End();
            xml.End();
        }

        xml.End().End();
        return text.ToString();
    }

    public static string RenderGitHubAnnotations(DriftReport report)
    {
        var sb = new StringBuilder();
        foreach (var op in report.Operations)
        {
            if (op.Skipped) continue;
            foreach (var f in op.Findings)
            {
                string level = f.Severity switch
                {
                    "breaking" => "error",
                    "warning" => "warning",
                    _ => "notice"
                };
                string title = EscapeGhProp($"diff-env [{f.Category}] {op.Method} {Label(op)}");
                string msg = EscapeGhData($"{ApiResponse.PrintableText(Redact(f.Message))} ({op.LeftUrl} -> {op.RightUrl})");
                sb.Append("::").Append(level).Append(" title=").Append(title).Append("::").AppendLine(msg);
            }
        }
        return sb.ToString().TrimEnd();
    }

    public static string RenderHtmlReport(DriftReport report, string? version = null)
    {
        var cards = new List<(string, string, string)>
        {
            ("Compared", report.ComparedCount.ToString(CultureInfo.InvariantCulture), ""),
            ("Parity", report.ParityCount.ToString(CultureInfo.InvariantCulture), "is-ok"),
            ("Breaking", report.BreakingCount.ToString(CultureInfo.InvariantCulture), report.BreakingCount > 0 ? "is-fail" : "is-ok"),
            ("Warnings", report.WarningCount.ToString(CultureInfo.InvariantCulture), report.WarningCount > 0 ? "is-warn" : ""),
            ("Skipped", report.SkippedCount.ToString(CultureInfo.InvariantCulture), "")
        };

        var rows = new List<HtmlReportRow>();
        foreach (var op in report.Operations)
        {
            if (op.Skipped)
            {
                rows.Add(new HtmlReportRow("[i]", true, "pass",
                    [op.Method, Label(op), "SKIP", "-", op.SkipReason ?? "mutating skipped"]));
                continue;
            }
            string tok = op.HighestSeverity switch
            {
                "breaking" => "[x]",
                "warning" => "[!]",
                "info" => "[i]",
                _ => "[ok]"
            };
            bool passed = op.HighestSeverity is not ("breaking");
            string bucket = op.HighestSeverity is "breaking" or "warning" ? "fail" : "pass";
            string statusText = $"{op.LeftStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"} -> {op.RightStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR"}";
            string latencyText = op.Samples >= 3
                ? $"p99 {op.LeftP99Ms:0.#} ms -> {op.RightP99Ms:0.#} ms"
                : $"{op.LeftP50Ms:0.#} ms -> {op.RightP50Ms:0.#} ms";
            string summary = op.Findings.Count == 0
                ? "Parity"
                : $"{op.Findings.Count} finding(s) — highest: {op.HighestSeverity}";
            string? detail = op.Findings.Count == 0
                ? null
                : string.Join("\n", op.Findings.Select(f => $"[{f.Severity}] ({f.Category}) {Redact(f.Message)}"));
            rows.Add(new HtmlReportRow(tok, passed, bucket,
                [op.Method, Label(op), statusText, latencyText, summary], detail));
        }

        return HtmlReportBuilder.RenderCustom(
            title: "Cross-Environment Contract Drift",
            subtitle: $"{Redact(report.LeftName)} -> {Redact(report.RightName)}",
            cards: cards,
            columns: ["Status", "Method", "Operation", "HTTP", "Latency", "Summary"],
            rows: rows,
            generatedUtc: report.GeneratedUtc,
            version: version);
    }

    private static bool OperationFails(DriftOperationResult op, DriftFailThreshold threshold) => threshold switch
    {
        DriftFailThreshold.Any => op.HighestSeverity is "breaking" or "warning" or "info",
        DriftFailThreshold.Warning => op.HighestSeverity is "breaking" or "warning",
        _ => op.HighestSeverity == "breaking"
    };

    private static ApiRequest BuildRequest(DriftOperation op, string resolvedUrl, DriftSideConfig side, DriftRunOptions options)
    {
        var envLookup = side.EnvironmentLookup ?? options.EnvironmentLookup;
        string Resolve(string s) => VariableResolver.Resolve(s, side.Variables, envLookup).Result;

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var h in op.Headers)
            headers.Add(new KeyValuePair<string, string>(h.Key, Resolve(h.Value)));

        WindowsAuthOptions? winAuth = null;
        AwsSigV4Options? awsAuth = null;
        HmacOptions? hmacAuth = null;

        if (!string.IsNullOrWhiteSpace(op.AuthType))
        {
            string normAuth = NormalizeDriftAuthType(op.AuthType);
            if (normAuth.Equals("Bearer", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(op.AuthSecretTemplate))
            {
                string tok = Resolve(op.AuthSecretTemplate);
                if (!string.IsNullOrEmpty(tok))
                {
                    headers.RemoveAll(x => x.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase));
                    headers.Add(new KeyValuePair<string, string>("Authorization", "Bearer " + tok));
                }
            }
            else if (normAuth.Equals("Basic", StringComparison.OrdinalIgnoreCase) &&
                     (!string.IsNullOrEmpty(op.AuthUserTemplate) || !string.IsNullOrEmpty(op.AuthSecretTemplate)))
            {
                string u = Resolve(op.AuthUserTemplate ?? "");
                string p = Resolve(op.AuthSecretTemplate ?? "");
                string basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{u}:{p}"));
                headers.RemoveAll(x => x.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase));
                headers.Add(new KeyValuePair<string, string>("Authorization", "Basic " + basic));
            }
            else if (normAuth.Equals("ApiKey", StringComparison.OrdinalIgnoreCase) &&
                     !string.IsNullOrEmpty(op.AuthUserTemplate) && !string.IsNullOrEmpty(op.AuthSecretTemplate))
            {
                string hName = Resolve(op.AuthUserTemplate).Trim();
                string hVal = Resolve(op.AuthSecretTemplate);
                if (hName.Length > 0)
                {
                    headers.RemoveAll(x => x.Key.Equals(hName, StringComparison.OrdinalIgnoreCase));
                    headers.Add(new KeyValuePair<string, string>(hName, hVal));
                }
            }
            else if (normAuth is "Windows" or "Digest" or "AwsSigV4" or "Hmac")
            {
                var stub = new RequestModel
                {
                    AuthType = normAuth,
                    AuthUser = op.AuthUserTemplate,
                    AuthSecret = op.AuthSecretTemplate,
                    AuthScope = op.AuthScope
                };
                var parts = SavedAuth.For(stub, Resolve, resolvedUrl, out string? authProblem);
                if (!string.IsNullOrWhiteSpace(authProblem))
                    throw new InvalidOperationException(authProblem);
                winAuth = parts.Windows;
                awsAuth = parts.Aws;
                hmacAuth = parts.Hmac;
            }
        }

        foreach (var eh in side.ExtraHeaders)
        {
            headers.RemoveAll(x => x.Key.Equals(eh.Key, StringComparison.OrdinalIgnoreCase));
            headers.Add(new KeyValuePair<string, string>(eh.Key, Resolve(eh.Value)));
        }
        if (!string.IsNullOrWhiteSpace(options.Origin))
        {
            headers.RemoveAll(x => x.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase));
            headers.Add(new KeyValuePair<string, string>("Origin", options.Origin.Trim()));
        }

        string? body = op.BodyTemplate is null ? null : Resolve(op.BodyTemplate);

        return new ApiRequest
        {
            Method = new HttpMethod(op.Method),
            Url = resolvedUrl,
            Headers = headers,
            Body = body,
            ContentType = op.ContentType,
            WindowsAuth = winAuth,
            AwsSigV4 = awsAuth,
            Hmac = hmacAuth,
            Timeout = options.Timeout
        };
    }

    /// <summary>The operation with the method both sides give it, or as it is and what is wrong with it: a
    /// variable can make it no method at all, or another one on each side, which compares nothing.</summary>
    internal static DriftOperation WithMethod(DriftOperation op, DriftSideConfig left, DriftSideConfig right, DriftRunOptions options,
        out string? leftProblem, out string? rightProblem)
    {
        string? On(DriftSideConfig side) => RequestRunner.MethodOf(op.Method,
            s => VariableResolver.Resolve(s, side.Variables, side.EnvironmentLookup ?? options.EnvironmentLookup).Result.ToUpperInvariant());
        string? l = On(left), r = On(right);
        leftProblem = l is null ? RequestRunner.NoMethod(op.Method) : null;
        rightProblem = r is null ? RequestRunner.NoMethod(op.Method)
            : l is not null && l != r ? $"the saved method '{op.Method}' is not the same on both sides" : null;
        return l is null || rightProblem is not null ? op : op.WithMethod(l);
    }

    public static string ResolveOperationUrl(DriftOperation op, DriftSideConfig side, Func<string, string?>? envLookup)
    {
        envLookup ??= side.EnvironmentLookup;
        string Resolve(string s) => VariableResolver.Resolve(s, side.Variables, envLookup).Result;

        string pathOrUrl = op.UrlTemplate;
        if (op.DefaultPathParams is not null || pathOrUrl.Contains('{', StringComparison.Ordinal))
        {
            // Expand single-brace OpenAPI {param} placeholders using side variables first (per-side env overrides!),
            // then op defaults (--var / OpenAPI example), then "1". Avoid touching double-brace {{var}} tokens.
            string Value(string key)
            {
                if (side.Variables.TryGetValue(key, out string? sideVal) && !string.IsNullOrEmpty(sideVal))
                    return Uri.EscapeDataString(sideVal);
                if (op.DefaultPathParams is not null && op.DefaultPathParams.TryGetValue(key, out string? defVal) && !string.IsNullOrEmpty(defVal))
                    return Uri.EscapeDataString(defVal);
                return "1";
            }
            pathOrUrl = ReplaceSingleBracePathParams(pathOrUrl, Value);

            // import openapi writes the path parameter {id} as the variable {{id}}. Without a value on this side
            // it gets the same, in a request that only reads: both servers would answer "{{id}}" with the same
            // error, and that is no parity.
            if (IsSafeMethod(op.Method))
            {
                int scheme = pathOrUrl.IndexOf("://", StringComparison.Ordinal);
                int path = scheme < 0 && (pathOrUrl.StartsWith('/') || !string.IsNullOrWhiteSpace(op.BaseUrlTemplate))
                    ? 0 : pathOrUrl.IndexOf('/', scheme < 0 ? 0 : scheme + 3);
                if (path >= 0)
                {
                    int end = pathOrUrl.IndexOfAny(['?', '#'], path) is >= 0 and int query ? query : pathOrUrl.Length;
                    string filled = pathOrUrl[path..end];
                    foreach (string name in VariableResolver.Resolve(filled, side.Variables, envLookup).Unresolved)
                        if (IsPathParamName(name)) filled = filled.Replace("{{" + name + "}}", Value(name), StringComparison.Ordinal);
                    pathOrUrl = pathOrUrl[..path] + filled + pathOrUrl[end..];
                }
            }
        }

        string expandedPath = Resolve(pathOrUrl).Trim();
        string combined;
        if (!string.IsNullOrWhiteSpace(op.BaseUrlTemplate))
        {
            string expandedBase = Resolve(op.BaseUrlTemplate).Trim();
            if (expandedPath.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                expandedPath.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                combined = expandedPath;
            }
            else if (string.IsNullOrEmpty(expandedBase))
            {
                combined = expandedPath;
            }
            else if (string.IsNullOrEmpty(expandedPath))
            {
                combined = expandedBase;
            }
            else
            {
                combined = expandedBase.TrimEnd('/') + "/" + expandedPath.TrimStart('/');
            }
        }
        else
        {
            combined = expandedPath;
        }

        // The query on req.Path stays, with op.QueryParams after it (matching RequestModel.EffectiveUrl).
        // Variables are expanded before the parameters are percent-encoded.
        if (op.QueryParams.Count > 0)
        {
            var resolvedParams = op.QueryParams
                .Select(p => new KeyValuePair<string, string>(Resolve(p.Key).Trim(), Resolve(p.Value)))
                .Where(p => p.Key.Length > 0);
            combined = RequestUrl.WithParams(combined, resolvedParams, QueryString.Build);
        }

        return ResolveSideUrl(combined, side);
    }

    private static bool IsPathParamName(string name) => name.All(c => char.IsLetterOrDigit(c) || c is '_' or '.' or '-');

    private static string ReplaceSingleBracePathParams(string template, Func<string, string> lookup)
    {
        if (!template.Contains('{', StringComparison.Ordinal)) return template;
        var sb = new StringBuilder(template.Length);
        int i = 0;
        while (i < template.Length)
        {
            if (template[i] == '{')
            {
                // Preserve double-brace {{variable}} tokens verbatim for VariableResolver
                if (i + 1 < template.Length && template[i + 1] == '{')
                {
                    int close = template.IndexOf("}}", i + 2, StringComparison.Ordinal);
                    if (close >= 0)
                    {
                        sb.Append(template, i, close + 2 - i);
                        i = close + 2;
                        continue;
                    }
                }
                int end = template.IndexOf('}', i + 1);
                if (end > i + 1)
                {
                    string key = template[(i + 1)..end];
                    if (IsPathParamName(key))
                    {
                        sb.Append(lookup(key));
                        i = end + 1;
                        continue;
                    }
                }
            }
            sb.Append(template[i++]);
        }
        return sb.ToString();
    }

    public static string RewriteUrlOntoBase(string expandedUrl, string? baseUrl)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
            return expandedUrl;

        string baseClean = baseUrl.Trim();
        if (!Uri.TryCreate(baseClean, UriKind.Absolute, out var baseUri))
            return expandedUrl;

        string baseAuthority = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        string basePath = baseUri.AbsolutePath.TrimEnd('/');
        string baseQuery = baseUri.Query;

        if (Uri.TryCreate(expandedUrl, UriKind.Absolute, out var abs) &&
            (abs.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) ||
             abs.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
             abs.Scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) ||
             abs.Scheme.Equals("wss", StringComparison.OrdinalIgnoreCase)))
        {
            string reqAbsPath = abs.AbsolutePath;
            string reqQuery = abs.Query;
            string finalPath = CombineBaseAndRequestPath(basePath, reqAbsPath);
            string finalQuery = MergeQueries(baseQuery, reqQuery);
            return baseAuthority + finalPath + finalQuery;
        }

        string rel = expandedUrl;
        if (rel.StartsWith("//", StringComparison.Ordinal))
        {
            // Protocol-relative URL: strip //authority and keep /path?query cleanly
            int slash = rel.IndexOf('/', 2);
            int q = rel.IndexOf('?', 2);
            if (slash >= 0 && (q < 0 || slash < q))
                rel = rel[slash..];
            else if (q >= 0)
                rel = "/" + rel[q..];
            else
                rel = "/";
        }
        int qi = rel.IndexOf('?');
        string relPath = qi >= 0 ? rel[..qi] : rel;
        string relQuery = qi >= 0 ? rel[qi..] : "";
        if (!relPath.StartsWith('/')) relPath = "/" + relPath;
        string joinedPath = CombineBaseAndRequestPath(basePath, relPath);
        string mergedQuery = MergeQueries(baseQuery, relQuery);
        return baseAuthority + joinedPath + mergedQuery;
    }

    private static string ResolveSideUrl(string expanded, DriftSideConfig side) =>
        RewriteUrlOntoBase(expanded, side.BaseUrl);

    private static string CombineBaseAndRequestPath(string basePath, string reqPath)
    {
        if (string.IsNullOrEmpty(basePath) || basePath == "/") return reqPath;
        if (reqPath.Equals(basePath, StringComparison.OrdinalIgnoreCase) ||
            reqPath.StartsWith(basePath + "/", StringComparison.OrdinalIgnoreCase))
            return reqPath;
        return basePath + (reqPath.StartsWith('/') ? reqPath : "/" + reqPath);
    }

    private static string MergeQueries(string baseQuery, string reqQuery)
    {
        string b = baseQuery.TrimStart('?');
        string r = reqQuery.TrimStart('?');
        if (b.Length == 0) return r.Length == 0 ? "" : "?" + r;
        if (r.Length == 0) return "?" + b;
        return "?" + b + "&" + r;
    }

    private static DriftOperationResult TransportFailureResult(DriftOperation op, string leftUrl, string rightUrl, string? leftErr, string? rightErr)
    {
        var res = new DriftOperationResult
        {
            Name = CassetteArchive.RedactUrlOrRelative(op.Name),
            Method = op.Method,
            LeftUrl = leftUrl,
            RightUrl = rightUrl,
            LeftError = leftErr is null ? null : Redact(leftErr),
            RightError = rightErr is null ? null : Redact(rightErr),
            HighestSeverity = "breaking"
        };
        res.Findings.Add(new DriftFinding
        {
            Severity = "breaking",
            Category = "url",
            Message = Redact(leftErr ?? rightErr ?? "Invalid URL.")
        });
        return res;
    }

    private static ResponseSnapshot RedactedSnapshot(ApiResponse resp)
    {
        var headers = new List<KeyValuePair<string, string>>(resp.Headers.Count);
        foreach (var h in resp.Headers)
        {
            string val = CassetteArchive.RedactHeaderValue(h.Key, h.Value);
            headers.Add(new KeyValuePair<string, string>(h.Key, val));
        }

        byte[] body = resp.Body ?? Array.Empty<byte>();
        if (body.Length > 0)
        {
            if (System.Text.Unicode.Utf8.IsValid(body) && !body.AsSpan().Contains((byte)0))
            {
                string text = Encoding.UTF8.GetString(body);
                string redacted = CassetteArchive.RedactTextPayload(text, resp.ContentType, preserveNumericType: true);
                if (!string.Equals(redacted, text, StringComparison.Ordinal))
                    body = Encoding.UTF8.GetBytes(redacted);
            }
            // Text in another charset; any other body keeps its bytes.
            else body = CassetteArchive.RedactBytes(body, resp.ContentType, preserveNumericType: true);
        }

        return new ResponseSnapshot(resp.StatusCode ?? 0, headers, body, resp.ContentType);
    }

    private static string? FindHeader(IReadOnlyList<KeyValuePair<string, string>> headers, string name)
    {
        foreach (var h in headers)
            if (h.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
                return h.Value;
        return null;
    }

    private static bool CorsOriginMatches(string? acao, string origin)
    {
        if (string.IsNullOrWhiteSpace(acao)) return false;
        string trimmed = acao.Trim();
        return trimmed == "*" || trimmed.Equals(origin.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryParseTlsRank(string? protocol, out int rank)
    {
        rank = 0;
        if (string.IsNullOrWhiteSpace(protocol)) return false;
        string p = protocol.Trim().ToLowerInvariant().Replace(" ", "").Replace(".", "");
        if (p.Contains("tls13") || p.Contains("tls1_3")) { rank = 13; return true; }
        if (p.Contains("tls12") || p.Contains("tls1_2")) { rank = 12; return true; }
        if (p.Contains("tls11") || p.Contains("tls1_1")) { rank = 11; return true; }
        if (p.Contains("tls10") || p == "tls" || p.Contains("tls1_0")) { rank = 10; return true; }
        if (p.Contains("ssl")) { rank = 5; return true; }
        return false;
    }

    private static JsonElement? FindOpenApiSchema(
        IReadOnlyDictionary<string, JsonElement> schemas,
        IReadOnlySet<string>? declaredStatuses,
        int statusCode)
    {
        string code = statusCode.ToString(CultureInfo.InvariantCulture);
        string classUpper = code[0] + "XX";
        string classLower = code[0] + "xx";

        if (schemas.TryGetValue(code, out var exact)) return exact;
        if (declaredStatuses is not null && declaredStatuses.Contains(code)) return null;

        if (schemas.TryGetValue(classUpper, out var clsU)) return clsU;
        if (schemas.TryGetValue(classLower, out var clsL)) return clsL;
        if (declaredStatuses is not null && (declaredStatuses.Contains(classUpper) || declaredStatuses.Contains(classLower)))
            return null;

        return schemas.TryGetValue("default", out var def) ? def : null;
    }

    private static string NormalizeDriftAuthType(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "Auto";
        string t = raw.Trim();
        if (t.Equals("ApiKey", StringComparison.OrdinalIgnoreCase)) return "ApiKey";
        if (t.Equals("Bearer", StringComparison.OrdinalIgnoreCase)) return "Bearer";
        if (t.Equals("Basic", StringComparison.OrdinalIgnoreCase)) return "Basic";
        if (t.Equals("None", StringComparison.OrdinalIgnoreCase)) return "None";
        if (t.Equals("Auto", StringComparison.OrdinalIgnoreCase)) return "Auto";
        if (t.Equals("Windows", StringComparison.OrdinalIgnoreCase)) return "Windows";
        if (t.Equals("Digest", StringComparison.OrdinalIgnoreCase)) return "Digest";
        if (t.Equals("AwsSigV4", StringComparison.OrdinalIgnoreCase)) return "AwsSigV4";
        if (t.Equals("Hmac", StringComparison.OrdinalIgnoreCase)) return "Hmac";
        return SavedAuth.Normalize(t);
    }

    private static string ExtractOpenApiBasePath(JsonElement root)
    {
        // OpenAPI 3.x: servers[0].url path component — parse manually so {param} template braces
        // are preserved verbatim (Uri.TryCreate percent-encodes '{'/' }' or fails on host templates).
        if (root.TryGetProperty("servers", out var servers) && servers.ValueKind == JsonValueKind.Array &&
            servers.GetArrayLength() > 0 && servers[0].TryGetProperty("url", out var urlEl) &&
            urlEl.ValueKind == JsonValueKind.String)
        {
            string raw = (urlEl.GetString() ?? "").Trim();
            int qOrH = raw.IndexOfAny(['?', '#']);
            if (qOrH >= 0) raw = raw[..qOrH];
            int schemeIdx = raw.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0)
            {
                int slash = raw.IndexOf('/', schemeIdx + 3);
                if (slash >= 0)
                {
                    string path = raw[slash..].TrimEnd('/');
                    return path.Length > 0 && path != "/" ? path : "";
                }
                return "";
            }
            if (raw.StartsWith('/'))
            {
                string path = raw.TrimEnd('/');
                return path.Length > 0 && path != "/" ? path : "";
            }
        }
        // Swagger 2.0: basePath
        if (root.TryGetProperty("basePath", out var bp) && bp.ValueKind == JsonValueKind.String)
        {
            string raw = (bp.GetString() ?? "").Trim().TrimEnd('/');
            if (raw.Length > 0 && raw != "/")
                return raw.StartsWith('/') ? raw : "/" + raw;
        }
        return "";
    }

    private static Dictionary<string, string> ExtractOpenApiServerDefaults(JsonElement root)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("servers", out var servers) && servers.ValueKind == JsonValueKind.Array &&
            servers.GetArrayLength() > 0 && servers[0].TryGetProperty("variables", out var vars) &&
            vars.ValueKind == JsonValueKind.Object)
        {
            foreach (var v in vars.EnumerateObject())
            {
                if (v.Value.ValueKind == JsonValueKind.Object &&
                    v.Value.TryGetProperty("default", out var defEl) &&
                    defEl.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrEmpty(defEl.GetString()))
                {
                    map[v.Name] = defEl.GetString()!;
                }
            }
        }
        return map;
    }

    private static string CombinePathPrefix(string prefix, string path)
    {
        if (string.IsNullOrEmpty(prefix) || prefix == "/") return path;
        if (path.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase))
            return path;
        return prefix + (path.StartsWith('/') ? path : "/" + path);
    }

    private static string RedactSchemaError(string err)
    {
        if (string.IsNullOrEmpty(err)) return err;
        // JsonSchemaCheck formats errors as "at $.path: reason" — if the failing path is a secret field,
        // scrub the value portion so enum/const mismatches never leak raw secret values.
        if (err.StartsWith("at ", StringComparison.Ordinal))
        {
            int colon = err.IndexOf(':', 3);
            if (colon > 3)
            {
                string path = err[3..colon].Trim();
                if (IsSecretJsonPath(path))
                    return $"at {path}: value violates schema (details redacted)";
            }
        }
        return Redact(err);
    }

    private static JsonElement? ExtractJsonSchema(JsonElement responseObj)
    {
        if (responseObj.ValueKind != JsonValueKind.Object) return null;
        if (responseObj.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
        {
            foreach (var media in content.EnumerateObject())
            {
                if (media.Name.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) ||
                    media.Name.EndsWith("+json", StringComparison.OrdinalIgnoreCase))
                {
                    if (media.Value.ValueKind == JsonValueKind.Object && media.Value.TryGetProperty("schema", out var s3))
                        return s3;
                }
            }
        }
        if (responseObj.TryGetProperty("schema", out var s2))
            return s2;
        return null;
    }

    private static Dictionary<string, string> ExtractParamExamples(JsonElement holder, JsonElement root)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!holder.TryGetProperty("parameters", out var list) || list.ValueKind != JsonValueKind.Array)
            return map;
        foreach (var raw in list.EnumerateArray())
        {
            var p = DerefLocal(raw, root);
            if (p.ValueKind != JsonValueKind.Object) continue;
            if (!p.TryGetProperty("in", out var where) || !string.Equals(where.GetString(), "path", StringComparison.OrdinalIgnoreCase))
                continue;
            if (!p.TryGetProperty("name", out var nameEl) || nameEl.ValueKind != JsonValueKind.String)
                continue;
            string name = nameEl.GetString()!;
            if (p.TryGetProperty("example", out var ex) && ex.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                map[name] = ex.ValueKind == JsonValueKind.String ? ex.GetString()! : ex.GetRawText();
            else if (p.TryGetProperty("schema", out var sch) && sch.ValueKind == JsonValueKind.Object)
            {
                if (sch.TryGetProperty("example", out var sex) && sex.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                    map[name] = sex.ValueKind == JsonValueKind.String ? sex.GetString()! : sex.GetRawText();
                else if (sch.TryGetProperty("default", out var sdef) && sdef.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                    map[name] = sdef.ValueKind == JsonValueKind.String ? sdef.GetString()! : sdef.GetRawText();
                else if (sch.TryGetProperty("type", out var st) && st.ValueKind == JsonValueKind.String && st.GetString() == "string")
                    map[name] = "sample";
            }
        }
        return map;
    }

    private static JsonElement DerefLocal(JsonElement e, JsonElement root)
    {
        for (int hops = 0; hops < 8 && e.ValueKind == JsonValueKind.Object &&
             e.TryGetProperty("$ref", out var r) && r.ValueKind == JsonValueKind.String &&
             r.GetString()!.StartsWith("#/", StringComparison.Ordinal) && JsonSchemaCheck.Resolve(root, r.GetString()!) is { } place; hops++)
            e = place;
        return e;
    }

    private static List<KeyValuePair<string, string>> MergeHeaders(
        IReadOnlyList<KeyValuePair<string, string>> baseHeaders,
        IEnumerable<HeaderRow>? overlay)
    {
        var list = new List<KeyValuePair<string, string>>(baseHeaders);
        if (overlay is null) return list;
        foreach (var h in overlay)
        {
            if (!h.Enabled || string.IsNullOrWhiteSpace(h.Name)) continue;
            list.RemoveAll(x => x.Key.Equals(h.Name, StringComparison.OrdinalIgnoreCase));
            list.Add(new KeyValuePair<string, string>(h.Name.Trim(), h.Value ?? ""));
        }
        return list;
    }

    private static List<KeyValuePair<string, string>> MergeHeaders(
        IReadOnlyList<KeyValuePair<string, string>> baseHeaders,
        IReadOnlyList<KeyValuePair<string, string>> overlay)
    {
        var list = new List<KeyValuePair<string, string>>(baseHeaders);
        foreach (var h in overlay)
        {
            list.RemoveAll(x => x.Key.Equals(h.Key, StringComparison.OrdinalIgnoreCase));
            list.Add(h);
        }
        return list;
    }

    private static string SeverityString(DriftSeverity s) => s switch
    {
        DriftSeverity.Breaking => "breaking",
        DriftSeverity.Warning => "warning",
        DriftSeverity.Info => "info",
        _ => "none"
    };

    private static string Redact(string? s) => HtmlReportBuilder.RedactFreeText(s);

    /// <summary>An operation's name where its method already stands before it: an operation without a
    /// name of its own is called "GET /path".</summary>
    private static string Label(DriftOperationResult op) => Redact(
        op.Name.StartsWith(op.Method + " ", StringComparison.Ordinal) ? op.Name[(op.Method.Length + 1)..] : op.Name);

    private static bool IsSecretJsonPath(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        foreach (string seg in path.Split('.', '[', ']'))
        {
            if (seg.Length == 0) continue;
            string s = seg.Trim('\'', '"', '$');
            if (s.Length > 0 && MarkdownSecrets.IsSecretField(s))
                return true;
        }
        return false;
    }

    private static string SanitizeClass(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
            sb.Append(char.IsLetterOrDigit(c) || c == '_' ? c : '_');
        return sb.Length == 0 ? "env" : sb.ToString();
    }

    private static string EscapeGhProp(string s) =>
        s.Replace("%", "%25").Replace("\r", "%0D").Replace("\n", "%0A").Replace(":", "%3A").Replace(",", "%2C");

    private static string EscapeGhData(string s) =>
        s.Replace("%", "%25").Replace("\r", "%0D").Replace("\n", "%0A");

    private static string CleanXml(string s) => IndentedXml.Clean(s);
}
