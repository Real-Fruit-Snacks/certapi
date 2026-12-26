using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static partial class McpCommand
{
    /// <summary>One MCP session: what `certapi mcp` was started with, what the session has captured, and
    /// the tools that share both. Each tool is a method of its own, in the McpCommand.*Tools.cs files.</summary>
    private sealed partial class Session(
        X509Certificate2? cert, HostAllowlist allow, bool insecure, int timeout, bool includeLocalMachine,
        bool noAutoToken, CliServices services, TextWriter? stderr, TransportOverrides overrides,
        McpNotifier? notifier, long maxBody, McpDlpPolicy? dlpPolicy, CassetteDocument? pinnedCassette,
        string? pinnedOpenApiJson, McpBudgetOptions? budgetOptions, McpAuditLog? auditLog,
        string? recordCassettePath, bool allowAny, string transportMode, Func<DateTimeOffset>? utcNow,
        AppState state)
    {
        private readonly McpDlpPolicy dlp = dlpPolicy ?? (services.SafeMode ? McpDlpPolicy.Create(new McpDlpOptions { ReadOnly = true }) : McpDlpPolicy.None);
        private readonly McpBudgetOptions budget = budgetOptions ?? McpBudgetOptions.None;
        private readonly McpSessionTracker tracker = new(budgetOptions ?? McpBudgetOptions.None, utcNow);
        private readonly McpResponseCache responseCache = new();
        private readonly TrustPredicates predicates = new(state);
        private readonly AsyncLocal<CallTelemetry?> callTelemetry = new();
        private readonly string? certThumbprint = cert?.Thumbprint;
        private readonly string? certSubject = cert?.Subject;

        public BuiltMcpServer Build()
        {
            var rawTools = new[]
            {
                SendRequestTool(), RunSavedTool(), RunChainTool(), ListSavedTool(), ListEnvironmentsTool(), ListCertificatesTool(),
                WsExchangeTool(), SseReadTool(), CorsCheckTool(), SelfTestTool(),
                DoctorTool(), InspectCertTool(), InspectTokenTool(), DiffKnownGoodTool(),
                InspectAuthTool(), CertHealthTool(), DiffEnvTool(), GraphqlIntrospectTool(), GraphqlQueryTool(),
                ExportSdkTool(), CassetteInspectTool(), QueryResponseTool(),
                SecurityAuditTool(), WikiSearchTool(), SessionSummaryTool()
            };

            var tools = rawTools.Select(WrapTool).ToArray();

            // Combine workspace resources with offline handbook + live sandbox resources
            var resources = new List<ResourceDef>(BuildResources(state));
            resources.Add(new ResourceDef(
                "certapi://wiki/index",
                "wiki index",
                "Offline index of all embedded certapi handbook chapters (read any chapter via certapi://wiki/<slug>)",
                "application/json",
                () =>
                {
                    var arr = new JsonArray();
                    foreach (var ch in EmbeddedWiki.ListChapters())
                    {
                        arr.Add((JsonNode)new JsonObject
                        {
                            ["slug"] = ch.Slug,
                            ["uri"] = "certapi://wiki/" + ch.Slug,
                            ["title"] = ch.Title,
                            ["summary"] = ch.Summary,
                            ["bytes"] = ch.ByteLength
                        });
                    }
                    return new JsonObject { ["chapters"] = arr }.ToJsonString();
                }));
            resources.Add(new ResourceDef(
                "certapi://session/policy",
                "session policy",
                "Active MCP sandbox guardrails: pinned cert, host allowlist, path rules, read-only, DLP, and call/byte budgets",
                "application/json",
                () => tracker.BuildPolicyJson(
                    certSubject, certThumbprint, allow, allowAny, services.SafeMode, dlp,
                    maxBody, timeout, noAutoToken, insecure,
                    hasPinnedCassette: pinnedCassette is not null,
                    hasPinnedOpenApi: pinnedOpenApiJson is not null,
                    auditLogActive: auditLog is not null,
                    recordCassetteActive: recordCassettePath is not null,
                    transportMode: transportMode).ToJsonString()));
            resources.Add(new ResourceDef(
                "certapi://session/stats",
                "session stats",
                "Live MCP session telemetry: call counts, remaining budgets, recent blocks, redactions, and audit head hash",
                "application/json",
                () => tracker.BuildStatsJson(state, responseCache).ToJsonString()));
            resources.Add(new ResourceDef(
                "certapi://certs/health",
                "certificate health",
                "Offline Windows certificate store expiry health summary (zero network calls; no private keys)",
                "application/json",
                () =>
                {
                    var storeCerts = services.ListCertificates(includeLocalMachine);
                    var opts = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                    var report = CertHealthRadar.RunAsync(
                        storeCerts, Array.Empty<string>(), opts, predicates, cert, checkRevocation: false,
                        warnDays: 30, failDays: 14, concurrency: 4, timeout: TimeSpan.FromSeconds(10), ct: CallCt())
                        .GetAwaiter().GetResult();
                    return CertHealthRadar.SerializeJson(report);
                }));

            var resourceTemplates = BuildResourceTemplates(state, resources);
            var prompts = BuildPrompts();
            McpCompletionProvider completionProvider = BuildCompletionProvider(state, services, includeLocalMachine);

            return new BuiltMcpServer(tools, resources, resourceTemplates, prompts, completionProvider, tracker);
        }

        // Wrap every tool with circuit breakers (--max-calls, --rate-limit, --budget-bytes),
        // session telemetry, and tamper-evident hash-chained audit logging (--audit-log).
        private ToolDef WrapTool(ToolDef raw) => raw with
        {
            Handler = a => Call(raw, a),
            // Nothing was called, but the agent asked for it: the log says so.
            InvalidArguments = (a, problem) =>
            {
                var refused = Err(problem);
                Log(raw.Name, a, Stopwatch.StartNew(), allowed: true, isError: true, budget.DryRun, Encoding.UTF8.GetByteCount(refused.Json), redacted: false);
                return refused;
            }
        };

        private ToolResult Call(ToolDef raw, JsonElement a)
        {
            var sw = Stopwatch.StartNew();
            // Before the call: with a log that cannot be written the request would be out, and nothing
            // would say so.
            try { auditLog?.CheckWritable(); }
            catch (Exception ex) when (CannotLog(ex)) { return Err($"Not called: the audit log cannot be written. {ex.Message}"); }

            if (tracker.CheckBeforeCall(raw.Name) is { } blockReason)
            {
                var blocked = Err(blockReason);
                Log(raw.Name, a, sw, allowed: false, isError: true, budget.DryRun, Encoding.UTF8.GetByteCount(blocked.Json), redacted: false);
                return blocked;
            }

            var telemetry = new CallTelemetry();
            callTelemetry.Value = telemetry;
            ToolResult tr;
            try { tr = raw.Handler(a); }
            catch (OperationCanceledException) { tr = Err("cancelled"); }
            catch (RegexMatchTimeoutException) { (tr, telemetry.Redacted) = (Withheld(), true); }
            catch (Exception ex) { tr = Err(ex.Message); }
            finally { callTelemetry.Value = null; }
            sw.Stop();

            // The generated client comes back as "code", which in an answer from a server is a sign-in code.
            bool wroteCode = raw.Name == "export_sdk" && !tr.IsError;
            string finalJson = tr.Json;
            try { if (dlp.HasRedaction) finalJson = dlp.RedactOutput(tr.Json, wroteCode ? "code" : null); }
            catch (RegexMatchTimeoutException)
            {
                tr = Withheld();
                (finalJson, wroteCode, telemetry.Redacted) = (tr.Json, false, true);
            }
            bool redacted = telemetry.Redacted || !string.Equals(finalJson, tr.Json, StringComparison.Ordinal);
            long outBytes = Encoding.UTF8.GetByteCount(finalJson);
            bool wasDryRun = budget.DryRun && finalJson.Contains("\"dryRun\":true", StringComparison.Ordinal);

            tracker.RecordCompletion(raw.Name, tr.IsError, wasDryRun, outBytes, redacted, telemetry.PolicyBlock);
            try { Log(raw.Name, a, sw, allowed: telemetry.PolicyBlock is null, tr.IsError, wasDryRun, outBytes, redacted); }
            catch (Exception ex) when (CannotLog(ex))
            {
                return Err($"The call was made, but the audit log could not be written, so its answer is withheld. Do not repeat the call. {ex.Message}");
            }

            return !string.Equals(finalJson, tr.Json, StringComparison.Ordinal) || wroteCode
                ? new ToolResult(finalJson, tr.IsError) { IsRedacted = wroteCode } : tr;
        }

        private static ToolResult Withheld() =>
            Err("The call was made, but a --redact-regex took too long over its answer, so the answer is withheld. Do not repeat the call.");

        private static bool CannotLog(Exception ex) => ex is IOException or UnauthorizedAccessException or InvalidDataException;

        private void Log(string tool, JsonElement a, Stopwatch sw, bool allowed, bool isError, bool dryRun, long outputBytes, bool redacted)
        {
            if (auditLog is null) return;
            var (seq, hash) = auditLog.Append(tool, a.ValueKind == JsonValueKind.Undefined ? "{}" : a.GetRawText(),
                allowed, isError, dryRun, (int)sw.ElapsedMilliseconds, outputBytes, redacted, certThumbprint);
            tracker.RecordAuditEntry(seq, hash);
        }

        // Redirects stay off however the saved request or the launch flags lean: every hop an
        // agent takes must be an explicit call the allowlist judged, and a 3xx as data is exactly
        // that. --insecure is the launch-wide override it has always been.
        private TransportOptions McpTransport(TransportOptions baseline)
        {
            var options = overrides.ApplyTo(baseline) with { FollowRedirects = false, MaxResponseBytes = maxBody };
            if (insecure) options = options with { IgnoreServerCertificateErrors = true };
            return options;
        }

        private void MarkPolicyBlock(string reason)
        {
            if (callTelemetry.Value is { } t) t.PolicyBlock ??= reason;
        }

        private ToolResult PolicyErr(string reason)
        {
            MarkPolicyBlock(reason);
            return Err(reason);
        }

        // Names the host only for host allowlist; also enforces canonicalized --allow-path / --deny-path globs.
        private string? HostGate(string url)
        {
            if (!allow.IsAllowed(url))
                return $"host '{RequestGuards.DescribeHost(url)}' is not allowed";
            if ((dlp.AllowPaths.Count > 0 || dlp.DenyPaths.Count > 0) && McpDlpPolicy.ValidateUrlPathSyntax(url) is { } pathErr)
                return pathErr;
            return null;
        }

        private string? Gate(string url)
        {
            if (!allow.IsAllowed(url))
                return $"host '{RequestGuards.DescribeHost(url)}' is not allowed";
            return dlp.CheckPath(url);
        }

        // A saved request is sent with its headers, and one of them may ask for another method.
        private string? SavedMethodBlock(RequestModel request) =>
            dlp.CheckHttpMethod(SafeModePolicy.BeforeVariables(request.Method)) ??
            dlp.CheckMethodOverride(HmacOptions.Beside([.. request.Headers.Where(h => h.Enabled).Select(h => new KeyValuePair<string, string>(h.Name, h.Value))], request.AuthType, request.AuthScope));

        private string? TrackedGate(string url)
        {
            var r = Gate(url);
            if (r is not null) MarkPolicyBlock(r);
            return r;
        }

        // The same once the variables have values.
        private string? RefuseMethod(string method, IReadOnlyList<KeyValuePair<string, string>> headers)
        {
            string? r = (services.SafeMode ? SafeModePolicy.DescribeHttpBlock(method, headers) : null) ??
                dlp.CheckHttpMethod(method) ?? dlp.CheckMethodOverride(headers);
            if (r is not null) MarkPolicyBlock(r);
            return r;
        }

        private ToolResult MaybeSummarize(ToolResult tr)
        {
            if (tr.IsError || dlp.SummarizeAboveBytes is not { } threshold || threshold <= 0)
                return tr;
            // Apply DLP redaction BEFORE caching or distilling samples so cached handles never leak PII/secrets.
            string scrubbed = dlp.HasRedaction ? dlp.RedactOutput(tr.Json) : tr.Json;
            if (!string.Equals(scrubbed, tr.Json, StringComparison.Ordinal) && callTelemetry.Value is { } t)
                t.Redacted = true;
            string? summarized = responseCache.TrySummarizeEnvelope(scrubbed, threshold);
            return summarized is not null ? new ToolResult(summarized, IsError: false) : tr;
        }

        // The request now being served can be cancelled (notifications/cancelled, end of input);
        // outside the server loop, Ctrl+C is all there is.
        private CancellationToken CallCt() => McpServer.CurrentCallCancellation ?? services.Cancel;

        private void Record(ApiRequest request, ApiResponse response) => RecordAll(new List<(ApiRequest, ApiResponse)> { (request, response) });

        private void RecordAll(IReadOnlyCollection<(ApiRequest Request, ApiResponse Response)> exchanges)
        {
            if (recordCassettePath is not null)
                TryRecordCassette(recordCassettePath, exchanges.Where(e => e.Response.Error is null), dlp, maxBody, tracker, stderr);
        }

        private RequestRunContext MakeContext(List<string> notes, Func<Dictionary<string, string>>? baseline = null) => new()
        {
            BaselineVariables = baseline,
            RefuseHostOverride = true,
            State = state,
            Client = services.Client,
            Predicates = predicates,
            FindCertificate = thumbprint => services.FindCertificate(thumbprint),
            DefaultCertificate = cert,
            AllowUrl = TrackedGate,
            RefuseMethod = RefuseMethod,
            NoAutoToken = noAutoToken,
            StrictVars = true,
            Record = false,
            TransportOverride = McpTransport,
            Sent = Record,
            Note = line => { notes.Add(line); notifier?.Info(line); },
            Debug = line => { services.Log.Debug(line); notifier?.Debug(line); }
        };

        // What a saved request would send, made by the runner's own steps. The first is what the checks
        // look at; in the second, which is what the agent sees, no secret has a value.
        private (RequestPreview Real, RequestPreview Shown) Preview(
            string label, CollectionNode node, Dictionary<string, string> vars, string? env, Func<Dictionary<string, string>>? baseline)
        {
            var real = RequestRunner.PreviewAsync(label, node, MakePreviewContext(baseline, TrackedGate, null), vars).GetAwaiter().GetResult();
            var masked = new Dictionary<string, string>(vars, vars.Comparer);
            foreach (var v in state.Environments.FirstOrDefault(e => e.Name.Equals(env, StringComparison.OrdinalIgnoreCase))?.Variables ?? [])
                if (v.Secret && masked.ContainsKey(v.Key.Trim())) masked[v.Key.Trim()] = "REDACTED";
            var shown = RequestRunner.PreviewAsync(label, node, MakePreviewContext(null, null,
                name => services.Environment(name) is null ? null : "REDACTED"), masked).GetAwaiter().GetResult();
            // A secret that stands where a host name has to leaves nothing to show but the template.
            return (real, shown.Request is not null || real.Request is not { } request ? shown
                : new RequestPreview(request with { Url = node.Request!.EffectiveUrl(), Headers = [] }, real.Certificate, []));
        }

        private RequestRunContext MakePreviewContext(Func<Dictionary<string, string>>? baseline, Func<string, string?>? gate, Func<string, string?>? environment) => new()
        {
            BaselineVariables = baseline,
            RefuseHostOverride = gate is not null,
            State = state,
            Client = services.Client,
            Predicates = predicates,
            FindCertificate = services.FindCertificate,
            DefaultCertificate = cert,
            AllowUrl = gate,
            RefuseMethod = gate is null ? null : RefuseMethod,
            NoAutoToken = noAutoToken,
            TransportOverride = McpTransport,
            EnvironmentLookup = environment
        };

        private ToolResult PreviewResult(string action, string label, CollectionNode node, RunVariables vars, string? env, Func<Dictionary<string, string>>? baseline)
        {
            var (real, shown) = Preview(label, node, vars.Current, env, baseline);
            if (real.Problem is { } problem) return Err(problem);
            if (real.Unresolved.Count > 0) return Err(UnresolvedText(real.Unresolved));
            // The signature is made as the request goes out. Its headers belong to what is sent all the same.
            var headers = HmacSigner.Announced(shown.Request!.Headers, real.Request!);
            if (real.Request!.AwsSigV4 is { } aws) headers = [.. headers, .. AwsSigV4.Announced(real.Request, aws)];
            return DryRunResult(action, shown.Request.Method.Method, shown.Request.Url, headers, real.Request!.Body, real.Certificate, real.Request.Parts?.Count ?? 0);
        }

        private ToolResult SendUrl(string method, string url, IEnumerable<KeyValuePair<string, string>> headers,
            string? body, string? contentType, string? graphQlDocument = null, string? graphQlOperationName = null,
            bool allowSummarize = true)
        {
            if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method, graphQlDocument, graphQlOperationName) is { } safeBlock)
                return PolicyErr(safeBlock);
            if (dlp.CheckHttpMethod(method, graphQlDocument, graphQlOperationName) is { } roBlock)
                return PolicyErr(roBlock);
            var headerList = headers.ToList();
            if (dlp.CheckMethodOverride(headerList) is { } overrideBlock)
                return PolicyErr(overrideBlock);
            if (Gate(url) is { } refused)
                return PolicyErr(refused);

            if (RequestGuards.HostHeaderMismatch(url, headerList) is { } hostProblem) return Err(hostProblem);
            foreach (var h in headerList)
                if (HeaderValues.Problem(h.Key, h.Value) is { } valueProblem) return Err(valueProblem);
            // A Content-Type given among the headers names the body's type, as on `certapi send`.
            if (contentType is null && headerList.LastOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) is { Key: not null } typedType)
            {
                contentType = typedType.Value;
                headerList.RemoveAll(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
            }
            var notes = new List<string>();
            if (!noAutoToken)
            {
                var used = TokenService.AutoAttach(state, url, headerList, out var expired);
                if (used is not null) notes.Add($"using captured token for {TokenService.HostOf(url)}");
                else if (expired is not null) notes.Add($"captured token for {TokenService.HostOf(url)} has expired");
            }

            var transport = McpTransport(new TransportOptions());
            if (ApiClient.ValidateTransport(transport, url) is { } transportProblem)
                return Err(transportProblem);

            var request = new ApiRequest
            {
                Method = new HttpMethod(method.ToUpperInvariant()),
                Url = url,
                Headers = headerList,
                Body = body,
                ContentType = body is not null ? (contentType ?? "application/json") : null,
                Timeout = TimeSpan.FromSeconds(timeout)
            };
            if (budget.DryRun && ApiClient.Refusal(request, transport) is { } refusal) return Err(refusal.Message);
            if (budget.DryRun)
                return DryRunResult("send_request", request.Method.Method, request.Url, request.Headers, request.Body, cert);

            var response = services.Client.SendAsync(request, cert,
                    transport: transport,
                    trustServerCertificate: predicates.For(TokenService.HostOf(url)),
                    cancellationToken: CallCt())
                .GetAwaiter().GetResult();

            if (!noAutoToken && response.Error is null &&
                TokenService.Capture(state, response.FinalUrl(url), response.Body, response.ContentType, response.Headers) is { } captured)
                notes.Add($"captured bearer token for {TokenService.HostOf(url)} ({captured.Source})");
            Record(request, response);
            foreach (var n in notes) notifier?.Info(n);

            var tr = new ToolResult(Envelope(response, notes), IsError: response.Error is not null);
            return allowSummarize ? MaybeSummarize(tr) : tr;
        }

        private string Envelope(ApiResponse response, IReadOnlyList<string> notes)
        {
            if (!dlp.HasRedaction || response.Error is not null) return SendCommand.BuildEnvelope(response, includeBody: true, notes);
            var shown = dlp.RedactBody(response, maxBody, out bool hidden);
            if (hidden && callTelemetry.Value is { } t) t.Redacted = true;
            if (shown is null) notes = [.. notes, "the body is not text certapi can read, or it unpacks to more than --max-body, so it is left out: credentials and personal data in it could not be looked for"];
            return SendCommand.BuildEnvelope(shown ?? response, includeBody: shown is not null, notes, sizeBytes: response.Body.LongLength);
        }
    }
}
