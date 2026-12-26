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
    /// <summary>Sending: a request, a saved one, a chain, and what is saved.</summary>
    private sealed partial class Session
    {
        // ---- send_request ----
        private ToolDef SendRequestTool() => new("send_request",
            "Send an HTTP request to an allowed host with the pinned client certificate. Returns status, headers, and body. Redirects are not followed; a 3xx comes back as itself.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "method":{"type":"string","description":"HTTP method (default GET)"},
                  "url":{"type":"string","description":"Absolute http(s):// URL on an allowed host"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "body":{"type":"string"},
                  "contentType":{"type":"string"}}}
                """u8)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                string? methodArg = Str(a, "method");
                if (methodArg is not null && string.IsNullOrWhiteSpace(methodArg))
                    return Err(MethodOption.Describe("method", methodArg));
                var headers = ObjPairs(a, "headers");
                return SendUrl(methodArg ?? "GET", url!, headers, Str(a, "body"), Str(a, "contentType"));
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- list_saved ----
        private ToolDef ListSavedTool() => new("list_saved",
            "List saved requests from your collections as Collection/Folder/Request paths.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}"""u8)!,
            _ =>
            {
                return new ToolResult(CliJson.WriteCompact(w =>
                {
                    w.WriteStartObject();
                    w.WriteStartArray("items");
                    foreach (var l in SavedLeaves(state))
                    {
                        w.WriteStartObject();
                        w.WriteString("path", l.Path);
                        w.WriteString("method", l.Node.Request!.Method);
                        w.WriteString("url", MarkdownSecrets.RedactUrl(l.Node.Request!.EffectiveUrl()));
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteEndObject();
                }), false);
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"items":{"type":"array","items":{"type":"object","properties":{
                  "path":{"type":"string"},"method":{"type":"string"},"url":{"type":"string"}}}}}}
                """u8)!
        };

        // ---- list_environments ----
        private ToolDef ListEnvironmentsTool() => new("list_environments",
            "List the workspace's environments by name, for run_saved / run_chain's env argument. Variable values are never returned.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}"""u8)!,
            _ =>
            {
                return new ToolResult(CliJson.WriteCompact(w =>
                {
                    w.WriteStartObject();
                    w.WriteStartArray("environments");
                    foreach (var e in state.Environments)
                    {
                        w.WriteStartObject();
                        w.WriteString("name", e.Name);
                        w.WriteBoolean("active", e.Id == state.ActiveEnvironmentId);
                        w.WriteNumber("variables", e.Variables.Count);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteEndObject();
                }), false);
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"environments":{"type":"array","items":{"type":"object","properties":{
                  "name":{"type":"string"},"active":{"type":"boolean"},"variables":{"type":"integer"}}}}}}
                """u8)!
        };

        // ---- run_saved ----
        private ToolDef RunSavedTool() => new("run_saved",
            "Run a saved request by its Collection/Folder/Request path, exactly as `certapi run` would: its saved transport settings, auth, assertions, and capture rules all apply. Captured values resolve {{variables}} in later calls this session.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["path"],"properties":{
                  "path":{"type":"string"},
                  "env":{"type":"string"},
                  "vars":{"type":"object","additionalProperties":{"type":"string"}}}}
                """u8)!,
            a =>
            {
                string? path = Str(a, "path");
                if (string.IsNullOrWhiteSpace(path)) return Err("path is required");
                List<(string Path, CollectionNode Node)> leaves;
                try { leaves = CliWorkspace.ResolveTargets(state, path, all: false); }
                catch (CliDataException ex) { return Err(ex.Message); }
                if (leaves.Count != 1) return Err($"'{path}' resolves to {leaves.Count} requests; name a single request");
                if (services.SafeMode && leaves[0].Node.Request is { } savedReq &&
                    SafeModePolicy.DescribeHttpBlock(SafeModePolicy.BeforeVariables(savedReq.Method)) is { } safeBlock)
                    return PolicyErr(safeBlock);
                if (leaves[0].Node.Request is { } savedReq2 &&
                    SavedMethodBlock(savedReq2) is { } roBlock)
                    return PolicyErr(roBlock);

                var notes = new List<string>();
                string? env = Str(a, "env");
                var overrides = ObjKeys(a, "vars");
                if (overrides.FirstOrDefault(kv => HeaderValues.HasLineBreak(kv)) is { } broken)
                    return Err($"the value of var '{broken[..broken.IndexOf('=')]}' contains a line break or NUL character");
                var vars = new RunVariables(() => CliWorkspace.BuildVars(state, env, overrides));
                // The agent may fill values in, but not choose where a saved request — with its saved
                // secrets — is sent: that stays what the workspace alone resolves it to.
                Func<Dictionary<string, string>>? baseline = overrides.Count == 0
                    ? null : () => CliWorkspace.BuildVars(state, env, Array.Empty<string>());
                if (budget.DryRun) return PreviewResult("run_saved", leaves[0].Path, leaves[0].Node, vars, env, baseline);
                var outcome = RequestRunner
                    .RunAsync(leaves[0].Path, leaves[0].Node, MakeContext(notes, baseline), vars, CallCt())
                    .GetAwaiter().GetResult();
                return MaybeSummarize(OutcomeResult(outcome, Envelope(outcome.Response, notes)));
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- run_chain ----
        private ToolDef RunChainTool() => new("run_chain",
            "Run a saved chain by name: its requests in order as one unit, each step seeing what earlier steps captured. A failing step stops the chain unless it is marked to carry on.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["name"],"properties":{
                  "name":{"type":"string"},
                  "env":{"type":"string"},
                  "vars":{"type":"object","additionalProperties":{"type":"string"}}}}
                """u8)!,
            a =>
            {
                string? name = Str(a, "name");
                if (string.IsNullOrWhiteSpace(name)) return Err("name is required");
                RequestChain chain;
                IReadOnlyList<ResolvedChainStep> steps;
                try
                {
                    chain = ChainRunner.Find(state, name!);
                    steps = ChainRunner.Resolve(state, chain);
                }
                catch (ChainRunException ex) { return Err(ex.Message); }
                if (services.SafeMode || dlp.ReadOnly)
                {
                    foreach (var step in steps)
                    {
                        if (step.Node.Request is not { } stepReq) continue;
                        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(SafeModePolicy.BeforeVariables(stepReq.Method)) is { } safeBlock)
                            return PolicyErr($"{step.Label}: {safeBlock}");
                        if (SavedMethodBlock(stepReq) is { } roBlock)
                            return PolicyErr($"{step.Label}: {roBlock}");
                    }
                }

                string? envName = Str(a, "env") ?? ChainRunner.PrepareCaptureEnvironment(state, chain);
                var notes = new List<string>();
                var overrides = ObjKeys(a, "vars");
                if (overrides.FirstOrDefault(kv => HeaderValues.HasLineBreak(kv)) is { } broken)
                    return Err($"the value of var '{broken[..broken.IndexOf('=')]}' contains a line break or NUL character");
                var vars = new RunVariables(() => CliWorkspace.BuildVars(state, envName, overrides));
                Func<Dictionary<string, string>>? baseline = overrides.Count == 0
                    ? null : () => CliWorkspace.BuildVars(state, envName, Array.Empty<string>());
                if (budget.DryRun)
                {
                    var plannedSteps = new JsonArray();
                    // What a step captures has a value for the steps after it only when the chain runs.
                    var captured = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var st in steps)
                    {
                        if (st.Node.Request is not { } sm) continue;
                        var (real, shown) = Preview(st.Label, st.Node, vars.Current, envName, baseline);
                        if (real.Problem is { } problem) return Err($"{st.Label}: {problem}");
                        if (real.Unresolved.Where(v => !captured.Contains(v)).ToList() is { Count: > 0 } missing)
                            return Err($"{st.Label}: {UnresolvedText(missing)}");
                        var planned = new JsonObject
                        {
                            ["label"] = st.Label,
                            ["method"] = shown.Request!.Method.Method,
                            ["url"] = MarkdownSecrets.RedactUrl(shown.Request.Url)
                        };
                        if (real.Unresolved.Count > 0)
                            planned["fromEarlierSteps"] = new JsonArray(real.Unresolved.Select(v => (JsonNode)v).ToArray());
                        plannedSteps.Add((JsonNode)planned);
                        foreach (var rule in sm.Captures) if (rule.Enabled) captured.Add(rule.Variable.Trim());
                    }
                    var dryObj = new JsonObject
                    {
                        ["dryRun"] = true,
                        ["action"] = "run_chain",
                        ["chain"] = chain.Name,
                        ["steps"] = plannedSteps,
                        ["certThumbprint"] = certThumbprint
                    };
                    return new ToolResult(dryObj.ToJsonString(), IsError: false);
                }
                notifier?.Progress(0, steps.Count, $"Starting chain '{chain.Name}'");
                var result = ChainRunner
                    .RunAsync(steps, MakeContext(notes, baseline), vars,
                        progress: new SyncProgress<ChainRunProgress>(p =>
                            notifier?.Progress(p.Number, p.Total, $"Completed {p.Outcome.Label}")), CallCt())
                    .GetAwaiter().GetResult();

                var stepArr = new JsonArray();
                foreach (var o in result.Steps)
                {
                    var step = new JsonObject
                    {
                        ["label"] = o.Label,
                        ["passed"] = o.Passed,
                        ["status"] = o.Response.Error is null ? o.Response.StatusCode : null,
                        ["error"] = o.Response.Error?.Message
                    };
                    if (o.Captures.Count > 0)
                        step["captures"] = new JsonArray(o.Captures.Select(c => (JsonNode)new JsonObject
                        {
                            ["variable"] = c.Variable, ["ok"] = c.Ok, ["error"] = c.Error
                        }).ToArray());
                    stepArr.Add((JsonNode)step);
                }
                var payload = new JsonObject
                {
                    ["chain"] = chain.Name,
                    ["passed"] = result.Steps.All(o => o.Passed) && result.SkippedLabels.Count == 0,
                    ["steps"] = stepArr,
                    ["skipped"] = new JsonArray(result.SkippedLabels.Select(s => (JsonNode)s).ToArray()),
                    ["notes"] = new JsonArray(notes.Select(n => (JsonNode)n).ToArray())
                };
                return new ToolResult(payload.ToJsonString(), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- query_response ----
        private ToolDef QueryResponseTool() => new("query_response",
            "Query a paginated slice of a previously summarized large JSON response handle returned when --summarize-above is active.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["handle"],"properties":{
                  "handle":{"type":"string","description":"Handle returned in a summarized response (e.g. resp_1)"},
                  "select":{"type":"string","description":"Optional dot/bracket path into the JSON payload (e.g. 'items' or 'data.users[0]')"},
                  "offset":{"type":"integer","description":"Zero-based slice offset (default 0)"},
                  "limit":{"type":"integer","description":"Maximum items/keys to return (1..100, default 20)"}}}
                """u8)!,
            a =>
            {
                string? handle = Str(a, "handle");
                if (string.IsNullOrWhiteSpace(handle)) return Err("handle is required");
                string? select = Str(a, "select");
                int offset = a.TryGetProperty("offset", out var offEl) && offEl.TryGetInt32(out int ov) ? ov : 0;
                int limit = a.TryGetProperty("limit", out var limEl) && limEl.TryGetInt32(out int lv) ? lv : 20;
                var (found, json) = responseCache.Query(handle!, select, offset, limit);
                return found ? new ToolResult(json, IsError: false) : Err(json);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };
    }
}
