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
    public static string Help => HelpText.For("mcp");

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? verifyAuditPath = args.Value("--verify-audit");
        if (verifyAuditPath is not null)
        {
            if (args.Positionals().Count > 0) throw new CliUsageException(Help);
            if (!File.Exists(verifyAuditPath))
                throw new CliDataException($"Audit log file not found: {verifyAuditPath}");
            var verify = McpAuditLog.VerifyFile(verifyAuditPath);
            if (verify.Valid)
            {
                stdout.WriteLine($"[ok] verified {verify.Entries} audit entry(ies) (head {verify.HeadHash})");
                return ExitCodes.Ok;
            }
            stderr.WriteLine($"[x] audit verification failed at line {verify.FailedLine}: {verify.Error}");
            return ExitCodes.Failure;
        }

        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        var allowHosts = args.Values("--allow");
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? timeoutRaw = args.Value("--timeout");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool noAutoToken = args.Flag("--no-auto-token");
        string? maxBodyRaw = args.Value("--max-body");
        string? cassettePath = args.Value("--cassette");
        string? openApiPath = args.Value("--openapi");
        string? preset = args.Value("--preset");
        bool readOnly = args.Flag("--read-only") || services.SafeMode;
        var allowPaths = args.Values("--allow-path");
        var denyPaths = args.Values("--deny-path");
        bool redactPii = args.Flag("--redact-pii");
        var redactRegexes = args.Values("--redact-regex");
        string? summarizeAboveRaw = args.Value("--summarize-above");
        string? maxCallsRaw = args.Value("--max-calls");
        string? rateLimitRaw = args.Value("--rate-limit");
        string? budgetBytesRaw = args.Value("--budget-bytes");
        bool dryRun = args.Flag("--dry-run");
        string? auditLogPath = args.Value("--audit-log");
        string? recordCassettePath = args.Value("--record-cassette");
        string? httpPortRaw = args.Value("--http");
        string? httpTokenRaw = args.Value("--http-token");
        bool selfCheck = args.Flag("--self-check");
        bool allowAny = args.Flag("--allow-any");
        string? printConfig = args.Value("--print-config");
        var overrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        // Resolve the certificate before Positionals() rejects its options (store or a file).
        var cert = CliCert.Resolve(args, store, services, stderr);
        bool localMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        if (args.Positionals().Count > 0) throw new CliUsageException(Help);

        int timeout = 100;
        if (timeoutRaw is not null && (!int.TryParse(timeoutRaw, out timeout) || timeout <= 0))
            throw new CliUsageException($"--timeout expects a positive number of seconds, got '{timeoutRaw}'.");

        long? summarizeAbove = null;
        if (summarizeAboveRaw is not null)
        {
            if (ServeCommand.ParseSize(summarizeAboveRaw) is not { } parsedSum || parsedSum <= 0)
                throw new CliUsageException($"--summarize-above expects a positive size such as 16k or 64k, got '{summarizeAboveRaw}'.");
            summarizeAbove = parsedSum;
        }

        int? maxCalls = null;
        if (maxCallsRaw is not null)
        {
            if (!int.TryParse(maxCallsRaw, out int parsedMax) || parsedMax <= 0)
                throw new CliUsageException($"--max-calls expects a positive integer, got '{maxCallsRaw}'.");
            maxCalls = parsedMax;
        }

        int? rateLimit = null;
        if (rateLimitRaw is not null)
        {
            if (!int.TryParse(rateLimitRaw, out int parsedRate) || parsedRate <= 0)
                throw new CliUsageException($"--rate-limit expects a positive integer (calls per minute), got '{rateLimitRaw}'.");
            rateLimit = parsedRate;
        }

        long? budgetBytes = null;
        if (budgetBytesRaw is not null)
        {
            if (ServeCommand.ParseSize(budgetBytesRaw) is not { } parsedBudget || parsedBudget <= 0)
                throw new CliUsageException($"--budget-bytes expects a positive size such as 512k or 2m, got '{budgetBytesRaw}'.");
            budgetBytes = parsedBudget;
        }

        int? httpPort = null;
        if (httpPortRaw is not null)
        {
            if (!int.TryParse(httpPortRaw, out int parsedPort) || parsedPort is < 0 or > 65535)
                throw new CliUsageException($"--http expects a TCP port between 0 and 65535, got '{httpPortRaw}'.");
            httpPort = parsedPort;
        }

        if (preset is not null)
        {
            if (preset.Equals("safe", StringComparison.OrdinalIgnoreCase))
            {
                readOnly = true;
                redactPii = true;
                summarizeAbove ??= 16 * 1024;
                maxCalls ??= 100;
            }
            else
            {
                throw new CliUsageException($"--preset expects 'safe', got '{preset}'.");
            }
        }

        var budgetOptions = new McpBudgetOptions
        {
            MaxCalls = maxCalls,
            RateLimitPerMinute = rateLimit,
            BudgetBytes = budgetBytes,
            DryRun = dryRun
        };

        McpDlpPolicy dlpPolicy;
        try
        {
            dlpPolicy = McpDlpPolicy.Create(new McpDlpOptions
            {
                ReadOnly = readOnly,
                AllowPaths = allowPaths,
                DenyPaths = denyPaths,
                RedactPii = redactPii,
                RedactRegexPatterns = redactRegexes,
                SummarizeAboveBytes = summarizeAbove
            });
        }
        catch (FormatException ex)
        {
            throw new CliUsageException(ex.Message);
        }

        CassetteDocument? pinnedCassette = null;
        if (cassettePath is not null)
        {
            try
            {
                if (!File.Exists(cassettePath))
                    throw new CliDataException($"Cassette file not found: {cassettePath}");
                var loaded = CassetteArchive.Load(cassettePath);
                pinnedCassette = loaded.SecretsIncluded ? CassetteArchive.RedactDocument(loaded) : loaded;
            }
            catch (CliDataException) { throw; }
            catch (Exception ex) when (ex is FormatException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not load --cassette '{cassettePath}': {ex.Message}");
            }
        }

        string? pinnedOpenApiJson = null;
        if (openApiPath is not null)
        {
            try
            {
                if (!File.Exists(openApiPath))
                    throw new CliDataException($"OpenAPI file not found: {openApiPath}");
                var fi = new FileInfo(openApiPath);
                if (fi.Length > 16L * 1024 * 1024)
                    throw new CliDataException($"--openapi file '{openApiPath}' exceeds the 16 MiB limit.");
                pinnedOpenApiJson = InputFile.ReadText(openApiPath);
                // Validate parseable OpenAPI JSON eagerly at launch
                _ = SdkSchemaModel.FromOpenApi(pinnedOpenApiJson);
            }
            catch (CliDataException) { throw; }
            catch (Exception ex) when (ex is FormatException or JsonException or IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not load --openapi '{openApiPath}': {ImportText.Reason(ex)}");
            }
        }

        long maxBody = DefaultMaxBody;
        if (maxBodyRaw is not null && (ServeCommand.ParseSize(maxBodyRaw) is not { } parsed || parsed <= 0))
            throw new CliUsageException($"--max-body expects a size such as 64k or 8m, got '{maxBodyRaw}'.");
        else if (maxBodyRaw is not null) maxBody = ServeCommand.ParseSize(maxBodyRaw)!.Value;

        foreach (var entry in allowHosts)
            if (HostAllowlist.EntryProblem(entry) is { } problem)
                throw new CliUsageException($"--allow '{entry}': {problem}");
        if (allowAny && allowHosts.Count > 0)
            throw new CliUsageException("--allow-any and --allow contradict each other: give one or the other.");
        var allow = new HostAllowlist(allowHosts);

        if (printConfig is not null)
        {
            stdout.Write(McpHostConfig.Render(printConfig, args.Original, Environment.ProcessPath, globalOptions: services.GlobalArguments));
            stderr.WriteLine($"note: merge this into {McpHostConfig.FileFor(printConfig)}; nothing was started.");
            if (httpPort is not null)
                stderr.WriteLine($"note: start the server with --http {httpPort} and export CERTAPI_MCP_TOKEN before connecting." +
                    (services.GlobalArguments.Count == 0 ? "" : $" The block does not hold {string.Join(' ', services.GlobalArguments)}: give it to the server, in front of mcp."));
            if (allow.Count == 0 && !allowAny)
                stderr.WriteLine("warning: this configuration allows any host; add --allow <host> (or --allow-any to mean it).");
            return ExitCodes.Ok;
        }

        McpAuditLog? auditLog = null;
        if (auditLogPath is not null)
        {
            try { auditLog = McpAuditLog.Open(auditLogPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                throw new CliDataException($"Could not open --audit-log '{auditLogPath}': {ex.Message}");
            }
        }

        string transportMode = httpPort is not null ? "streamable-http" : "stdio";
        var notifier = new McpNotifier();
        var built = BuildFull(cert, allow, insecure, timeout, localMachine, workspace,
            noAutoToken, services, stderr, overrides, notifier, maxBody,
            dlpPolicy, pinnedCassette, pinnedOpenApiJson, budgetOptions, auditLog, recordCassettePath,
            allowAny, transportMode);
        var server = new McpServer(
            built.Tools,
            Version(),
            built.Resources,
            notifier,
            outputTransform: dlpPolicy.HasRedaction ? dlpPolicy.RedactOutput : null,
            resourceTemplates: built.ResourceTemplates,
            prompts: built.Prompts,
            completionProvider: built.CompletionProvider);

        if (selfCheck)
            return RunSelfCheck(server, cert, allow, allowAny, dlpPolicy, budgetOptions, stdout, stderr);

        // Decided from the parsed list, so the warning cannot be skipped by a value that parses to nothing.
        stderr.WriteLine($"certapi mcp ready · transport: {transportMode} · cert: {cert?.Subject ?? "none"} · " +
            (allow.Count > 0 ? "allow: " + string.Join(", ", allow.Entries)
             : allowAny ? "allow: any host (--allow-any)"
             : "allow: ANY HOST (no --allow given; pass --allow <host>, or --allow-any to mean it)"));
        if (services.ProfileSource is { } source && services.Profile is { } profile)
            stderr.WriteLine($"certapi mcp config · {source.Path} ({source.Rule}) · " + DescribeProfile(profile));
        if (insecure) stderr.WriteLine("certapi mcp warning · server-certificate checks are OFF (--insecure)");
        if (dryRun) stderr.WriteLine("certapi mcp mode · dry-run active (no network requests will be sent)");
        if (auditLog is not null) stderr.WriteLine($"certapi mcp audit · hash-chained log at {auditLog.Path}");
        if (recordCassettePath is not null) stderr.WriteLine($"certapi mcp cassette · recording redacted exchanges to {Path.GetFullPath(recordCassettePath)}");

        if (httpPort is { } port)
        {
            string? envToken = services.Environment("CERTAPI_MCP_TOKEN");
            string token = !string.IsNullOrWhiteSpace(httpTokenRaw) ? httpTokenRaw!
                : !string.IsNullOrWhiteSpace(envToken) ? envToken!
                : McpHttpServer.GenerateToken();
            bool generated = string.IsNullOrWhiteSpace(httpTokenRaw) && string.IsNullOrWhiteSpace(envToken);
            var http = new McpHttpServer(server, port, token, stderr);
            try
            {
                Listening.On(port, http.Start, "--http <port>");
                stderr.WriteLine($"certapi mcp http listening · {http.EndpointUrl} · session {http.SessionId}");
                if (generated)
                    stderr.WriteLine($"certapi mcp http token · {token} (set CERTAPI_MCP_TOKEN to supply your own)");
                try
                {
                    Task.Delay(Timeout.Infinite, services.Cancel).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException) { }
            }
            finally
            {
                http.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            return ExitCodes.Ok;
        }

        server.Run(input, stdout, stderr, services.Cancel);
        return ExitCodes.Ok;
    }

    private static int RunSelfCheck(
        McpServer server,
        X509Certificate2? cert,
        HostAllowlist allow,
        bool allowAny,
        McpDlpPolicy dlp,
        McpBudgetOptions budget,
        TextWriter stdout,
        TextWriter stderr)
    {
        bool ok = true;
        void Check(string label, bool passed, string detail)
        {
            if (passed) stdout.WriteLine($"[ok] {label}: {detail}");
            else { ok = false; stderr.WriteLine($"[x] {label}: {detail}"); }
        }

        Check("certificate", true, cert is not null ? $"{cert.Subject} ({cert.Thumbprint})" : "none pinned");
        Check("allowlist", true, allow.Count > 0 ? string.Join(", ", allow.Entries) : (allowAny ? "any host (--allow-any)" : "unrestricted (consider --allow)"));
        Check("policy", true, $"readOnly={dlp.ReadOnly} redactPii={dlp.RedactPii} dryRun={budget.DryRun} maxCalls={budget.MaxCalls?.ToString() ?? "none"}");

        var chapters = EmbeddedWiki.ListChapters();
        Check("embedded-wiki", chapters.Count > 0, $"{chapters.Count} handbook chapter(s)");

        string? initResp = server.HandleLine("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"self-check","version":"1.0"}}}""");
        Check("rpc-initialize", initResp is not null && initResp.Contains("\"capabilities\"", StringComparison.Ordinal), initResp is not null ? "handshake ok" : "no response");

        string? toolsResp = server.HandleLine("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""");
        int toolCount = 0;
        if (toolsResp is not null && JsonNode.Parse(toolsResp)?["result"]?["tools"] is JsonArray ta) toolCount = ta.Count;
        Check("rpc-tools", toolCount >= 25, $"{toolCount} tools registered");

        string? promptsResp = server.HandleLine("""{"jsonrpc":"2.0","id":3,"method":"prompts/list"}""");
        int promptCount = 0;
        if (promptsResp is not null && JsonNode.Parse(promptsResp)?["result"]?["prompts"] is JsonArray pa) promptCount = pa.Count;
        Check("rpc-prompts", promptCount >= 6, $"{promptCount} prompt runbooks registered");

        string? tmplResp = server.HandleLine("""{"jsonrpc":"2.0","id":4,"method":"resources/templates/list"}""");
        int tmplCount = 0;
        if (tmplResp is not null && JsonNode.Parse(tmplResp)?["result"]?["resourceTemplates"] is JsonArray rt) tmplCount = rt.Count;
        Check("rpc-resource-templates", tmplCount >= 3, $"{tmplCount} URI templates registered");

        string? policyResp = server.HandleLine("""{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"certapi://session/policy"}}""");
        Check("rpc-session-policy", policyResp is not null && policyResp.Contains("certapi://session/policy", StringComparison.Ordinal), "readable");

        string? searchResp = server.HandleLine("""{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"wiki_search","arguments":{"query":"doctor","limit":3}}}""");
        Check("rpc-wiki-search", searchResp is not null && searchResp.Contains("\"isError\":false", StringComparison.Ordinal), "offline search ok");

        return ok ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>The settings a configuration profile changes for this server, named so the
    /// operator can see them in the host's log.</summary>
    internal static string DescribeProfile(ConfigProfile p)
    {
        var parts = new List<string>();
        if (p.Insecure == true) parts.Add("insecure");
        if (p.Proxy is not null) parts.Add("proxy " + MarkdownSecrets.RedactProxy(p.Proxy));
        if (p.NoProxy == true) parts.Add("no proxy");
        if (p.CaFiles.Count > 0) parts.Add($"{p.CaFiles.Count} extra root certificate file(s)");
        if (p.Cert is not null || p.CertFile is not null) parts.Add("certificate");
        if (p.Store is not null) parts.Add("store " + p.Store);
        if (p.Revocation is not null) parts.Add("revocation " + p.Revocation);
        if (p.Timeout is not null) parts.Add("timeout");
        return parts.Count == 0 ? "no settings that affect mcp" : string.Join(", ", parts);
    }

    private static string Version()
    {
        var v = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        int plus = v.IndexOf('+');
        return plus > 0 ? v[..plus] : v;
    }

    /// <summary>The original test seam: tools only, default transport.</summary>
    internal static IReadOnlyList<ToolDef> BuildTools(
        X509Certificate2? cert, HostAllowlist allow, bool insecure, int timeout,
        bool includeLocalMachine, string? workspace, bool noAutoToken, CliServices services,
        TextWriter? stderr = null) =>
        Build(cert, allow, insecure, timeout, includeLocalMachine, workspace, noAutoToken,
              services, stderr, new TransportOverrides(), null).Tools;

    /// <summary>The body a tool result carries at most, unless --max-body says otherwise: enough
    /// for any API answer, small enough that one large download cannot exhaust memory or an
    /// agent's context.</summary>
    internal const long DefaultMaxBody = 1024 * 1024;

    internal sealed record BuiltMcpServer(
        IReadOnlyList<ToolDef> Tools,
        IReadOnlyList<ResourceDef> Resources,
        IReadOnlyList<ResourceTemplateDef> ResourceTemplates,
        IReadOnlyList<PromptDef> Prompts,
        McpCompletionProvider CompletionProvider,
        McpSessionTracker Tracker);

    internal static (IReadOnlyList<ToolDef> Tools, IReadOnlyList<ResourceDef> Resources) Build(
        X509Certificate2? cert, HostAllowlist allow, bool insecure, int timeout,
        bool includeLocalMachine, string? workspace, bool noAutoToken, CliServices services,
        TextWriter? stderr, TransportOverrides overrides,
        McpNotifier? notifier, long maxBody = DefaultMaxBody,
        McpDlpPolicy? dlpPolicy = null, CassetteDocument? pinnedCassette = null, string? pinnedOpenApiJson = null)
    {
        var full = BuildFull(cert, allow, insecure, timeout, includeLocalMachine, workspace, noAutoToken,
            services, stderr, overrides, notifier, maxBody, dlpPolicy, pinnedCassette, pinnedOpenApiJson);
        return (full.Tools, full.Resources);
    }

    internal static BuiltMcpServer BuildFull(
        X509Certificate2? cert, HostAllowlist allow, bool insecure, int timeout,
        bool includeLocalMachine, string? workspace, bool noAutoToken, CliServices services,
        TextWriter? stderr, TransportOverrides overrides,
        McpNotifier? notifier, long maxBody = DefaultMaxBody,
        McpDlpPolicy? dlpPolicy = null, CassetteDocument? pinnedCassette = null, string? pinnedOpenApiJson = null,
        McpBudgetOptions? budgetOptions = null, McpAuditLog? auditLog = null, string? recordCassettePath = null,
        bool allowAny = false, string transportMode = "stdio", Func<DateTimeOffset>? utcNow = null)
    {
        // The session's one workspace view, read once at launch: definitions, trust pins, and the
        // home for everything the session captures — tokens, cookies, {{variables}} — which is
        // what lets a login by one tool call serve the calls after it. Never written back to disk.
        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        return new Session(cert, allow, insecure, timeout, includeLocalMachine, noAutoToken, services,
            stderr, overrides, notifier, maxBody, dlpPolicy, pinnedCassette, pinnedOpenApiJson,
            budgetOptions, auditLog, recordCassettePath, allowAny, transportMode, utcNow, state).Build();
    }

    /// <summary>The saved-request outcome as the tool's payload: the same envelope send_request
    /// returns, plus what `certapi run` would have reported — pass/fail, each assertion, each
    /// capture.</summary>
    private static ToolResult OutcomeResult(RequestOutcome outcome, string answer)
    {
        var envelope = JsonNode.Parse(answer)!.AsObject();
        envelope["passed"] = outcome.Passed;
        if (outcome.Request.Assertions.Any(x => x.Enabled))
        {
            var results = outcome.Assertions ?? AssertionEvaluator.Evaluate(outcome.Request.Assertions, outcome.Response);
            envelope["assertions"] = new JsonArray(results.Select(r => (JsonNode)new JsonObject
            {
                ["description"] = r.Description, ["passed"] = r.Passed, ["actual"] = r.Actual
            }).ToArray());
        }
        if (outcome.Captures.Count > 0)
            envelope["captures"] = new JsonArray(outcome.Captures.Select(c => (JsonNode)new JsonObject
            {
                ["variable"] = c.Variable, ["ok"] = c.Ok, ["error"] = c.Error
            }).ToArray());
        return new ToolResult(envelope.ToJsonString(), IsError: outcome.Response.Error is not null);
    }

    private static bool IsSecretQueryName(string key) =>
        SecretHeaders.IsSecret(key) || MarkdownSecrets.IsSecretField(key);

    private static string StripSecretQueryParams(string urlTemplate)
    {
        int q = urlTemplate.IndexOf('?');
        if (q < 0) return urlTemplate;
        int hash = urlTemplate.IndexOf('#', q);
        string prefix = urlTemplate[..q];
        string query = hash >= 0 ? urlTemplate[(q + 1)..hash] : urlTemplate[(q + 1)..];
        string frag = hash >= 0 ? urlTemplate[hash..] : "";
        var kept = new List<string>();
        foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            string rawKey = eq >= 0 ? part[..eq] : part;
            string decodedKey;
            try { decodedKey = Uri.UnescapeDataString(rawKey); } catch { decodedKey = rawKey; }
            if (!IsSecretQueryName(decodedKey))
                kept.Add(part);
        }
        return kept.Count > 0 ? prefix + "?" + string.Join('&', kept) + frag : prefix + frag;
    }

    private static string? ResolveBaselineUrl(DriftOperation op, IReadOnlyDictionary<string, string> vars)
    {
        string url = VariableResolver.Resolve(op.UrlTemplate ?? "", vars, null).Result;
        if (Uri.TryCreate(url, UriKind.Absolute, out var abs) && abs.Scheme is "http" or "https")
            return abs.AbsoluteUri;
        if (!string.IsNullOrWhiteSpace(op.BaseUrlTemplate))
        {
            string b = VariableResolver.Resolve(op.BaseUrlTemplate, vars, null).Result;
            if (Uri.TryCreate(b, UriKind.Absolute, out var bAbs) && bAbs.Scheme is "http" or "https")
                return bAbs.AbsoluteUri;
        }
        return null;
    }

    /// <summary>"{{token}}" names a variable; it is not itself a secret.</summary>
    private static bool IsOnlyVariable(string value)
    {
        string v = value.Trim();
        if (v.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) v = v[7..].Trim();
        return v.StartsWith("{{", StringComparison.Ordinal) && v.EndsWith("}}", StringComparison.Ordinal) &&
               v.IndexOf("}}", StringComparison.Ordinal) == v.Length - 2;
    }

    private static List<(string Path, CollectionNode Node)> SavedLeaves(AppState state)
    {
        try { return CliWorkspace.ResolveTargets(state, null, all: true); }
        catch (CliDataException) { return new(); }   // empty collections
    }

    /// <summary>The workspace's read-only surfaces, addressable as MCP resources. Secrets never
    /// appear: a request's auth secret reads as a redaction marker, and a secret variable's value
    /// is withheld — the same stance `certapi export workspace` takes by default.</summary>
    internal static IReadOnlyList<ResourceDef> BuildResources(AppState state)
    {
        var resources = new List<ResourceDef>();

        foreach (var (path, node) in SavedLeaves(state))
        {
            var m = node.Request!;
            string uri = "certapi://requests/" + string.Join("/", path.Split('/').Select(Uri.EscapeDataString));
            resources.Add(new ResourceDef(uri, path, $"Saved request: {m.Method} {MarkdownSecrets.RedactUrl(m.EffectiveUrl())}",
                "application/json", () =>
                {
                    var request = new JsonObject
                    {
                        ["path"] = path,
                        ["method"] = m.Method,
                        // A credential typed into a header, a query (?api_key=) or a body field is
                        // withheld like the auth secret: the agent reading this is the transcript.
                        ["url"] = MarkdownSecrets.RedactUrl(m.EffectiveUrl()),
                        ["headers"] = new JsonArray(m.Headers
                            .Select(h => (JsonNode)new JsonObject
                            {
                                ["name"] = h.Name,
                                ["value"] = SecretHeaders.IsSecret(h.Name) && !string.IsNullOrEmpty(h.Value) && !IsOnlyVariable(h.Value) ? "(redacted)" : h.Value,
                                ["enabled"] = h.Enabled
                            }).ToArray()),
                        ["contentType"] = m.ContentType,
                        ["body"] = m.Body is null ? null : MarkdownSecrets.RedactBody(m.Body, m.ContentType),
                        ["authType"] = m.AuthType,
                        ["authSecret"] = string.IsNullOrEmpty(m.AuthSecret) ? null : "(redacted)",
                        ["timeoutSeconds"] = m.TimeoutSeconds,
                        ["assertions"] = new JsonArray(m.Assertions
                            .Select(x => JsonNode.Parse(ReportWriter.Write(x, ReportJson.Assertion))!).ToArray()),
                        ["captures"] = new JsonArray(m.Captures
                            .Select(x => JsonNode.Parse(ReportWriter.Write(x, ReportJson.Capture))!).ToArray())
                    };
                    return request.ToJsonString();
                }));
        }

        foreach (var env in state.Environments)
        {
            string name = env.Name;
            string uri = "certapi://environments/" + Uri.EscapeDataString(name);
            resources.Add(new ResourceDef(uri, $"environment: {name}",
                $"Environment '{name}' — variable names; secret values withheld",
                "application/json", () =>
                {
                    var payload = new JsonObject
                    {
                        ["name"] = name,
                        ["active"] = env.Id == state.ActiveEnvironmentId,
                        ["variables"] = new JsonArray(env.Variables.Select(v => (JsonNode)new JsonObject
                        {
                            ["name"] = v.Key,
                            ["secret"] = v.Secret,
                            ["value"] = v.Secret ? "(secret — value withheld)" : v.Value
                        }).ToArray())
                    };
                    return payload.ToJsonString();
                }));
        }

        if (state.Chains.Count > 0)
            resources.Add(new ResourceDef("certapi://chains", "chains",
                "The workspace's saved chains, runnable with run_chain",
                "application/json", () =>
                {
                    var payload = new JsonObject
                    {
                        ["chains"] = new JsonArray(state.Chains.Select(c => (JsonNode)new JsonObject
                        {
                            ["name"] = c.Name,
                            ["environment"] = c.EnvironmentName,
                            ["steps"] = c.Steps.Count
                        }).ToArray())
                    };
                    return payload.ToJsonString();
                }));

        // Two saved requests, or two environments, can have the same path. An address names one
        // resource, so the first keeps it, as it does when a path is run.
        return resources.DistinctBy(r => r.Uri).ToList();
    }

    private static IReadOnlyList<ResourceTemplateDef> BuildResourceTemplates(AppState state, IReadOnlyList<ResourceDef> staticResources)
    {
        var byUri = staticResources.ToDictionary(r => r.Uri, StringComparer.Ordinal);
        return
        [
            new ResourceTemplateDef(
                "certapi://wiki/{slug}",
                "handbook chapter",
                "Read any embedded certapi handbook chapter in Markdown completely offline (see certapi://wiki/index for slugs)",
                "text/markdown",
                uri =>
                {
                    const string prefix = "certapi://wiki/";
                    if (!uri.StartsWith(prefix, StringComparison.Ordinal)) return (false, null);
                    string rawSlug = Uri.UnescapeDataString(uri[prefix.Length..]);
                    return EmbeddedWiki.TryGetChapter(rawSlug, out _, out string md) ? (true, md) : (false, null);
                }),
            new ResourceTemplateDef(
                "certapi://requests/{path}",
                "saved request",
                "Read a saved workspace request definition by Collection/Folder/Request path (secrets redacted)",
                "application/json",
                uri =>
                {
                    const string prefix = "certapi://requests/";
                    if (!uri.StartsWith(prefix, StringComparison.Ordinal)) return (false, null);
                    if (byUri.TryGetValue(uri, out var direct)) return (true, direct.Read());
                    string unescaped = Uri.UnescapeDataString(uri[prefix.Length..]);
                    string canonical = prefix + string.Join("/", unescaped.Split('/').Select(Uri.EscapeDataString));
                    return byUri.TryGetValue(canonical, out var hit) ? (true, hit.Read()) : (false, null);
                }),
            new ResourceTemplateDef(
                "certapi://environments/{name}",
                "workspace environment",
                "Read a workspace environment's variable names and non-secret values",
                "application/json",
                uri =>
                {
                    const string prefix = "certapi://environments/";
                    if (!uri.StartsWith(prefix, StringComparison.Ordinal)) return (false, null);
                    if (byUri.TryGetValue(uri, out var direct)) return (true, direct.Read());
                    string name = Uri.UnescapeDataString(uri[prefix.Length..]);
                    string canonical = prefix + Uri.EscapeDataString(name);
                    return byUri.TryGetValue(canonical, out var hit) ? (true, hit.Read()) : (false, null);
                })
        ];
    }

    private static IReadOnlyList<PromptDef> BuildPrompts() =>
    [
        new PromptDef(
            "triage_mtls_failure",
            "Step-by-step mutual-TLS failure triage runbook using doctor, list_certificates, and offline handbook guides.",
            [
                new PromptArg("url", "Failing https:// endpoint URL", Required: true),
                new PromptArg("cert", "Optional expected client certificate subject or thumbprint", Required: false)
            ],
            args =>
            {
                string url = args["url"];
                string certHint = args.TryGetValue("cert", out var c) && !string.IsNullOrWhiteSpace(c)
                    ? $" Expected client certificate: {c}."
                    : "";
                return
                [
                    new PromptMessage("user",
                        $"Triage the mutual-TLS connection failure for {url}.{certHint} " +
                        "Follow this exact sequence: " +
                        "1) Read resource certapi://session/policy to verify your pinned certificate and host allowlist. " +
                        "2) Run tool doctor on the URL and inspect the failing stage (proxy, DNS, TCP, TLS, server-accepted client CAs, HTTP). " +
                        "3) Call list_certificates and compare issuer DNs against the server's acceptable CA list. " +
                        "4) If needed, consult certapi://wiki/23-Troubleshooting or wiki_search for exact remediations. " +
                        "Summarize root cause, failing stage, and the minimal fix without exposing private keys or secrets.")
                ];
            }),
        new PromptDef(
            "security_audit_endpoint",
            "Run a TLS, mTLS, security-header, and CORS posture audit on an allowlisted endpoint.",
            [
                new PromptArg("url", "Target https:// endpoint URL to audit", Required: true)
            ],
            args =>
            [
                new PromptMessage("user",
                    $"Run a defensive security posture audit on {args["url"]}. " +
                    "1) Read certapi://session/policy to check whether read-only / safe mode is active. " +
                    "2) Run security_audit on the URL, plus doctor to verify TLS protocol, cipher, and server chain expiry. " +
                    "3) Run cors_check with audit=true if browser clients access this endpoint. " +
                    "4) Present findings ordered by severity (critical -> info) with concrete remediation steps.")
            ]),
        new PromptDef(
            "compare_staging_vs_prod",
            "Compare two environments for status, schema, header, TLS, and latency contract drift.",
            [
                new PromptArg("envA", "Left environment name or base URL (e.g. Staging)", Required: true),
                new PromptArg("envB", "Right environment name or base URL (e.g. Production)", Required: true),
                new PromptArg("filter", "Optional path or endpoint subset to focus on", Required: false)
            ],
            args =>
            {
                string filterNote = args.TryGetValue("filter", out var f) && !string.IsNullOrWhiteSpace(f)
                    ? $" Focus on endpoints matching '{f}'."
                    : "";
                return
                [
                    new PromptMessage("user",
                        $"Compare environment '{args["envA"]}' against '{args["envB"]}' for API contract drift.{filterNote} " +
                        "1) Call list_environments and list_saved (or pass explicit URLs if provided). " +
                        "2) Run diff_env in safe read-only mode (includeMutations=false). " +
                        "3) Highlight breaking schema changes, status mismatches, missing security headers, and p95 latency regressions.")
                ];
            }),
        new PromptDef(
            "inspect_expiring_certs",
            "Audit local Windows certificate store and optional endpoints for upcoming certificate renewals.",
            [
                new PromptArg("warnDays", "Warning threshold in days (default 30)", Required: false)
            ],
            args =>
            {
                string days = args.TryGetValue("warnDays", out var d) && !string.IsNullOrWhiteSpace(d) ? d : "30";
                return
                [
                    new PromptMessage("user",
                        $"Audit certificate expiry posture with a {days}-day warning window. " +
                        "1) Read certapi://certs/health or call cert_health with warnDays=" + days + ". " +
                        "2) Call inspect_cert on any certificate flagged warning, critical, or expired to check SANs, EKUs, and hardware/CNG provider. " +
                        "3) Produce a prioritized renewal checklist sorted by days remaining.")
                ];
            }),
        new PromptDef(
            "debug_auth_token",
            "Decode and inspect a JWT, SAML 2.0 assertion, X.509/ASN.1 blob, SPNEGO/NTLM token, or OIDC document offline.",
            [
                new PromptArg("tokenOrOrigin", "Raw token/PEM/XML string or a workspace origin with a captured token", Required: true)
            ],
            args =>
            [
                new PromptMessage("user",
                    $"Inspect the authentication artifact offline: {args["tokenOrOrigin"]}. " +
                    "Use inspect_auth (or inspect_token if this is a workspace origin). " +
                    "Report token type, issuer, audience, subject, scopes/roles, notBefore/expiry skew, and any structural anomalies without echoing raw secrets.")
            ]),
        new PromptDef(
            "generate_typed_client",
            "Generate a typed mTLS client SDK from the pinned OpenAPI spec or cassette.",
            [
                new PromptArg("language", "Target language: csharp, typescript, or python", Required: true)
            ],
            args =>
            [
                new PromptMessage("user",
                    $"Generate a typed mTLS client SDK in '{args["language"]}'. " +
                    "1) Read certapi://session/policy to check whether pinned_openapi or pinned_cassette is available. " +
                    "2) Call export_sdk with language='" + args["language"] + "' and the available pinned source. " +
                    "3) Summarize the generated client classes, operations, and how the caller passes a Windows-store or file certificate.")
            ])
    ];

    private static McpCompletionProvider BuildCompletionProvider(AppState state, CliServices services, bool includeLocalMachine)
    {
        return (refType, refTarget, argName, currentValue) =>
        {
            IEnumerable<string> candidates;
            if (refType == "ref/resource" && refTarget.StartsWith("certapi://wiki/", StringComparison.Ordinal) && argName == "slug")
                candidates = EmbeddedWiki.ListChapters().Select(c => c.Slug);
            else if (refType == "ref/resource" && refTarget.StartsWith("certapi://requests/", StringComparison.Ordinal) && argName == "path")
                candidates = SavedLeaves(state).Select(l => l.Path);
            else if ((refType == "ref/resource" && refTarget.StartsWith("certapi://environments/", StringComparison.Ordinal) && argName == "name") ||
                     (refType == "ref/prompt" && refTarget == "compare_staging_vs_prod" && argName is "envA" or "envB"))
                candidates = state.Environments.Select(e => e.Name);
            else if (refType == "ref/prompt" && refTarget == "generate_typed_client" && argName == "language")
                candidates = ["csharp", "typescript", "python"];
            else if (refType == "ref/prompt" && refTarget == "triage_mtls_failure" && argName == "cert")
                candidates = services.ListCertificates(includeLocalMachine).Select(c => c.Subject);
            else if (refType == "ref/prompt" && refTarget == "inspect_expiring_certs" && argName == "warnDays")
                candidates = ["7", "14", "30", "60", "90"];
            else
                candidates = Array.Empty<string>();

            string prefix = currentValue ?? "";
            return candidates
                .Where(c => prefix.Length == 0 || c.Contains(prefix, StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(c => c.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? 0 : 1)
                .ThenBy(c => c, StringComparer.OrdinalIgnoreCase)
                .ToList();
        };
    }

    private static string UnresolvedText(IEnumerable<string> names) =>
        "unresolved variables: " + string.Join(", ", names.Select(n => "{{" + n + "}}"));

    private static ToolResult DryRunResult(
        string action, string method, string url,
        IEnumerable<KeyValuePair<string, string>>? headers, string? body, X509Certificate2? cert, int formParts = 0)
    {
        string safeUrl = MarkdownSecrets.RedactUrl(url);
        var hdrObj = new JsonObject();
        var curl = new StringBuilder();
        curl.Append("certapi send ").Append(safeUrl);
        if (!method.Equals("GET", StringComparison.OrdinalIgnoreCase) && !method.Equals("WEBSOCKET", StringComparison.OrdinalIgnoreCase))
            curl.Append(" -X ").Append(method);
        if (headers is not null)
        {
            foreach (var h in headers)
            {
                string val = SecretHeaders.IsSecret(h.Key) && !string.IsNullOrEmpty(h.Value) ? "(redacted)" : h.Value;
                hdrObj[h.Key] = val;
                curl.Append(" -H \"").Append(h.Key).Append(": ").Append(val.Replace("\"", "\\\"", StringComparison.Ordinal)).Append('"');
            }
        }
        if (cert is not null)
            curl.Append(" --cert ").Append(cert.Thumbprint);

        var payload = new JsonObject
        {
            ["dryRun"] = true,
            ["action"] = action,
            ["wouldSend"] = new JsonObject
            {
                ["method"] = method,
                ["url"] = safeUrl,
                ["headers"] = hdrObj,
                ["hasBody"] = formParts > 0 || !string.IsNullOrEmpty(body),
                ["bodyBytes"] = string.IsNullOrEmpty(body) ? 0 : Encoding.UTF8.GetByteCount(body),
                ["certSubject"] = cert?.Subject,
                ["certThumbprint"] = cert?.Thumbprint,
                ["cliPreview"] = curl.ToString()
            }
        };
        if (formParts > 0)
        {
            // A form's size depends on the files in it, which a preview does not read.
            var wouldSend = payload["wouldSend"]!.AsObject();
            wouldSend.Remove("bodyBytes");
            wouldSend["formParts"] = formParts;
        }
        return new ToolResult(payload.ToJsonString(), IsError: false);
    }

    private sealed class CallTelemetry
    {
        public bool Redacted;
        public string? PolicyBlock;
    }

    private static void TryRecordCassette(
        string path, IEnumerable<(ApiRequest Request, ApiResponse Response)> exchanges, McpDlpPolicy dlp, long maxBody, McpSessionTracker tracker, TextWriter? stderr)
    {
        try
        {
            var entries = new List<CassetteEntry>();
            foreach (var (request, response) in exchanges)
            {
                var kept = dlp.HasRedaction ? dlp.RedactBody(response, maxBody, out _) : response;
                if (kept is null) stderr?.WriteLine($"certapi mcp note: the body of an answer is not text certapi can read, or it unpacks to more than --max-body, so the cassette is without it");
                var entry = CassetteArchive.FromExchange(0, request, kept ?? response with { Body = [] }, includeSecrets: false);
                if (dlp.HasRedaction)
                {
                    entry.Url = dlp.RedactOutput(entry.Url);
                    if (entry.RequestBody is not null && entry.RequestBodyEncoding is null)
                        entry.RequestBody = dlp.RedactOutput(entry.RequestBody);
                    if (entry.ResponseBody is not null && entry.ResponseBodyEncoding is null)
                        entry.ResponseBody = dlp.RedactOutput(entry.ResponseBody);
                    for (int i = 0; i < entry.RequestHeaders.Count; i++)
                        entry.RequestHeaders[i] = entry.RequestHeaders[i] with { Value = dlp.RedactOutput(entry.RequestHeaders[i].Value) };
                    for (int i = 0; i < entry.ResponseHeaders.Count; i++)
                        entry.ResponseHeaders[i] = entry.ResponseHeaders[i] with { Value = dlp.RedactOutput(entry.ResponseHeaders[i].Value) };
                }
                entries.Add(entry);
            }
            if (entries.Count == 0) return;
            var leftOut = CassetteArchive.AppendEntries(path, entries, includeSecrets: false, toolVersion: Version());
            for (int i = leftOut.Count; i < entries.Count; i++) tracker.RecordCassetteEntry();
            if (leftOut.Count > 0)
                stderr?.WriteLine($"certapi mcp warning · {leftOut.Count} exchange(s) not recorded: the cassette is full");
            if (CassetteArchive.UnreadBodiesNote(entries) is { } unread) stderr?.WriteLine($"certapi mcp {unread}");
        }
        catch (Exception ex)
        {
            stderr?.WriteLine($"certapi mcp warning · failed to record cassette entry: {ex.Message}");
        }
    }

    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }

    private static ToolResult Err(string message) =>
        new(CliJson.Error(message), true);

    private static string? Str(JsonElement a, string name) =>
        a.ValueKind == JsonValueKind.Object && a.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    private static List<KeyValuePair<string, string>> ObjPairs(JsonElement a, string name)
    {
        var list = new List<KeyValuePair<string, string>>();
        if (a.ValueKind == JsonValueKind.Object && a.TryGetProperty(name, out var o) && o.ValueKind == JsonValueKind.Object)
            foreach (var p in o.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.String) list.Add(new(p.Name, p.Value.GetString()!));
        return list;
    }

    private static List<string> ObjKeys(JsonElement a, string name)
    {
        var list = new List<string>();
        if (a.ValueKind == JsonValueKind.Object && a.TryGetProperty(name, out var o) && o.ValueKind == JsonValueKind.Object)
            foreach (var p in o.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.String) list.Add($"{p.Name}={p.Value.GetString()}");
        return list;
    }
}
