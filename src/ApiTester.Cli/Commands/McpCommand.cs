using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using ApiTester.Grpc;

namespace ApiTester.Cli.Commands;

public static class McpCommand
{
    public const string Help = """
        Usage: certapi mcp [options]

        Runs a Model Context Protocol server on stdio (or loopback Streamable HTTP with --http) so
        an AI agent can make mutual-TLS calls with a pinned Windows-store client certificate.
        Tools: send_request, run_saved, run_chain, list_saved, list_environments, list_certificates,
        grpc_list, grpc_call, ws_exchange, sse_read, cors_check, self_test, doctor, inspect_cert,
        inspect_token, diff_known_good, inspect_auth, cert_health, diff_env, graphql_introspect,
        graphql_query, export_sdk, cassette_inspect, query_response, security_audit, wiki_search,
        session_summary. Built-in prompt runbooks (prompts/list), URI resource templates
        (resources/templates/list), completions (completion/complete), progress notifications,
        offline handbook resources (certapi://wiki/*), live sandbox resources (certapi://session/*,
        certapi://certs/health), and saved requests, environments, and chains are published as
        read-only MCP resources.
        Configure your MCP host to launch this command.

          --cert <thumb|subject>  Certificate the tools use (pinned; the agent can't change it). A saved
                                  request that names its own certificate presents that one instead
          --store <location>      CurrentUser (default); LocalMachine searches both stores
          --cert-file <path>      Pin a certificate from a file (.pfx/.p12 or .pem/.crt) instead
          -E <file[:password]>    curl's spelling of --cert-file (and --cert-password)
          --cert-password <pw>    Password for a .pfx/.p12 certificate file
          --key-file <path>       Private-key file for a PEM certificate whose key is separate
          --cert-issuer <substr>  Narrow --cert to certificates issued by a matching CA (or use alone)
          --cert-serial <hex>     Pick the certificate with this serial number (or use alone)
          --cert-pin <pin>        Smart-card / HSM PIN for the key, supplied ahead of time so a
                                  headless job is not stopped by the prompt. Prefer CERTAPI_CERT_PIN,
                                  which keeps it out of the shell history. Windows (CNG) only
          --allow <host>          Allowed upstream host (repeatable); a URL must match or be a
                                  subdomain of one. A bare host name or IP address only: an empty
                                  value, a scheme, port, path, wildcard or comma is refused. Omit
                                  to allow any host (the start-up line says so; set it for anything
                                  but local experiments). Enforced per request — a chain step whose
                                  URL comes from an earlier capture is still checked.
          --allow-any             Allow every host, on purpose: the start-up warning becomes a note.
                                  Cannot be combined with --allow
          --read-only             Enforce read-only mode across all MCP tools: permits GET/HEAD/OPTIONS
                                  and read-only GraphQL queries; blocks mutating HTTP, GraphQL mutations,
                                  grpc_call, ws_exchange outbound writes, mutating cors_check, and
                                  diff_env mutations (also enabled automatically under --safe-mode)
          --allow-path <glob>     Allow only canonical URL paths matching this glob (repeatable; e.g. /v1/**)
          --deny-path <glob>      Deny canonical URL paths matching this glob (repeatable; deny wins;
                                  e.g. /admin/**). Encoded slashes (%2f/%5c) and '..' segments are rejected
          --redact-pii            Apply pre-LLM DLP redaction across all MCP tool outputs and resources
                                  (Authorization, Cookie, Set-Cookie, JWTs, SSNs, Luhn-valid cards, emails)
          --redact-regex <regex>  Additional pre-LLM redaction regex compiled with NonBacktracking
                                  (repeatable; validated at startup — lookarounds/backrefs exit 2)
          --summarize-above <sz>  Distill valid non-truncated JSON bodies larger than this size (e.g. 16k)
                                  into a bounded per-session LRU handle queryable via query_response
          --preset <name>         Apply a named guardrail preset: safe (--read-only --redact-pii
                                  --summarize-above 16k --max-calls 100)
          --max-calls <n>         Hard cap on tool calls for this session (circuit breaker; session_summary exempt)
          --rate-limit <n>        Maximum tool calls allowed per sliding 60-second window
          --budget-bytes <size>   Cumulative tool response byte budget for this session (e.g. 512k, 2m)
          --dry-run               Evaluate host, path, read-only, cert, and variable policies and return
                                  a redacted request preview without opening a network socket
          --audit-log <file>      Operator-pinned append-only SHA-256 hash-chained JSONL audit log
                                  (arguments are SHA-256 hashed; raw secrets are never written)
          --verify-audit <file>   Verify an audit JSONL file offline and exit (0 intact, 1 tampered, 3 unreadable)
          --record-cassette <f>   Operator-pinned .certsnap replay cassette capturing redacted HTTP exchanges
          --http <port>           Serve loopback-only Streamable HTTP (http://127.0.0.1:<port>/mcp) instead
                                  of stdio; requires no admin rights; blocks non-loopback Host/Origin
          --http-token <tok>      Bearer token for --http (prefer CERTAPI_MCP_TOKEN env var; auto-generated
                                  when omitted; refused by --print-config)
          --self-check            Verify pinned cert, allowlist, DLP policy, embedded handbook, and run an
                                  in-memory JSON-RPC round-trip, then exit (0 ok, 1 failed)
          --cassette <file>       Pin a .certsnap cassette at launch for cassette_inspect / export_sdk
                                  (agents cannot pass arbitrary host file paths)
          --openapi <file>        Pin an OpenAPI JSON spec at launch for export_sdk (max 16 MiB)
          --insecure              Ignore upstream server-certificate errors (internal CAs)
          --timeout <seconds>     send_request and gRPC call deadline (default 100; a saved
                                  request keeps its own saved timeout)
          --workspace <file>      Load saved requests / environments / chains from a workspace
                                  file. The workspace is read once at launch; captures and tokens
                                  live in memory for the session and are never written back.
          --no-auto-token         Don't capture/reuse bearer tokens across the session's calls, and
                                  don't attach the workspace's stored tokens or browser cookies
          --max-body <size>       Most of a response body a tool returns (default 1m; e.g. 64k,
                                  8m). The rest is not read; the result says "truncated": true
          --protoset <file>       Compiled descriptor set for grpc_list/grpc_call against a
                                  server without reflection (produce it with protoc's
                                  descriptor_set_out and include_imports options). Pinned at
                                  launch; the agent cannot name files.
          --print-config <host>   Print the configuration block that launches this server (or connects to
                                  --http) with the other options given, for claude, vscode, cursor,
                                  windsurf, zed, antigravity, or codex (TOML), and exit. Nothing is
                                  started. Secrets (--cert-password, --cert-pin, --proxy-user,
                                  --http-token) are refused: use their environment variables

        The transport options apply to every call the tools make, with the same rules as `send`.
        """ + "\n\n" + TransportFlags.Help + "\n\n" + """
        Redirects are never followed (the redirect options above are accepted and change nothing): a 3xx comes back as itself, so every hop an agent takes is
        an explicit call checked against the allowlist. A host pinned with `certapi trust add`
        is reachable without --insecure, exactly as it is for send/run.

        Tokens returned by one tool call (e.g. a login via send_request) are captured in
        memory for this session and attached to later calls to the same host. Values captured
        by run_saved / run_chain resolve {{variables}} in later calls the same way. The vars
        argument of run_saved / run_chain fills values into a saved request but cannot change
        its scheme, host or port. Response bodies and headers go to the agent as received.

        Configuration: a certapi.config.json found by walking up from the working directory is
        NOT read by mcp — an MCP host chooses that directory. Use --config, CERTAPI_CONFIG or the
        per-user file; the start-up line names the file in use.

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi mcp --cert "CN=Agent Client" --allow api.example.com
          certapi mcp --cert "CN=Agent Client" --allow api.example.com --print-config claude
          certapi mcp --cert 4A8823… --allow api.example.com --allow auth.example.com --insecure
          certapi mcp --cert "CN=Agent Client" --allow api.example.com --workspace .\suite.json
          certapi mcp --cert "CN=Agent Client" --allow grpc.internal --protoset .\contracts.protoset

        Speaks JSON-RPC 2.0 over stdin/stdout: protocol revisions 2024-11-05 through 2025-11-25
        after an initialize handshake, and 2026-07-28 per request (server/discover). Diagnostics
        go to stderr. Stop with Ctrl+C or by closing stdin. Exit 0 clean shutdown, 2 usage, 3 data
        error.
        """;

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
        string? workspace = args.Value("--workspace");
        bool noAutoToken = args.Flag("--no-auto-token");
        string? maxBodyRaw = args.Value("--max-body");
        string? protosetPath = args.Value("--protoset");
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

        GrpcDescriptorSet? protoset = null;
        if (protosetPath is not null)
        {
            try { protoset = GrpcDescriptorSet.Load(protosetPath); }
            catch (GrpcDescriptorSetException ex) { throw new CliDataException(ex.Message); }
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
                pinnedOpenApiJson = File.ReadAllText(openApiPath);
                // Validate parseable OpenAPI JSON eagerly at launch
                _ = SdkSchemaModel.FromOpenApi(pinnedOpenApiJson);
            }
            catch (CliDataException) { throw; }
            catch (Exception ex) when (ex is FormatException or JsonException or IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not load --openapi '{openApiPath}': {ex.Message}");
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
            stdout.Write(McpHostConfig.Render(printConfig, args.Original, Environment.ProcessPath));
            stderr.WriteLine($"note: merge this into {McpHostConfig.FileFor(printConfig)}; nothing was started.");
            if (httpPort is not null)
                stderr.WriteLine($"note: start the server with --http {httpPort} and export CERTAPI_MCP_TOKEN before connecting.");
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
            noAutoToken, services, stderr, overrides, protoset, notifier, maxBody,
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
                http.Start();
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
        Check("rpc-tools", toolCount >= 27, $"{toolCount} tools registered");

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
        if (p.Proxy is not null) parts.Add("proxy " + p.Proxy);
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

    /// <summary>The original test seam: tools only, default transport, no protoset.</summary>
    internal static IReadOnlyList<ToolDef> BuildTools(
        X509Certificate2? cert, HostAllowlist allow, bool insecure, int timeout,
        bool includeLocalMachine, string? workspace, bool noAutoToken, CliServices services,
        TextWriter? stderr = null) =>
        Build(cert, allow, insecure, timeout, includeLocalMachine, workspace, noAutoToken,
              services, stderr, new TransportOverrides(), null, null).Tools;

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
        TextWriter? stderr, TransportOverrides overrides, GrpcDescriptorSet? protoset,
        McpNotifier? notifier, long maxBody = DefaultMaxBody,
        McpDlpPolicy? dlpPolicy = null, CassetteDocument? pinnedCassette = null, string? pinnedOpenApiJson = null)
    {
        var full = BuildFull(cert, allow, insecure, timeout, includeLocalMachine, workspace, noAutoToken,
            services, stderr, overrides, protoset, notifier, maxBody, dlpPolicy, pinnedCassette, pinnedOpenApiJson);
        return (full.Tools, full.Resources);
    }

    internal static BuiltMcpServer BuildFull(
        X509Certificate2? cert, HostAllowlist allow, bool insecure, int timeout,
        bool includeLocalMachine, string? workspace, bool noAutoToken, CliServices services,
        TextWriter? stderr, TransportOverrides overrides, GrpcDescriptorSet? protoset,
        McpNotifier? notifier, long maxBody = DefaultMaxBody,
        McpDlpPolicy? dlpPolicy = null, CassetteDocument? pinnedCassette = null, string? pinnedOpenApiJson = null,
        McpBudgetOptions? budgetOptions = null, McpAuditLog? auditLog = null, string? recordCassettePath = null,
        bool allowAny = false, string transportMode = "stdio", Func<DateTimeOffset>? utcNow = null)
    {
        var dlp = dlpPolicy ?? (services.SafeMode ? McpDlpPolicy.Create(new McpDlpOptions { ReadOnly = true }) : McpDlpPolicy.None);
        var budget = budgetOptions ?? McpBudgetOptions.None;
        var tracker = new McpSessionTracker(budget, utcNow);
        var responseCache = new McpResponseCache();
        string? certThumbprint = cert?.Thumbprint;
        string? certSubject = cert?.Subject;

        // The session's one workspace view, read once at launch: definitions, trust pins, and the
        // home for everything the session captures — tokens, cookies, {{variables}} — which is
        // what lets a login by one tool call serve the calls after it. Never written back to disk.
        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        var predicates = new TrustPredicates(state);

        // Redirects stay off however the saved request or the launch flags lean: every hop an
        // agent takes must be an explicit call the allowlist judged, and a 3xx as data is exactly
        // that. --insecure is the launch-wide override it has always been.
        TransportOptions McpTransport(TransportOptions baseline)
        {
            var options = overrides.ApplyTo(baseline) with { FollowRedirects = false, MaxResponseBytes = maxBody };
            if (insecure) options = options with { IgnoreServerCertificateErrors = true };
            return options;
        }

        var callTelemetry = new AsyncLocal<CallTelemetry?>();
        void MarkPolicyBlock(string reason)
        {
            if (callTelemetry.Value is { } t) t.PolicyBlock ??= reason;
        }
        ToolResult PolicyErr(string reason)
        {
            MarkPolicyBlock(reason);
            return Err(reason);
        }

        // Names the host only for host allowlist; also enforces canonicalized --allow-path / --deny-path globs.
        string? HostGate(string url)
        {
            if (!allow.IsAllowed(url))
                return $"host '{RequestGuards.DescribeHost(url)}' is not allowed";
            if ((dlp.AllowPaths.Count > 0 || dlp.DenyPaths.Count > 0) && McpDlpPolicy.ValidateUrlPathSyntax(url) is { } pathErr)
                return pathErr;
            return null;
        }
        string? Gate(string url)
        {
            if (!allow.IsAllowed(url))
                return $"host '{RequestGuards.DescribeHost(url)}' is not allowed";
            return dlp.CheckPath(url);
        }
        string? TrackedHostGate(string url)
        {
            var r = HostGate(url);
            if (r is not null) MarkPolicyBlock(r);
            return r;
        }
        string? TrackedGate(string url)
        {
            var r = Gate(url);
            if (r is not null) MarkPolicyBlock(r);
            return r;
        }

        ToolResult MaybeSummarize(ToolResult tr)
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
        CancellationToken CallCt() => McpServer.CurrentCallCancellation ?? services.Cancel;

        RequestRunContext MakeContext(List<string> notes, Func<Dictionary<string, string>>? baseline = null) => new()
        {
            BaselineVariables = baseline,
            RefuseHostOverride = true,
            State = state,
            Client = services.Client,
            Predicates = predicates,
            FindCertificate = thumbprint => services.FindCertificate(thumbprint),
            DefaultCertificate = cert,
            AllowUrl = TrackedGate,
            NoAutoToken = noAutoToken,
            StrictVars = true,
            Record = false,
            TransportOverride = McpTransport,
            Note = line => { notes.Add(line); notifier?.Info(line); },
            Debug = line => { services.Log.Debug(line); notifier?.Debug(line); }
        };

        ToolResult SendUrl(string method, string url, IEnumerable<KeyValuePair<string, string>> headers,
            string? body, string? contentType, string? graphQlDocument = null, string? graphQlOperationName = null,
            bool allowSummarize = true)
        {
            if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method, graphQlDocument, graphQlOperationName) is { } safeBlock)
                return PolicyErr(safeBlock);
            if (dlp.CheckHttpMethod(method, graphQlDocument, graphQlOperationName) is { } roBlock)
                return PolicyErr(roBlock);
            if (Gate(url) is { } refused)
                return PolicyErr(refused);

            var headerList = headers.ToList();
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
            if (recordCassettePath is not null && response.Error is null)
                TryRecordCassette(recordCassettePath, request, response, dlp, tracker, stderr);
            foreach (var n in notes) notifier?.Info(n);

            var tr = new ToolResult(SendCommand.BuildEnvelope(response, includeBody: true, notes), IsError: response.Error is not null);
            return allowSummarize ? MaybeSummarize(tr) : tr;
        }

        // ---- send_request ----
        var sendRequest = new ToolDef("send_request",
            "Send an HTTP request to an allowed host with the pinned client certificate. Returns status, headers, and body. Redirects are not followed; a 3xx comes back as itself.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "method":{"type":"string","description":"HTTP method (default GET)"},
                  "url":{"type":"string","description":"Absolute http(s):// URL on an allowed host"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "body":{"type":"string"},
                  "contentType":{"type":"string"}}}
                """)!,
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

        // ---- list_certificates ----
        var listCerts = new ToolDef("list_certificates",
            "List client certificates in the Windows store (subject, thumbprint, expiry).",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{"filter":{"type":"string"}}}""")!,
            a =>
            {
                string? filter = Str(a, "filter");
                var certs = services.ListCertificates(includeLocalMachine)
                    .Where(c => filter is null ||
                                c.Subject.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                c.Issuer.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                c.Thumbprint.Contains(filter, StringComparison.OrdinalIgnoreCase));
                return new ToolResult(CliJson.WriteCompact(w =>
                {
                    w.WriteStartObject();
                    w.WriteStartArray("certificates");
                    foreach (var c in certs)
                    {
                        w.WriteStartObject();
                        w.WriteString("subject", c.Subject);
                        w.WriteString("issuer", c.Issuer);
                        w.WriteString("thumbprint", c.Thumbprint);
                        w.WriteString("notAfter", c.NotAfter);
                        w.WriteBoolean("expired", c.IsExpired());
                        w.WriteBoolean("clientAuthEku", c.HasClientAuthEku);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteEndObject();
                }), false);
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"certificates":{"type":"array","items":{"type":"object","properties":{
                  "subject":{"type":"string"},"issuer":{"type":"string"},"thumbprint":{"type":"string"},
                  "notAfter":{"type":"string"},"expired":{"type":"boolean"},"clientAuthEku":{"type":"boolean"}}}}}}
                """)!
        };

        // ---- list_saved ----
        var listSaved = new ToolDef("list_saved",
            "List saved requests from your collections as Collection/Folder/Request paths.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}""")!,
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
                """)!
        };

        // ---- list_environments ----
        var listEnvironments = new ToolDef("list_environments",
            "List the workspace's environments by name, for run_saved / run_chain's env argument. Variable values are never returned.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}""")!,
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
                """)!
        };

        // ---- run_saved ----
        var runSaved = new ToolDef("run_saved",
            "Run a saved request by its Collection/Folder/Request path, exactly as `certapi run` would: its saved transport settings, auth, assertions, and capture rules all apply. Captured values resolve {{variables}} in later calls this session.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["path"],"properties":{
                  "path":{"type":"string"},
                  "env":{"type":"string"},
                  "vars":{"type":"object","additionalProperties":{"type":"string"}}}}
                """)!,
            a =>
            {
                string? path = Str(a, "path");
                if (string.IsNullOrWhiteSpace(path)) return Err("path is required");
                List<(string Path, CollectionNode Node)> leaves;
                try { leaves = CliWorkspace.ResolveTargets(state, path, all: false); }
                catch (CliDataException ex) { return Err(ex.Message); }
                if (leaves.Count != 1) return Err($"'{path}' resolves to {leaves.Count} requests; name a single request");
                if (services.SafeMode && leaves[0].Node.Request is { } savedReq &&
                    SafeModePolicy.DescribeHttpBlock(savedReq.Method) is { } safeBlock)
                    return PolicyErr(safeBlock);
                if (leaves[0].Node.Request is { } savedReq2 &&
                    dlp.CheckHttpMethod(savedReq2.Method) is { } roBlock)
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
                if (budget.DryRun && leaves[0].Node.Request is { } dryModel)
                {
                    var resolved = VariableResolver.Resolve(dryModel.EffectiveUrl(), vars.Current, null).Result;
                    if (baseline is not null)
                    {
                        var baseUrl = VariableResolver.Resolve(dryModel.EffectiveUrl(), baseline(), null).Result;
                        if (RequestGuards.OriginChanged(baseUrl, resolved) is { } moved) return PolicyErr(moved);
                    }
                    if (Gate(resolved) is { } refused) return PolicyErr(refused);
                    var safeHeaders = dryModel.Headers.Where(h => h.Enabled).Select(h => new KeyValuePair<string, string>(h.Name, h.Value));
                    return DryRunResult("run_saved", dryModel.Method, resolved, safeHeaders, dryModel.Body, cert);
                }
                var outcome = RequestRunner
                    .RunAsync(leaves[0].Path, leaves[0].Node, MakeContext(notes, baseline), vars, CallCt())
                    .GetAwaiter().GetResult();
                if (recordCassettePath is not null && outcome.Response.Error is null && leaves[0].Node.Request is { } recModel)
                {
                    var recUrl = VariableResolver.Resolve(recModel.EffectiveUrl(), vars.Current, null).Result;
                    var recReq = new ApiRequest
                    {
                        Method = new HttpMethod(recModel.Method),
                        Url = recUrl,
                        Headers = recModel.Headers.Where(h => h.Enabled).Select(h => new KeyValuePair<string, string>(h.Name, h.Value)).ToList(),
                        Body = recModel.Body,
                        ContentType = recModel.ContentType
                    };
                    TryRecordCassette(recordCassettePath, recReq, outcome.Response, dlp, tracker, stderr);
                }
                return MaybeSummarize(OutcomeResult(outcome, notes));
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- run_chain ----
        var runChain = new ToolDef("run_chain",
            "Run a saved chain by name: its requests in order as one unit, each step seeing what earlier steps captured. A failing step stops the chain unless it is marked to carry on.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["name"],"properties":{
                  "name":{"type":"string"},
                  "env":{"type":"string"},
                  "vars":{"type":"object","additionalProperties":{"type":"string"}}}}
                """)!,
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
                        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(stepReq.Method) is { } safeBlock)
                            return PolicyErr($"{step.Label}: {safeBlock}");
                        if (dlp.CheckHttpMethod(stepReq.Method) is { } roBlock)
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
                    var baseVars = baseline is not null ? baseline() : null;
                    var plannedSteps = new JsonArray();
                    foreach (var st in steps)
                    {
                        if (st.Node.Request is not { } sm) continue;
                        string rUrl = VariableResolver.Resolve(sm.EffectiveUrl(), vars.Current, null).Result;
                        if (baseVars is not null)
                        {
                            string baseUrl = VariableResolver.Resolve(sm.EffectiveUrl(), baseVars, null).Result;
                            if (RequestGuards.OriginChanged(baseUrl, rUrl) is { } moved)
                                return PolicyErr($"{st.Label}: {moved}");
                        }
                        if (Gate(rUrl) is { } refused) return PolicyErr($"{st.Label}: {refused}");
                        plannedSteps.Add((JsonNode)new JsonObject
                        {
                            ["label"] = st.Label,
                            ["method"] = sm.Method,
                            ["url"] = MarkdownSecrets.RedactUrl(rUrl)
                        });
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

        // ---- grpc_list ----
        var grpcList = new ToolDef("grpc_list",
            "List the services and methods a gRPC server advertises via reflection — or, when the operator pinned a descriptor set at launch, exactly what that set declares (no address needed then).",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{"address":{"type":"string","description":"https:// or http:// gRPC endpoint on an allowed host"}}}""")!,
            a =>
            {
                string? address = Str(a, "address");
                try
                {
                    IReadOnlyList<GrpcServiceInfo> discovered;
                    if (protoset is not null && address is null)
                        discovered = protoset.Services;
                    else
                    {
                        if (string.IsNullOrWhiteSpace(address))
                            return Err("address is required (no descriptor set was pinned at launch)");
                        if (!Uri.TryCreate(address, UriKind.Absolute, out var addrUri) || addrUri.Scheme is not ("http" or "https"))
                            return Err("address must be an absolute http:// or https:// URL");
                        if ((addrUri.AbsolutePath is not ("" or "/")) || !string.IsNullOrEmpty(addrUri.Query) || !string.IsNullOrEmpty(addrUri.Fragment))
                            return Err("gRPC address must be an origin URL without a path, query, or fragment");
                        if (HostGate(address!) is { } refused) return PolicyErr(refused);
                        string reflUrl = addrUri.GetLeftPart(UriPartial.Authority) + "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
                        if (protoset is null && Gate(reflUrl) is { } reflRefused) return PolicyErr(reflRefused);
                        if (budget.DryRun)
                            return DryRunResult("grpc_list", "POST", reflUrl, null, null, cert);
                        var caller = new GrpcCaller(addrUri, cert, McpTransport(new TransportOptions()),
                            predicates.For(addrUri.Host), protoset);
                        var callCt = CallCt();
                        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callCt);
                        deadline.CancelAfter(TimeSpan.FromSeconds(timeout));
                        try { discovered = caller.DiscoverAsync(deadline.Token).GetAwaiter().GetResult(); }
                        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !callCt.IsCancellationRequested)
                        { return Err($"the server did not answer within {timeout} s (--timeout)"); }
                        finally { caller.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
                    }
                    return new ToolResult(CliJson.WriteCompact(w =>
                    {
                        w.WriteStartObject();
                        w.WriteStartArray("services");
                        foreach (var s in discovered)
                        {
                            w.WriteStartObject();
                            w.WriteString("name", s.Name);
                            w.WriteStartArray("methods");
                            foreach (var m in s.Methods)
                            {
                                w.WriteStartObject();
                                w.WriteString("name", m.Name);
                                w.WriteString("kind", GrpcCommand.KindName(m.ClientStreaming, m.ServerStreaming));
                                w.WriteString("inputType", m.InputType);
                                w.WriteString("outputType", m.OutputType);
                                w.WriteEndObject();
                            }
                            w.WriteEndArray();
                            w.WriteEndObject();
                        }
                        w.WriteEndArray();
                        w.WriteEndObject();
                    }), false);
                }
                catch (GrpcReflectionUnavailableException ex) { return Err(ex.Message); }
                catch (GrpcStatusException ex) { return Err(ex.Message); }
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"services":{"type":"array","items":{"type":"object","properties":{
                  "name":{"type":"string"},"methods":{"type":"array","items":{"type":"object","properties":{
                  "name":{"type":"string"},"kind":{"type":"string"},"inputType":{"type":"string"},"outputType":{"type":"string"}}}}}}}}}
                """)!
        };

        // ---- grpc_call ----
        var grpcCall = new ToolDef("grpc_call",
            "Invoke a gRPC method — unary, server-streaming, client-streaming, or bidirectional, chosen from the method's own definition — with the pinned certificate. `data` is one JSON message, or an array of them for a streaming request.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["address","method"],"properties":{
                  "address":{"type":"string","description":"https:// or http:// gRPC endpoint on an allowed host"},
                  "method":{"type":"string","description":"Service/Method; a short service name resolves when unambiguous"},
                  "data":{"description":"The request message as JSON, or an array of messages for a streaming request (default {})"},
                  "metadata":{"type":"object","additionalProperties":{"type":"string"}},
                  "maxMessages":{"type":"integer","description":"Stop a streaming response after this many messages (default 100)"}}}
                """)!,
            a => services.SafeMode
                ? PolicyErr(SafeModePolicy.DescribeBlockedAction("grpc_call"))
                : dlp.CheckAction("grpc_call") is { } roBlock
                    ? PolicyErr(roBlock)
                    : budget.DryRun
                        ? DryRunGrpc(a, TrackedHostGate, TrackedGate, cert)
                        : GrpcCallTool(a, cert, protoset, predicates, HostGate, Gate, dlp, McpTransport, CallCt(), timeout, MarkPolicyBlock))
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- ws_exchange / sse_read ----
        // A stream is bounded twice — by a count and by a time — so a tool call always returns,
        // and its total text by --max-body, so a chatty socket cannot flood the agent's context.
        // The allowlist judges the stream's http(s) form (ws:// is not a scheme HostAllowlist passes),
        // while dlp.CheckPath inspects the RAW url BEFORE UriBuilder can collapse dot-segments (`..`).
        string? StreamGate(string url)
        {
            string httpForm = McpStreamTools.HttpForm(url);
            if (!allow.IsAllowed(httpForm))
                return $"host '{RequestGuards.DescribeHost(httpForm)}' is not allowed";
            return dlp.CheckPath(url);
        }
        string? TrackedStreamGate(string url)
        {
            var r = StreamGate(url);
            if (r is not null) MarkPolicyBlock(r);
            return r;
        }
        var wsExchange = new ToolDef("ws_exchange",
            "Open a WebSocket to an allowed host with the pinned client certificate, send the given text messages, and return what the server sends back until `maxMessages` arrive, `seconds` pass, or it closes.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"ws:// or wss:// URL on an allowed host"},
                  "messages":{"type":"array","items":{"type":"string"},"description":"Text messages to send, in order, once connected"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "maxMessages":{"type":"integer","description":"Stop after this many messages arrive (default 20; 0 sends only)"},
                  "seconds":{"type":"number","description":"Stop listening after this long (default 10, at most the --timeout)"}}}
                """)!,
            a =>
            {
                if (services.SafeMode || dlp.ReadOnly)
                {
                    if (a.TryGetProperty("messages", out var msgEl) &&
                        msgEl.ValueKind == JsonValueKind.Array && msgEl.GetArrayLength() > 0)
                        return PolicyErr(services.SafeMode
                            ? SafeModePolicy.DescribeBlockedAction("ws_exchange outbound messages")
                            : dlp.CheckAction("ws_exchange outbound messages")!);
                    if (a.TryGetProperty("maxMessages", out var maxEl) &&
                        maxEl.ValueKind == JsonValueKind.Number && maxEl.TryGetInt32(out int mm) && mm == 0)
                        return PolicyErr(services.SafeMode
                            ? SafeModePolicy.DescribeBlockedAction("ws_exchange send-only mode (maxMessages=0)")
                            : dlp.CheckAction("ws_exchange send-only mode (maxMessages=0)")!);
                }
                if (budget.DryRun)
                {
                    string? wsUrl = Str(a, "url");
                    if (string.IsNullOrWhiteSpace(wsUrl)) return Err("url is required");
                    if (StreamGate(wsUrl!) is { } refused) return PolicyErr(refused);
                    return DryRunResult("ws_exchange", "WEBSOCKET", wsUrl!, ObjPairs(a, "headers"), null, cert);
                }
                notifier?.Progress(0, 1, "Connecting WebSocket");
                var wsRes = McpStreamTools.WebSocket(a, cert, TrackedStreamGate, McpTransport(new TransportOptions()), predicates, state,
                                           noAutoToken, timeout, maxBody, CallCt());
                notifier?.Progress(1, 1, "WebSocket exchange complete");
                return wsRes;
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        var sseRead = new ToolDef("sse_read",
            "Subscribe to a Server-Sent Events stream on an allowed host with the pinned client certificate and return the events that arrive until `maxEvents` arrive, `seconds` pass, or the stream ends.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"http(s):// event-stream URL on an allowed host"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "lastEventId":{"type":"string","description":"Resume after this event id (sent as Last-Event-ID)"},
                  "maxEvents":{"type":"integer","description":"Stop after this many events (default 20)"},
                  "seconds":{"type":"number","description":"Stop listening after this long (default 10, at most the --timeout)"}}}
                """)!,
            a =>
            {
                if (budget.DryRun)
                {
                    string? sseUrl = Str(a, "url");
                    if (string.IsNullOrWhiteSpace(sseUrl)) return Err("url is required");
                    if (StreamGate(sseUrl!) is { } refused) return PolicyErr(refused);
                    return DryRunResult("sse_read", "GET", sseUrl!, ObjPairs(a, "headers"), null, cert);
                }
                notifier?.Progress(0, 1, "Subscribing to SSE stream");
                var sseRes = McpStreamTools.EventStream(a, cert, TrackedStreamGate, McpTransport(new TransportOptions()), predicates, state,
                                         noAutoToken, timeout, maxBody, CallCt());
                notifier?.Progress(1, 1, "SSE read complete");
                return sseRes;
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: true) };

        // ---- cors_check ----
        var corsCheck = new ToolDef("cors_check",
            "Check whether a browser page on `origin` (or `origins`) may make this request to an allowed host and read the response: sends the preflight a browser would (when one is needed) and the request itself with an Origin header, with the pinned certificate, and judges both against the CORS rules (including cross-site Set-Cookie, CORP/COEP/COOP, and Timing-Allow-Origin). Supports http(s):// and ws(s):// (WebSocket Origin / CSWSH checks), multi-origin × multi-method matrices, preflightOnly, preflightWithoutCert, diffUrl policy comparison, server config suggestions (`suggest`), and security auditing (`audit`).",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// or ws(s):// URL on an allowed host"},
                  "origin":{"type":"string","description":"The page's origin, e.g. https://app.example.com (optional when origins is given or audit is true)"},
                  "origins":{"type":"array","items":{"type":"string"},"description":"Multiple origins to check as a matrix"},
                  "method":{"type":"string","description":"The method the page's script uses (default GET)"},
                  "methods":{"type":"array","items":{"type":"string"},"description":"Multiple methods to check as a matrix"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"},"description":"Headers the script sets"},
                  "body":{"type":"string"},
                  "contentType":{"type":"string","description":"The body's type (default application/json when there is a body)"},
                  "credentials":{"type":"boolean","description":"The page sends cookies / credentials: 'include' (default false)"},
                  "sendActual":{"type":"boolean","description":"Also send the request itself for an unsafe method (default false)"},
                  "preflightOnly":{"type":"boolean","description":"Never send the request itself (default false)"},
                  "preflightWithoutCert":{"type":"boolean","description":"Send preflights without the client certificate, as Fetch does (default false)"},
                  "privateNetwork":{"type":"boolean","description":"Also check Private Network Access, for a public page calling a private address (default false)"},
                  "audit":{"type":"boolean","description":"Probe for misconfigurations instead (arbitrary origin, null, look-alikes, plain http, dev origins, missing Vary); only GET and OPTIONS are sent"},
                  "suggest":{"type":"string","description":"Include server CORS config fix for one framework (aspnet, nginx, express, spring, iis, apigateway, apim, yarp, cloudflare, caddy, traefik, apache, fastapi, go) or 'all'"},
                  "maxAge":{"type":"integer","description":"Preflight max-age seconds for suggest (default 600)"},
                  "diffUrl":{"type":"string","description":"Second allowed http(s):// URL to compare CORS policies against"}}}
                """)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (!Uri.TryCreate(url, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https" or "ws" or "wss"))
                    return Err("url must be an absolute http://, https://, ws:// or wss:// URL");
                bool webSocket = target.Scheme is "ws" or "wss";
                if ((webSocket ? StreamGate(url!) : Gate(url!)) is { } refused) return PolicyErr(refused);

                var origins = new List<string>();
                if (Str(a, "origin") is { } singleOrigin && !string.IsNullOrWhiteSpace(singleOrigin))
                {
                    try { origins.Add(CorsCommand.NormalizeOrigin(singleOrigin)); }
                    catch (CliUsageException ex) { return Err(ex.Message); }
                }
                if (a.TryGetProperty("origins", out var originsEl) && originsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in originsEl.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString())) continue;
                        try
                        {
                            var norm = CorsCommand.NormalizeOrigin(item.GetString()!);
                            if (!origins.Contains(norm, StringComparer.Ordinal)) origins.Add(norm);
                        }
                        catch (CliUsageException ex) { return Err(ex.Message); }
                    }
                }
                bool audit = a.TryGetProperty("audit", out var au) && au.ValueKind == JsonValueKind.True;
                if (!audit && origins.Count == 0) return Err("origin (or origins) is required unless audit is true");

                var methods = new List<string>();
                if (Str(a, "method") is { } singleMethod && !string.IsNullOrWhiteSpace(singleMethod))
                    methods.Add(singleMethod.ToUpperInvariant());
                if (a.TryGetProperty("methods", out var methodsEl) && methodsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in methodsEl.EnumerateArray())
                        if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                        {
                            var m = item.GetString()!.Trim().ToUpperInvariant();
                            if (!methods.Contains(m, StringComparer.Ordinal)) methods.Add(m);
                        }
                }
                if (methods.Count == 0) methods.Add("GET");
                foreach (var m in methods)
                    if (m.Length == 0 || m.Any(char.IsWhiteSpace)) return Err(MethodOption.Describe("method", m));

                var headerList = ObjPairs(a, "headers").ToList();
                if (!webSocket && RequestGuards.HostHeaderMismatch(url!, headerList) is { } hostProblem) return Err(hostProblem);
                foreach (var h in headerList)
                    if (HeaderValues.Problem(h.Key, h.Value) is { } valueProblem) return Err(valueProblem);
                string? body = Str(a, "body");
                string? type = Str(a, "contentType");
                if (type is not null)
                {
                    headerList.RemoveAll(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
                    headerList.Add(new("Content-Type", type));
                }
                else if (body is not null && !headerList.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)))
                    headerList.Add(new("Content-Type", "application/json"));

                bool credentials = a.TryGetProperty("credentials", out var cr) && cr.ValueKind == JsonValueKind.True;
                bool sendActual = a.TryGetProperty("sendActual", out var sa) && sa.ValueKind == JsonValueKind.True;
                bool preflightOnly = a.TryGetProperty("preflightOnly", out var po) && po.ValueKind == JsonValueKind.True;
                if (sendActual && preflightOnly) return Err("sendActual and preflightOnly contradict each other");
                if ((services.SafeMode || dlp.ReadOnly) && sendActual)
                {
                    foreach (var m in methods)
                    {
                        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(m) is { } safeBlock)
                            return PolicyErr(safeBlock);
                        if (dlp.CheckHttpMethod(m) is { } roBlock)
                            return PolicyErr(roBlock);
                    }
                }
                bool preflightWithoutCert = a.TryGetProperty("preflightWithoutCert", out var pwc) && pwc.ValueKind == JsonValueKind.True;
                bool privateNetwork = a.TryGetProperty("privateNetwork", out var pn) && pn.ValueKind == JsonValueKind.True;
                string? suggestArg = Str(a, "suggest");
                string? suggestFor = null;
                bool wantSuggest = false;
                if (!string.IsNullOrWhiteSpace(suggestArg))
                {
                    wantSuggest = true;
                    if (!suggestArg.Equals("all", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!CorsSuggest.Frameworks.Contains(suggestArg, StringComparer.OrdinalIgnoreCase))
                            return Err($"suggest must be 'all' or one of {string.Join(", ", CorsSuggest.Frameworks)}");
                        suggestFor = suggestArg;
                    }
                }
                int maxAge = a.TryGetProperty("maxAge", out var ma) && ma.TryGetInt32(out var maVal) && maVal >= 0 ? maVal : 600;
                string? diffUrl = Str(a, "diffUrl");
                if (diffUrl is not null)
                {
                    if (webSocket || audit) return Err("diffUrl only applies to standard http(s) CORS checks");
                    if (!Uri.TryCreate(diffUrl, UriKind.Absolute, out var diffTarget) || diffTarget.Scheme is not ("http" or "https"))
                        return Err("diffUrl must be an absolute http:// or https:// URL");
                    if (Gate(diffUrl) is { } diffRefused) return PolicyErr(diffRefused);
                }

                var transport = McpTransport(new TransportOptions()) with { FollowRedirects = false };
                if (budget.DryRun)
                    return DryRunResult("cors_check", methods[0], url!, headerList, body, cert);

                if (webSocket)
                {
                    async Task<(bool, int?, string?)> ConnectWs(string o)
                    {
                        await using var session = new WebSocketSession();
                        var sent = headerList.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                            .Append(new KeyValuePair<string, string>("Origin", o)).ToList();
                        try
                        {
                            using var limit = CancellationTokenSource.CreateLinkedTokenSource(CallCt());
                            limit.CancelAfter(TimeSpan.FromSeconds(timeout));
                            await session.ConnectAsync(url!, cert, sent, transport.IgnoreServerCertificateErrors, transport, predicates.For(target.Host), limit.Token);
                            await session.CloseAsync(CancellationToken.None);
                            return (true, 101, null);
                        }
                        catch (Exception ex) when (ex is System.Net.WebSockets.WebSocketException or HttpRequestException or OperationCanceledException or InvalidOperationException)
                        {
                            return (false, session.HandshakeStatus, ex.Message);
                        }
                    }
                    var trustedWs = origins.FirstOrDefault(o => o != "null") is { } wsO
                        ? new Uri(wsO)
                        : new Uri((target.Scheme == "wss" ? "https://" : "http://") + target.Authority);
                    var probeList = audit ? CorsAudit.ProbesFor(trustedWs) : origins.Select(o => ("origin", o)).ToList();
                    var wsProbes = WebSocketOrigins.ProbeAsync(probeList, ConnectWs).GetAwaiter().GetResult();
                    var wsFindings = audit ? WebSocketOrigins.Grade(wsProbes) : null;
                    return new ToolResult(CorsCommand.WebSocketJson(MarkdownSecrets.RedactUrl(url!), wsProbes, wsFindings), false);
                }

                if (ApiClient.ValidateTransport(transport, url!) is { } transportProblem) return Err(transportProblem);
                // Every hop is checked against the allowlist too: a redirect must not walk the
                // certificate to a host the agent was never allowed to reach.
                Task<ApiResponse> CorsSend(ApiRequest r)
                {
                    if (Gate(r.Url) is { } hopRefused)
                        return Task.FromResult(new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, hopRefused) });
                    bool isPreflight = r.Method == HttpMethod.Options && r.Headers.Any(h => h.Key.Equals("Access-Control-Request-Method", StringComparison.OrdinalIgnoreCase));
                    return services.Client.SendAsync(r, preflightWithoutCert && isPreflight ? null : cert, transport,
                        predicates.For(TokenService.HostOf(r.Url)), cancellationToken: CallCt());
                }
                Task<ApiResponse> CorsSendNoCert(ApiRequest r) => Gate(r.Url) is { } hopRefused
                    ? Task.FromResult(new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, hopRefused) })
                    : services.Client.SendAsync(r, null, transport, predicates.For(TokenService.HostOf(r.Url)), cancellationToken: CallCt());

                if (audit)
                {
                    string baseOrigin = origins.FirstOrDefault(o => o != "null") ?? target.GetLeftPart(UriPartial.Authority);
                    bool includeDev = !CorsCommand.TargetIsPrivate(target);
                    Func<ApiRequest, Task<ApiResponse>>? auditNoCert = preflightWithoutCert ? CorsSendNoCert : null;
                    var auditResult = CorsAudit.RunAsync(url!, new Uri(baseOrigin), headerList, CorsSend,
                        TimeSpan.FromSeconds(timeout), includeDev, auditNoCert).GetAwaiter().GetResult();
                    string? suggestion = wantSuggest
                        ? CorsSuggest.For(new CorsNeeds(new[] { auditResult.BaseOrigin }, new[] { "GET" }, Array.Empty<string>(), Array.Empty<string>(), true, false), suggestFor, maxAge)
                        : null;
                    return new ToolResult(CorsCommand.AuditJson(auditResult, MarkdownSecrets.RedactUrl(url!), suggestion), false);
                }

                bool? actualMode = preflightOnly ? false : sendActual ? true : null;
                if (diffUrl is not null)
                {
                    var allDiffs = new List<CorsDiffEntry>();
                    foreach (var o in origins)
                        foreach (var m in methods)
                        {
                            var req = new CorsRequest(o, m, headerList, credentials) { PrivateNetwork = privateNetwork };
                            var left = CorsProbe.RunAsync(url!, req, body, type, actualMode, CorsSend, TimeSpan.FromSeconds(timeout)).GetAwaiter().GetResult();
                            var right = CorsProbe.RunAsync(diffUrl, req, body, type, actualMode, CorsSend, TimeSpan.FromSeconds(timeout)).GetAwaiter().GetResult();
                            allDiffs.AddRange(CorsDiff.Compare(req, left, right));
                        }
                    return new ToolResult(CorsCommand.DiffJson(MarkdownSecrets.RedactUrl(url!), MarkdownSecrets.RedactUrl(diffUrl), allDiffs), false);
                }

                var matrix = new List<(CorsRequest Req, CorsProbeResult Res)>();
                foreach (var o in origins)
                    foreach (var m in methods)
                    {
                        var corsRequest = new CorsRequest(o, m, headerList, credentials) { PrivateNetwork = privateNetwork };
                        var result = CorsProbe.RunAsync(url!, corsRequest, body, type, actualMode,
                            CorsSend, TimeSpan.FromSeconds(timeout)).GetAwaiter().GetResult();
                        matrix.Add((corsRequest, result));
                    }
                string? suggestText = wantSuggest
                    ? CorsSuggest.For(CorsNeeds.From(matrix.Select(x => (x.Req, (CorsProbeResult?)x.Res))), suggestFor, maxAge)
                    : null;
                if (matrix.Count == 1)
                    return new ToolResult(CorsCommand.Json(matrix[0].Res, matrix[0].Req, MarkdownSecrets.RedactUrl(url!), suggestText), false);
                return new ToolResult(CorsCommand.MatrixJson(matrix.Select(x => (x.Req, x.Res)), MarkdownSecrets.RedactUrl(url!), suggestText), false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- self_test ----
        var selfTest = new ToolDef("self_test",
            "Prove the mutual-TLS path end to end against a built-in loopback server.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}""")!,
            _ =>
            {
                if (budget.DryRun)
                    return DryRunResult("self_test", "TLS", "https://127.0.0.1/", null, null, cert);
                var result = new SelfTestRunner().RunAsync().GetAwaiter().GetResult();
                return new ToolResult(JsonSerializer.Serialize(new CliPassedDto(result.Passed, result.Detail), CliJsonContext.Default.CliPassedDto), false);
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"passed":{"type":"boolean"},"detail":{"type":"string"}}}
                """)!
        };

        // ---- doctor ----
        var doctorTool = new ToolDef("doctor",
            "Diagnose an mTLS/TLS connection stage by stage (URL, DNS, proxy, TCP, CONNECT tunnel, TLS handshake + server-accepted CAs, HTTP) for an allowed URL.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"https:// or http:// URL on an allowed host"},
                  "checkRevocation":{"type":"boolean","description":"Run online OCSP/CRL revocation check (default false)"}}}
                """)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (Gate(url!) is { } refused) return PolicyErr(refused);
                if (budget.DryRun)
                    return DryRunResult("doctor", "GET", url!, null, null, cert);
                notifier?.Progress(0, 3, "Validating target and local store");
                var opts = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                if (a.TryGetProperty("checkRevocation", out var revEl) && revEl.ValueKind == JsonValueKind.True && opts.Revocation == RevocationMode.None)
                    opts = opts with { Revocation = RevocationMode.Online };
                var storeCerts = new List<X509Certificate2>();
                try
                {
                    foreach (var ci in services.ListCertificates(includeLocalMachine))
                        if (services.FindCertificate(ci.Thumbprint) is { } found) storeCerts.Add(found);
                }
                catch { }
                notifier?.Progress(1, 3, "Running URL, proxy, DNS, TCP, TLS, and HTTP stages");
                var report = ConnectionDoctor.RunAsync(url!, cert, storeCerts, opts, probe: null, CallCt()).GetAwaiter().GetResult();
                notifier?.Progress(3, 3, "Doctor complete");
                return new ToolResult(DoctorCommand.ToJson(report), !report.Ok);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- inspect_cert ----
        var inspectCert = new ToolDef("inspect_cert",
            "Inspect full X.509 certificate details (SANs, EKUs, key algorithm/size, CNG/hardware provider, expiry, chain) for a store certificate by thumbprint or subject.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["query"],"properties":{
                  "query":{"type":"string","description":"Certificate thumbprint or subject substring"},
                  "checkRevocation":{"type":"boolean"}}}
                """)!,
            a =>
            {
                string? query = Str(a, "query");
                if (string.IsNullOrWhiteSpace(query)) return Err("query is required");
                try
                {
                    var picked = CertPicker.Resolve(services.ListCertificates(includeLocalMachine), query!, TextWriter.Null);
                    bool checkRev = a.TryGetProperty("checkRevocation", out var revEl) && revEl.ValueKind == JsonValueKind.True;
                    if (budget.DryRun && checkRev)
                        return DryRunResult("inspect_cert", "OCSP/CRL", $"revocation://{picked.Certificate.Thumbprint}", null, null, picked.Certificate);
                    var details = CertificateInspector.Inspect(picked.Certificate, checkRev);
                    return new ToolResult(JsonSerializer.Serialize(details, CliJsonContext.Default.CertificateDetails), false);
                }
                catch (CliDataException ex) { return Err(ex.Message); }
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- inspect_token ----
        var inspectToken = new ToolDef("inspect_token",
            "Decode a JWT offline (header, claims, scopes, roles, issuer, audience, expiry) without verifying its signature or contacting any external service. Pass a JWT string or a stored workspace origin.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["token"],"properties":{
                  "token":{"type":"string","description":"Raw JWT string (optional Bearer prefix) or workspace origin URL"}}}
                """)!,
            a =>
            {
                string? raw = Str(a, "token");
                if (string.IsNullOrWhiteSpace(raw)) return Err("token is required");
                string toParse = raw!;
                if (!JwtInspector.LooksLikeJwt(toParse))
                {
                    string? wanted = TokenService.OriginOf(toParse);
                    var found = state.SessionTokens.FirstOrDefault(t =>
                        (wanted is not null && t.Origin.Equals(wanted, StringComparison.OrdinalIgnoreCase)) ||
                        t.Origin.Contains(toParse, StringComparison.OrdinalIgnoreCase));
                    if (found is null) return Err($"Not a JWT and no captured token matches '{toParse}'.");
                    toParse = found.Token;
                }
                if (!JwtInspector.TryParse(toParse, out var info, out var err))
                    return Err(err ?? "Could not parse JWT.");
                return new ToolResult(JsonSerializer.Serialize(info!, CliJsonContext.Default.JwtInfo), false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- diff_known_good ----
        var diffKnownGood = new ToolDef("diff_known_good",
            "Run a saved request and compare its live response against its stored known-good baseline, returning structured status/header/JSON diffs.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["path"],"properties":{
                  "path":{"type":"string","description":"Saved request path (e.g. 'api/Get user')"},
                  "env":{"type":"string","description":"Optional environment name"},
                  "ignorePaths":{"type":"array","items":{"type":"string"},"description":"Optional JSON paths to ignore"}}}
                """)!,
            a =>
            {
                string? path = Str(a, "path");
                if (string.IsNullOrWhiteSpace(path)) return Err("path is required");
                try
                {
                    var targets = CliWorkspace.ResolveTargets(state, path, all: false);
                    if (targets.Count != 1) return Err($"'{path}' matched {targets.Count} requests; name one saved request.");
                    var (label, node) = targets[0];
                    if (node.KnownGood is null) return Err($"'{label}' has no stored known-good baseline.");
                    if (services.SafeMode && node.Request is { } kgReq &&
                        SafeModePolicy.DescribeHttpBlock(kgReq.Method) is { } safeBlock)
                        return PolicyErr(safeBlock);
                    if (node.Request is { } kgReq2 && dlp.CheckHttpMethod(kgReq2.Method) is { } roBlock)
                        return PolicyErr(roBlock);
                    var envName = Str(a, "env");
                    var vars = new RunVariables(() => CliWorkspace.BuildVars(state, envName, Array.Empty<string>()));
                    string resolvedUrl = node.Request!.EffectiveUrl(s => VariableResolver.Resolve(s, vars.Current).Result);
                    if (Gate(resolvedUrl) is { } refused) return PolicyErr(refused);
                    if (budget.DryRun)
                    {
                        var safeHeaders = node.Request.Headers.Where(h => h.Enabled).Select(h => new KeyValuePair<string, string>(h.Name, h.Value));
                        return DryRunResult("diff_known_good", node.Request.Method, resolvedUrl, safeHeaders, node.Request.Body, cert);
                    }
                    var ctx = new RequestRunContext
                    {
                        State = state, Client = services.Client, Predicates = predicates,
                        FindCertificate = services.FindCertificate, DefaultCertificate = cert, AllowUrl = TrackedGate,
                        NoAutoToken = noAutoToken, StrictVars = false,
                        Record = false, ShowRedirects = false, TransportOverride = McpTransport
                    };
                    var outcome = RequestRunner.RunAsync(label, node, ctx, vars, CallCt()).GetAwaiter().GetResult();
                    if (outcome.Response.Error is { } reqErr) return Err(reqErr.Message);
                    var ignorePaths = a.TryGetProperty("ignorePaths", out var ip) && ip.ValueKind == JsonValueKind.Array
                        ? ip.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList()
                        : new List<string>();
                    var diffOpts = new DiffOptions { IgnorePaths = ignorePaths, CompareHeaderValues = true };
                    var diff = ResponseDiff.Compare(node.KnownGood, ResponseSnapshot.From(outcome.Response), diffOpts);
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
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- inspect_auth ----
        var inspectAuth = new ToolDef("inspect_auth",
            "Decode an authentication token or PKI artifact completely offline (JWT, SAML 2.0 XML/Base64/Deflate, ASN.1 BER/DER/PEM X.509/CRL/OCSP, SPNEGO/NTLM with NTLMv2 hashes redacted, or OIDC discovery JSON). Accepts inline text only; never reads host files.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["value"],"properties":{
                  "value":{"type":"string","description":"Inline token, Base64, PEM, XML, or OIDC JSON string"},
                  "type":{"type":"string","description":"auto (default), jwt, saml, asn1, x509, crl, ocsp, spnego, ntlm, or oidc"}}}
                """)!,
            a =>
            {
                string? value = Str(a, "value");
                if (string.IsNullOrWhiteSpace(value)) return Err("value is required");
                if (value!.Length > 2 * 1024 * 1024) return Err("value exceeds the 2 MiB inline inspection limit");
                string type = Str(a, "type") ?? "auto";
                try
                {
                    var res = AuthTokenInspector.InspectText(value, type);
                    return new ToolResult(AuthTokenInspector.SerializeJson(res), false);
                }
                catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidDataException or System.Security.Cryptography.CryptographicException)
                {
                    return Err(ex.Message);
                }
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- cert_health ----
        var certHealth = new ToolDef("cert_health",
            "Audit local store client certificates and optional allowed https:// target endpoints for expiry windows, trust/pin validation, and optional revocation. Targets must be inline https:// URLs on allowed hosts (max 50; file references are not permitted).",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"properties":{
                  "targets":{"type":"array","items":{"type":"string"},"description":"Optional https:// URLs on allowed hosts (max 50)"},
                  "warnDays":{"type":"integer","description":"Warning threshold in days (default 30)"},
                  "failDays":{"type":"integer","description":"Failure threshold in days (default 14)"},
                  "checkRevocation":{"type":"boolean","description":"Run online OCSP/CRL revocation check (default false)"}}}
                """)!,
            a =>
            {
                var targets = new List<string>();
                if (a.TryGetProperty("targets", out var tEl) && tEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in tEl.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String) continue;
                        string raw = (item.GetString() ?? "").Trim();
                        if (raw.Length == 0) continue;
                        if (raw.StartsWith('@')) return Err("cert_health targets cannot reference host files (@file)");
                        if (!Uri.TryCreate(raw, UriKind.Absolute, out var u) || !u.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
                            return Err($"cert_health target '{raw}' must be an absolute https:// URL");
                        if (Gate(raw) is { } refused) return PolicyErr(refused);
                        targets.Add(raw);
                    }
                }
                if (targets.Count > 50) return Err("cert_health accepts at most 50 target URLs per call");
                int warnDays = a.TryGetProperty("warnDays", out var wd) && wd.TryGetInt32(out int wdv) && wdv >= 0 ? wdv : 30;
                int failDays = a.TryGetProperty("failDays", out var fd) && fd.TryGetInt32(out int fdv) && fdv >= 0 ? fdv : 14;
                bool checkRev = a.TryGetProperty("checkRevocation", out var cr) && cr.ValueKind == JsonValueKind.True;
                if (budget.DryRun && (targets.Count > 0 || checkRev))
                    return DryRunResult("cert_health", targets.Count > 0 ? "TLS" : "OCSP/CRL", targets.Count > 0 ? targets[0] : "revocation://local-store", null, null, cert);

                var storeCerts = services.ListCertificates(includeLocalMachine);
                var opts = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                var report = CertHealthRadar.RunAsync(
                    storeCerts, targets, opts, predicates, cert, checkRev,
                    warnDays, failDays, concurrency: 8, timeout: TimeSpan.FromSeconds(timeout), ct: CallCt())
                    .GetAwaiter().GetResult();
                return new ToolResult(CertHealthRadar.SerializeJson(report), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- diff_env ----
        var diffEnv = new ToolDef("diff_env",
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
                """)!,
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
                                QueryParams = op.QueryParams.Where(q => !IsSecretQueryName(q.Key)).ToList(),
                                DefaultPathParams = op.DefaultPathParams,
                                Headers = op.Headers.Where(h => !SecretHeaders.IsSecret(h.Key)).ToList(),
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

                var transport = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                var leftSide = new DriftSideConfig
                {
                    Name = leftEnvName ?? CassetteArchive.RedactUrlOrRelative(leftUrl ?? "left"),
                    BaseUrl = leftUrl,
                    Variables = leftVars,
                    ClientCertificate = cert,
                    Transport = transport,
                    TrustForHost = host => predicates.For(host)
                };
                var rightSide = new DriftSideConfig
                {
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
                    AllowUrl = TrackedGate
                };
                if (budget.DryRun)
                {
                    var plannedOps = new JsonArray();
                    string? firstLeft = null;
                    foreach (var op in ops)
                    {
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
                notifier?.Progress(2, 2, "Environment drift comparison complete");
                return new ToolResult(EnvironmentDriftRunner.SerializeJson(report), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true) };

        // ---- graphql_introspect ----
        var graphqlIntrospect = new ToolDef("graphql_introspect",
            "Run standard GraphQL __schema introspection against an allowed endpoint over mTLS. Permitted under --read-only / --safe-mode.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// GraphQL endpoint URL on an allowed host"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "sdl":{"type":"boolean","description":"Render schema as GraphQL SDL text (default false)"}}}
                """)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                bool sdl = a.TryGetProperty("sdl", out var sdlEl) && sdlEl.ValueKind == JsonValueKind.True;
                string body = GraphQL.BuildBody(GraphQL.IntrospectionQuery, null, "IntrospectionQuery");
                var res = SendUrl("POST", url!, ObjPairs(a, "headers"), body, "application/json",
                    graphQlDocument: GraphQL.IntrospectionQuery, graphQlOperationName: "IntrospectionQuery",
                    allowSummarize: false);
                if (res.IsError) return res;
                try
                {
                    var env = JsonNode.Parse(res.Json) as JsonObject;
                    string? respBody = env?["body"]?.GetValue<string>();
                    if (string.IsNullOrWhiteSpace(respBody)) return res;
                    var outObj = new JsonObject
                    {
                        ["url"] = MarkdownSecrets.RedactUrl(url!),
                        ["status"] = env?["status"]?.DeepClone(),
                        ["summary"] = GraphQL.FormatIntrospectionSummary(respBody)
                    };
                    if (sdl) outObj["sdl"] = GraphQL.RenderSdl(respBody);
                    else outObj["schema"] = JsonNode.Parse(respBody);
                    return new ToolResult(outObj.ToJsonString(), IsError: false);
                }
                catch (Exception ex) when (ex is FormatException or JsonException)
                {
                    return res;
                }
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- graphql_query ----
        var graphqlQuery = new ToolDef("graphql_query",
            "Execute a GraphQL query (or mutation when not in --read-only / --safe-mode) against an allowed endpoint with the pinned client certificate. Supports variables, operationName, and --summarize-above distillation.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url","query"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// GraphQL endpoint URL on an allowed host"},
                  "query":{"type":"string","description":"GraphQL query or mutation document"},
                  "variables":{"description":"Optional JSON object of GraphQL variables (object or JSON string)"},
                  "operationName":{"type":"string","description":"Optional explicit GraphQL operation name"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}}}}
                """)!,
            a =>
            {
                string? url = Str(a, "url");
                string? query = Str(a, "query");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (string.IsNullOrWhiteSpace(query)) return Err("query is required");
                string? opName = Str(a, "operationName");
                string? varsJson = null;
                if (a.TryGetProperty("variables", out var vEl) && vEl.ValueKind != JsonValueKind.Null)
                {
                    if (vEl.ValueKind == JsonValueKind.Object) varsJson = vEl.GetRawText();
                    else if (vEl.ValueKind == JsonValueKind.String) varsJson = vEl.GetString();
                    else return Err("variables must be a JSON object or JSON object string");
                }
                string body;
                try { body = GraphQL.BuildBody(query!, varsJson, opName); }
                catch (JsonException ex) { return Err(ex.Message); }
                return SendUrl("POST", url!, ObjPairs(a, "headers"), body, "application/json",
                    graphQlDocument: query, graphQlOperationName: opName);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- export_sdk ----
        var exportSdk = new ToolDef("export_sdk",
            "Generate a typed mTLS-ready client SDK (csharp, typescript, or python) from the launch-pinned --openapi / --cassette source or inline OpenAPI JSON / inline .proto text. Never reads host files on behalf of the agent.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["language","source"],"properties":{
                  "language":{"type":"string","description":"csharp, typescript, or python"},
                  "source":{"type":"string","description":"pinned_openapi, pinned_cassette, inline_openapi, or inline_proto"},
                  "content":{"type":"string","description":"Inline OpenAPI JSON or .proto source text (required for inline_* sources; max 2 MiB)"}}}
                """)!,
            a =>
            {
                string? lang = Str(a, "language");
                string? src = Str(a, "source");
                string? content = Str(a, "content");
                if (string.IsNullOrWhiteSpace(lang)) return Err("language is required");
                if (string.IsNullOrWhiteSpace(src)) return Err("source is required");
                string normLang;
                try { normLang = SdkGenerator.NormalizeLanguage(lang!); }
                catch (ArgumentException ex) { return Err(ex.Message); }

                SdkSchema schema;
                try
                {
                    switch (src!.Trim().ToLowerInvariant())
                    {
                        case "pinned_openapi":
                            if (pinnedOpenApiJson is null)
                                return Err("No OpenAPI spec was pinned at launch (pass --openapi <file> when starting certapi mcp).");
                            schema = SdkSchemaModel.FromOpenApi(pinnedOpenApiJson);
                            break;
                        case "pinned_cassette":
                            if (pinnedCassette is null)
                                return Err("No cassette was pinned at launch (pass --cassette <file> when starting certapi mcp).");
                            schema = SdkSchemaModel.FromCassette(pinnedCassette);
                            break;
                        case "inline_openapi":
                            if (string.IsNullOrWhiteSpace(content)) return Err("content is required for inline_openapi");
                            if (content!.Length > 2 * 1024 * 1024) return Err("inline content exceeds 2 MiB limit");
                            schema = SdkSchemaModel.FromOpenApi(content);
                            break;
                        case "inline_proto":
                            if (string.IsNullOrWhiteSpace(content)) return Err("content is required for inline_proto");
                            if (content!.Length > 2 * 1024 * 1024) return Err("inline content exceeds 2 MiB limit");
                            // Strictly in-memory CompileSource (Well-Known Types only, ZERO host disk reads!)
                            schema = ProtoSdkAdapter.FromProtoSource(content, "inline.proto");
                            break;
                        default:
                            return Err("source must be pinned_openapi, pinned_cassette, inline_openapi, or inline_proto");
                    }
                }
                catch (Exception ex) when (ex is FormatException or JsonException or GrpcDescriptorSetException)
                {
                    return Err(ex.Message);
                }

                string code = SdkGenerator.Generate(normLang, schema);
                var payload = new JsonObject
                {
                    ["language"] = normLang,
                    ["types"] = schema.Types.Count,
                    ["operations"] = schema.Operations.Count,
                    ["code"] = code
                };
                return new ToolResult(payload.ToJsonString(), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- cassette_inspect ----
        var cassetteInspect = new ToolDef("cassette_inspect",
            "Inspect the launch-pinned .certsnap cassette (--cassette <file>) with secrets redacted. Agents cannot pass arbitrary host file paths.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"properties":{
                  "entry":{"type":"integer","description":"Optional zero-based entry index to inspect in detail"}}}
                """)!,
            a =>
            {
                if (pinnedCassette is null)
                    return Err("No cassette was pinned at launch (pass --cassette <file> when starting certapi mcp).");
                if (a.TryGetProperty("entry", out var eEl) && eEl.ValueKind != JsonValueKind.Null)
                {
                    if (!eEl.TryGetInt32(out int idx) || idx < 0 || idx >= pinnedCassette.Entries.Count)
                        return Err($"entry index out of range (cassette has {pinnedCassette.Entries.Count} entry(ies))");
                    var single = new CassetteDocument
                    {
                        SchemaVersion = pinnedCassette.SchemaVersion,
                        CreatedUtc = pinnedCassette.CreatedUtc,
                        SecretsIncluded = false,
                        Entries = [pinnedCassette.Entries[idx]]
                    };
                    return new ToolResult(CassetteArchive.SerializeJson(single), IsError: false);
                }
                return new ToolResult(CassetteArchive.SerializeJson(pinnedCassette), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- query_response ----
        var queryResponse = new ToolDef("query_response",
            "Query a paginated slice of a previously summarized large JSON response handle returned when --summarize-above is active.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["handle"],"properties":{
                  "handle":{"type":"string","description":"Handle returned in a summarized response (e.g. resp_1)"},
                  "select":{"type":"string","description":"Optional dot/bracket path into the JSON payload (e.g. 'items' or 'data.users[0]')"},
                  "offset":{"type":"integer","description":"Zero-based slice offset (default 0)"},
                  "limit":{"type":"integer","description":"Maximum items/keys to return (1..100, default 20)"}}}
                """)!,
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

        // ---- security_audit ----
        var securityAuditTool = new ToolDef("security_audit",
            "Audit an allowed endpoint for TLS/mTLS posture, certificate expiry, security headers (HSTS/CSP/XCTO), CORS, and optional Post-Quantum X25519MLKEM768 support. Active probes and mutating methods are blocked under --read-only / --safe-mode.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// URL on an allowed host"},
                  "method":{"type":"string","description":"HTTP method (default GET)"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "origin":{"type":"string","description":"Optional Origin header to probe CORS reflection"},
                  "certWarnDays":{"type":"integer","description":"Flag server certs expiring within N days (default 30)"},
                  "probePq":{"type":"boolean","description":"Probe TLS 1.3 Post-Quantum X25519MLKEM768 support (blocked in --read-only / --safe-mode; default false)"},
                  "skipLegacyTlsProbe":{"type":"boolean","description":"Skip legacy TLS 1.0/1.1 probe (default false)"}}}
                """)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (!Uri.TryCreate(url, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
                    return Err("url must be an absolute http:// or https:// URL");
                if (Gate(url!) is { } refused) return PolicyErr(refused);

                string method = (Str(a, "method") ?? "GET").Trim().ToUpperInvariant();
                if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method) is { } safeBlock)
                    return PolicyErr(safeBlock);
                if (dlp.CheckHttpMethod(method) is { } roBlock)
                    return PolicyErr(roBlock);

                bool probePq = a.TryGetProperty("probePq", out var pqEl) && pqEl.ValueKind == JsonValueKind.True;
                if (probePq)
                {
                    if (services.SafeMode) return PolicyErr(SafeModePolicy.DescribeBlockedAction("security_audit probePq"));
                    if (dlp.CheckAction("security_audit probePq") is { } pqBlock) return PolicyErr(pqBlock);
                }

                bool skipLegacy = a.TryGetProperty("skipLegacyTlsProbe", out var slEl) && slEl.ValueKind == JsonValueKind.True;
                int warnDays = a.TryGetProperty("certWarnDays", out var wdEl) && wdEl.TryGetInt32(out int wv) && wv >= 0 ? wv : 30;
                string? origin = Str(a, "origin");
                if (origin is not null && HeaderValues.Problem("Origin", origin) is { } originProb)
                    return Err(originProb);

                var headerList = ObjPairs(a, "headers").ToList();
                if (RequestGuards.HostHeaderMismatch(url!, headerList) is { } hostProb) return Err(hostProb);
                foreach (var h in headerList)
                    if (HeaderValues.Problem(h.Key, h.Value) is { } valProb) return Err(valProb);

                if (budget.DryRun)
                    return DryRunResult("security_audit", method, url!, headerList, null, cert);

                notifier?.Progress(0, 3, "Starting security audit");
                var req = new ApiRequest { Method = new HttpMethod(method), Url = url!, Headers = headerList, Timeout = TimeSpan.FromSeconds(timeout) };
                var transport = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure, Retries = 0 });
                var auditOpts = new SecurityAuditOptions(
                    Origin: origin,
                    BearerToken: null,
                    ProbeJwtBypass: false,
                    SwapBearerToken: null,
                    SwapClientCert: null,
                    CertExpiryWarnDays: warnDays,
                    ProbeLegacyTls: !skipLegacy && !services.SafeMode && !dlp.ReadOnly,
                    ProbePostQuantum: probePq && !services.SafeMode && !dlp.ReadOnly,
                    SafeMode: services.SafeMode || dlp.ReadOnly);
                notifier?.Progress(1, 3, "Auditing TLS, headers, and posture");
                var report = SecurityAudit.RunAsync(services.Client, req, cert, transport, auditOpts, predicates.For(target.Host), CallCt())
                    .GetAwaiter().GetResult();
                notifier?.Progress(3, 3, "Security audit complete");
                return new ToolResult(SecurityAudit.SerializeJson(report), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- wiki_search ----
        var wikiSearchTool = new ToolDef("wiki_search",
            "Search the offline embedded certapi handbook (all chapters, CLI commands, flags, and troubleshooting guides) without network access. Returns chapter slugs, certapi://wiki/<slug> resource URIs, section headings, and matching snippets.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["query"],"properties":{
                  "query":{"type":"string","description":"Keywords, command name, or flag to search (e.g. 'diff-env', '--html-report', '400 No SSL cert')"},
                  "limit":{"type":"integer","description":"Maximum results to return (1..25, default 8)"}}}
                """)!,
            a =>
            {
                string? query = Str(a, "query");
                if (string.IsNullOrWhiteSpace(query)) return Err("query is required");
                int limit = a.TryGetProperty("limit", out var lEl) && lEl.TryGetInt32(out int lv) ? Math.Clamp(lv, 1, 25) : 8;
                var hits = EmbeddedWiki.Search(query!, limit);
                var arr = new JsonArray();
                foreach (var h in hits)
                {
                    arr.Add((JsonNode)new JsonObject
                    {
                        ["slug"] = h.Slug,
                        ["uri"] = h.Uri,
                        ["title"] = h.Title,
                        ["section"] = h.Section,
                        ["snippet"] = h.Snippet,
                        ["score"] = h.Score
                    });
                }
                var payload = new JsonObject
                {
                    ["query"] = query,
                    ["totalChapters"] = EmbeddedWiki.ListChapters().Count,
                    ["results"] = arr
                };
                return new ToolResult(payload.ToJsonString(), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- session_summary ----
        var sessionSummaryTool = new ToolDef("session_summary",
            "Inspect live MCP session statistics: tool call counts, remaining circuit-breaker budget, recent policy blocks, DLP redaction count, audit-log hash-chain head, and recorded cassette entries.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}""")!,
            _ => new ToolResult(tracker.BuildStatsJson(state, responseCache).ToJsonString(), IsError: false))
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        var rawTools = new[]
        {
            sendRequest, runSaved, runChain, listSaved, listEnvironments, listCerts,
            grpcList, grpcCall, wsExchange, sseRead, corsCheck, selfTest,
            doctorTool, inspectCert, inspectToken, diffKnownGood,
            inspectAuth, certHealth, diffEnv, graphqlIntrospect, graphqlQuery,
            exportSdk, cassetteInspect, queryResponse,
            securityAuditTool, wikiSearchTool, sessionSummaryTool
        };

        // Wrap every tool with circuit breakers (--max-calls, --rate-limit, --budget-bytes),
        // session telemetry, and tamper-evident hash-chained audit logging (--audit-log).
        ToolDef WrapTool(ToolDef raw) => raw with
        {
            Handler = a =>
            {
                string argsRaw = a.ValueKind == JsonValueKind.Undefined ? "{}" : a.GetRawText();
                var sw = Stopwatch.StartNew();

                if (tracker.CheckBeforeCall(raw.Name) is { } blockReason)
                {
                    sw.Stop();
                    var blocked = Err(blockReason);
                    long blockedBytes = Encoding.UTF8.GetByteCount(blocked.Json);
                    if (auditLog is not null)
                    {
                        var (seq, hash) = auditLog.Append(raw.Name, argsRaw, allowed: false, isError: true,
                            dryRun: budget.DryRun, elapsedMs: (int)sw.ElapsedMilliseconds,
                            outputBytes: blockedBytes, redacted: false, certThumbprint: certThumbprint);
                        tracker.RecordAuditEntry(seq, hash);
                    }
                    return blocked;
                }

                var telemetry = new CallTelemetry();
                callTelemetry.Value = telemetry;
                ToolResult tr;
                try
                {
                    tr = raw.Handler(a);
                }
                finally
                {
                    callTelemetry.Value = null;
                }
                sw.Stop();

                string finalJson = dlp.HasRedaction ? dlp.RedactOutput(tr.Json) : tr.Json;
                bool redacted = telemetry.Redacted || !string.Equals(finalJson, tr.Json, StringComparison.Ordinal);
                long outBytes = Encoding.UTF8.GetByteCount(finalJson);
                bool wasDryRun = budget.DryRun && finalJson.Contains("\"dryRun\":true", StringComparison.Ordinal);
                bool allowedByPolicy = telemetry.PolicyBlock is null;

                tracker.RecordCompletion(raw.Name, tr.IsError, wasDryRun, outBytes, redacted, telemetry.PolicyBlock);
                if (auditLog is not null)
                {
                    var (seq, hash) = auditLog.Append(raw.Name, argsRaw, allowed: allowedByPolicy, isError: tr.IsError,
                        dryRun: wasDryRun, elapsedMs: (int)sw.ElapsedMilliseconds,
                        outputBytes: outBytes, redacted: redacted, certThumbprint: certThumbprint);
                    tracker.RecordAuditEntry(seq, hash);
                }

                return !string.Equals(finalJson, tr.Json, StringComparison.Ordinal) ? new ToolResult(finalJson, tr.IsError) : tr;
            }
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
                hasProtoset: protoset is not null,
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

    /// <summary>The saved-request outcome as the tool's payload: the same envelope send_request
    /// returns, plus what `certapi run` would have reported — pass/fail, each assertion, each
    /// capture.</summary>
    private static ToolResult OutcomeResult(RequestOutcome outcome, IReadOnlyList<string> notes)
    {
        var envelope = JsonNode.Parse(
            SendCommand.BuildEnvelope(outcome.Response, includeBody: true, notes))!.AsObject();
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
        SecretHeaders.IsSecret(key) || CassetteArchive.IsSecretJsonKey(key);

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

    private static ToolResult GrpcCallTool(
        JsonElement a, X509Certificate2? cert, GrpcDescriptorSet? protoset, TrustPredicates predicates,
        Func<string, string?> hostGate, Func<string, string?> gate, McpDlpPolicy dlp,
        Func<TransportOptions, TransportOptions> transport, CancellationToken callCt, int timeout,
        Action<string>? onPolicyBlock = null)
    {
        ToolResult BlockErr(string reason)
        {
            onPolicyBlock?.Invoke(reason);
            return Err(reason);
        }
        string? address = Str(a, "address");
        string? methodSpec = Str(a, "method");
        if (string.IsNullOrWhiteSpace(address)) return Err("address is required");
        if (string.IsNullOrWhiteSpace(methodSpec)) return Err("method is required (Service/Method)");
        if (!Uri.TryCreate(address, UriKind.Absolute, out var addrUri) || addrUri.Scheme is not ("http" or "https"))
            return Err("address must be an absolute http:// or https:// URL");
        if ((addrUri.AbsolutePath is not ("" or "/")) || !string.IsNullOrEmpty(addrUri.Query) || !string.IsNullOrEmpty(addrUri.Fragment))
            return Err("gRPC address must be an origin URL without a path, query, or fragment");
        if (hostGate(address!) is { } refused) return BlockErr(refused);

        int slash = methodSpec!.LastIndexOf('/');
        if (slash <= 0 || slash == methodSpec.Length - 1)
            return Err($"method expects Service/Method, got '{methodSpec}'");
        string servicePart = methodSpec[..slash], methodPart = methodSpec[(slash + 1)..];
        if (servicePart.Contains('/') || methodPart.Contains('/'))
            return Err($"method expects Service/Method without extra slashes, got '{methodSpec}'");

        string origin = addrUri.GetLeftPart(UriPartial.Authority);
        // When service is already qualified (contains '.'), enforce --allow-path/--deny-path BEFORE any network reflection.
        if (servicePart.Contains('.'))
        {
            if (gate($"{origin}/{servicePart}/{methodPart}") is { } preRefused) return BlockErr(preRefused);
        }
        else if (dlp.CheckDenyOnly($"{origin}/{servicePart}/{methodPart}") is { } preDeny)
        {
            return BlockErr(preDeny);
        }
        if (protoset is null && dlp.CheckDenyOnly($"{origin}/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo") is { } reflDeny)
            return BlockErr(reflDeny);

        var messages = new List<string>();
        if (a.ValueKind == JsonValueKind.Object && a.TryGetProperty("data", out var data))
        {
            if (data.ValueKind == JsonValueKind.String) messages.Add(data.GetString()!);
            else if (data.ValueKind == JsonValueKind.Array)
                foreach (var item in data.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String) messages.Add(item.GetString()!);
                    else messages.Add(item.GetRawText());
                }
            else if (data.ValueKind == JsonValueKind.Object) messages.Add(data.GetRawText());
            else return Err("data must be a JSON message (string or object) or an array of them");
        }

        int maxMessages = 100;
        if (a.ValueKind == JsonValueKind.Object && a.TryGetProperty("maxMessages", out var mm))
        {
            if (mm.ValueKind != JsonValueKind.Number || !mm.TryGetInt32(out maxMessages) || maxMessages < 1)
                return Err("maxMessages expects a positive integer");
        }
        var metadata = ObjPairs(a, "metadata");
        foreach (var m in metadata)
        {
            if (m.Key.Equals("host", StringComparison.OrdinalIgnoreCase))
                return Err("metadata may not set 'host': the allow-list judges the address");
            if (HeaderValues.Problem(m.Key, m.Value) is { } valueProblem) return Err(valueProblem);
        }

        // The MCP server answers one call at a time: a gRPC server that accepts and never answers
        // would freeze every later call too, so each call has the --timeout deadline.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callCt);
        deadline.CancelAfter(TimeSpan.FromSeconds(timeout));
        bool DeadlinePassed() => deadline.IsCancellationRequested && !callCt.IsCancellationRequested;
        // A stream cut off by the deadline still returns what it delivered, marked as cut off.
        ToolResult DeadlineWithPartial(IReadOnlyList<string> received) => new(
            GrpcStreamPayload(received, 4, "DEADLINE_EXCEEDED", $"stopped after {timeout} s (--timeout); the messages received until then are listed"),
            IsError: true);
        try
        {
            var caller = new GrpcCaller(new Uri(address!), cert, transport(new TransportOptions()),
                predicates.For(new Uri(address!).Host), protoset);
            try
            {
                var discovered = caller.DiscoverAsync(deadline.Token).GetAwaiter().GetResult();
                string sourceLabel = protoset is not null ? "the descriptor set declares" : "the server advertises";
                // Never enumerate denied / non-allowlisted services in not-found or ambiguous-match errors!
                var directMatches = discovered.Where(s =>
                    s.Name.Equals(servicePart, StringComparison.Ordinal) ||
                    s.Name.EndsWith("." + servicePart, StringComparison.Ordinal)).ToList();
                if (directMatches.Count == 1 && gate($"{origin}/{directMatches[0].Name}/{methodPart}") is { } singleRefused)
                    return BlockErr(singleRefused);
                var permittedServices = discovered.Where(s => gate($"{origin}/{s.Name}/{methodPart}") is null).ToList();
                if (directMatches.Count > 1 && permittedServices.Count == 0 &&
                    gate($"{origin}/{directMatches[0].Name}/{methodPart}") is { } multiRefused)
                    return BlockErr(multiRefused);
                string service = GrpcCommand.ResolveServiceName(permittedServices, servicePart, sourceLabel);
                // Enforce --allow-path / --deny-path on the resolved HTTP/2 :path /{service}/{method} BEFORE
                // revealing available methods or invoking the RPC.
                if (gate($"{origin}/{service}/{methodPart}") is { } resolvedRefused)
                    return BlockErr(resolvedRefused);

                var svc = permittedServices.First(s => s.Name == service);
                var methodInfo = svc.Methods.FirstOrDefault(m => m.Name == methodPart);
                if (methodInfo is null)
                    return Err($"Method '{methodPart}' was not found on {service}. Methods: " +
                               (svc.Methods.Count == 0 ? "(none)" : string.Join(", ", svc.Methods.Select(m => m.Name))) + ".");

                if (!methodInfo.ClientStreaming && messages.Count > 1)
                    return Err($"{service}/{methodPart} is {GrpcCommand.KindName(false, methodInfo.ServerStreaming)} — it takes a single request message, but data carried {messages.Count}.");

                var ct = deadline.Token;
                if (!methodInfo.ClientStreaming && !methodInfo.ServerStreaming)
                {
                    var result = caller.InvokeAsync(service, methodPart, messages.Count == 1 ? messages[0] : "{}", metadata, ct)
                        .GetAwaiter().GetResult();
                    return GrpcResult(result, null);
                }
                if (!methodInfo.ClientStreaming)
                {
                    var received = new List<string>();
                    try
                    {
                        var stream = caller.InvokeStreamingAsync(service, methodPart, messages.Count == 1 ? messages[0] : "{}", metadata, ct);
                        var e = stream.GetAsyncEnumerator(ct);
                        try
                        {
                            while (received.Count < maxMessages && e.MoveNextAsync().AsTask().GetAwaiter().GetResult())
                                received.Add(e.Current);
                        }
                        finally { e.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
                    }
                    catch (GrpcStatusException ex)
                    {
                        return new ToolResult(GrpcStreamPayload(received, ex.StatusCode, ex.StatusName, ex.StatusDetail), IsError: true);
                    }
                    catch (OperationCanceledException) when (DeadlinePassed() && received.Count > 0)
                    {
                        return DeadlineWithPartial(received);
                    }
                    return new ToolResult(GrpcStreamPayload(received, 0, "OK", ""), IsError: false);
                }
                if (!methodInfo.ServerStreaming)
                {
                    var result = caller.InvokeClientStreamingAsync(service, methodPart, ToAsync(messages), metadata, ct)
                        .GetAwaiter().GetResult();
                    return GrpcResult(result, null);
                }
                var responses = new List<string>();
                try
                {
                    var duplex = caller.InvokeDuplexAsync(service, methodPart, ToAsync(messages), metadata,
                            onResponse: s => { lock (responses) responses.Add(s); return responses.Count < maxMessages; }, ct)
                        .GetAwaiter().GetResult();
                    return GrpcResult(duplex, responses);
                }
                catch (OperationCanceledException) when (DeadlinePassed() && responses.Count > 0)
                {
                    lock (responses) return DeadlineWithPartial(responses.ToList());
                }
            }
            finally { caller.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
        }
        catch (OperationCanceledException) when (DeadlinePassed())
        { return Err($"the gRPC call did not finish within {timeout} s (--timeout)"); }
        catch (CliDataException ex) { return Err(ex.Message); }
        catch (GrpcReflectionUnavailableException ex) { return Err(ex.Message); }
        catch (GrpcMethodNotFoundException ex) { return Err(ex.Message); }
        catch (GrpcUnsupportedMethodException ex) { return Err(ex.Message); }
        catch (GrpcJsonException ex) { return Err(ex.Message); }
        catch (GrpcStatusException ex) { return Err(ex.Message); }
    }

    private static ToolResult GrpcResult(GrpcCallResult result, IReadOnlyList<string>? streamed)
    {
        var payload = new JsonObject
        {
            ["statusCode"] = result.StatusCode,
            ["statusName"] = result.StatusName,
            ["elapsedMs"] = (int)result.Elapsed.TotalMilliseconds
        };
        if (result.StatusDetail.Length > 0) payload["statusDetail"] = result.StatusDetail;
        if (streamed is not null)
            payload["messages"] = new JsonArray(streamed.Select(s => ParseOrString(s)).ToArray());
        else if (result.ResponseJson.Length > 0)
            payload["message"] = ParseOrString(result.ResponseJson);
        if (result.Trailers.Count > 0)
        {
            var trailers = new JsonObject();
            foreach (var t in result.Trailers) trailers[t.Key] = t.Value;
            payload["trailers"] = trailers;
        }
        return new ToolResult(payload.ToJsonString(), IsError: result.StatusCode != 0);
    }

    private static string GrpcStreamPayload(IReadOnlyList<string> received, int statusCode, string statusName, string statusDetail)
    {
        var payload = new JsonObject
        {
            ["statusCode"] = statusCode,
            ["statusName"] = statusName,
            ["messages"] = new JsonArray(received.Select(s => ParseOrString(s)).ToArray())
        };
        if (statusDetail.Length > 0) payload["statusDetail"] = statusDetail;
        return payload.ToJsonString();
    }

    private static JsonNode ParseOrString(string json)
    {
        try { return JsonNode.Parse(json) ?? (JsonNode)json; }
        catch (JsonException) { return json; }
    }

    private static async IAsyncEnumerable<string> ToAsync(IReadOnlyList<string> messages)
    {
        foreach (var m in messages) yield return m;
        await Task.CompletedTask;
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
                            .Select(x => JsonNode.Parse(JsonSerializer.Serialize(x, CliJsonContext.Default.AssertionRule))!).ToArray()),
                        ["captures"] = new JsonArray(m.Captures
                            .Select(x => JsonNode.Parse(JsonSerializer.Serialize(x, CliJsonContext.Default.CaptureRule))!).ToArray())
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

        return resources;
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

    private static ToolResult DryRunResult(
        string action, string method, string url,
        IEnumerable<KeyValuePair<string, string>>? headers, string? body, X509Certificate2? cert)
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
                ["hasBody"] = !string.IsNullOrEmpty(body),
                ["bodyBytes"] = string.IsNullOrEmpty(body) ? 0 : Encoding.UTF8.GetByteCount(body),
                ["certSubject"] = cert?.Subject,
                ["certThumbprint"] = cert?.Thumbprint,
                ["cliPreview"] = curl.ToString()
            }
        };
        return new ToolResult(payload.ToJsonString(), IsError: false);
    }

    private static ToolResult DryRunGrpc(JsonElement a, Func<string, string?> hostGate, Func<string, string?> gate, X509Certificate2? cert)
    {
        string? address = Str(a, "address");
        string? methodSpec = Str(a, "method");
        if (string.IsNullOrWhiteSpace(address)) return Err("address is required");
        if (string.IsNullOrWhiteSpace(methodSpec)) return Err("method is required (Service/Method)");
        if (!Uri.TryCreate(address, UriKind.Absolute, out var addrUri) || addrUri.Scheme is not ("http" or "https"))
            return Err("address must be an absolute http:// or https:// URL");
        if (hostGate(address!) is { } refused) return Err(refused);
        string fullUrl = $"{addrUri.GetLeftPart(UriPartial.Authority)}/{methodSpec!.TrimStart('/')}";
        if (gate(fullUrl) is { } pathRefused) return Err(pathRefused);
        return DryRunResult("grpc_call", "POST", fullUrl, ObjPairs(a, "metadata"), null, cert);
    }

    private sealed class CallTelemetry
    {
        public bool Redacted;
        public string? PolicyBlock;
    }

    private static void TryRecordCassette(string path, ApiRequest request, ApiResponse response, McpDlpPolicy dlp, McpSessionTracker tracker, TextWriter? stderr)
    {
        try
        {
            var entry = CassetteArchive.FromExchange(0, request, response, includeSecrets: false);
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
            CassetteArchive.AppendEntry(path, entry, compress: true, includeSecrets: false, toolVersion: Version());
            tracker.RecordCassetteEntry();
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
