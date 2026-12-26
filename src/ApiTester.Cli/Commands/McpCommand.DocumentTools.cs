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
    /// <summary>Schemas, clients, recordings, the handbook and the session itself.</summary>
    private sealed partial class Session
    {
        // ---- graphql_introspect ----
        private ToolDef GraphqlIntrospectTool() => new("graphql_introspect",
            "Run standard GraphQL __schema introspection against an allowed endpoint over mTLS. Permitted under --read-only / --safe-mode.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// GraphQL endpoint URL on an allowed host"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "sdl":{"type":"boolean","description":"Render schema as GraphQL SDL text (default false)"}}}
                """u8)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                // The tool is announced as read-only, and an MCP host may run such a tool without asking:
                // no header may ask for something else, with or without --read-only.
                var headers = ObjPairs(a, "headers");
                if (!dlp.ReadOnly && headers.Find(h => SafeModePolicy.IsMethodOverride(h.Key) && !SafeModePolicy.IsSafeHttpMethod(h.Value)) is { Key: not null } asks)
                    return PolicyErr($"graphql_introspect only reads: the {asks.Key} header asks for HTTP method '{asks.Value.Trim().ToUpperInvariant()}', which is not permitted.");
                bool sdl = a.TryGetProperty("sdl", out var sdlEl) && sdlEl.ValueKind == JsonValueKind.True;
                string body = GraphQL.BuildBody(GraphQL.IntrospectionQuery, null, "IntrospectionQuery");
                var res = SendUrl("POST", url!, headers, body, "application/json",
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
        private ToolDef GraphqlQueryTool() => new("graphql_query",
            "Execute a GraphQL query (or mutation when not in --read-only / --safe-mode) against an allowed endpoint with the pinned client certificate. Supports variables, operationName, and --summarize-above distillation.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url","query"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// GraphQL endpoint URL on an allowed host"},
                  "query":{"type":"string","description":"GraphQL query or mutation document"},
                  "variables":{"description":"Optional JSON object of GraphQL variables (object or JSON string)"},
                  "operationName":{"type":"string","description":"Optional explicit GraphQL operation name"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}}}}
                """u8)!,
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
        private ToolDef ExportSdkTool() => new("export_sdk",
            "Generate a typed mTLS-ready client SDK (csharp, typescript, or python) from the launch-pinned --openapi / --cassette source or inline OpenAPI JSON. Never reads host files on behalf of the agent.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["language","source"],"properties":{
                  "language":{"type":"string","description":"csharp, typescript, or python"},
                  "source":{"type":"string","description":"pinned_openapi, pinned_cassette, or inline_openapi"},
                  "content":{"type":"string","description":"Inline OpenAPI JSON (required for inline_openapi; max 2 MiB)"}}}
                """u8)!,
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
                        default:
                            return Err("source must be pinned_openapi, pinned_cassette, or inline_openapi");
                    }
                }
                catch (Exception ex) when (ex is FormatException or JsonException)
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
                if (schema.Warnings.Count > 0)
                    payload["warnings"] = new JsonArray([.. schema.Warnings.Select(w => (JsonNode)JsonValue.Create(w)!)]);
                return new ToolResult(payload.ToJsonString(), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- cassette_inspect ----
        private ToolDef CassetteInspectTool() => new("cassette_inspect",
            "Inspect the launch-pinned .certsnap cassette (--cassette <file>) with secrets redacted. Agents cannot pass arbitrary host file paths.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"properties":{
                  "entry":{"type":"integer","description":"Optional zero-based entry index to inspect in detail"}}}
                """u8)!,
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

        // ---- wiki_search ----
        private ToolDef WikiSearchTool() => new("wiki_search",
            "Search the offline embedded certapi handbook (all chapters, CLI commands, flags, and troubleshooting guides) without network access. Returns chapter slugs, certapi://wiki/<slug> resource URIs, section headings, and matching snippets.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["query"],"properties":{
                  "query":{"type":"string","description":"Keywords, command name, or flag to search (e.g. 'diff-env', '--html-report', '400 No SSL cert')"},
                  "limit":{"type":"integer","description":"Maximum results to return (1..25, default 8)"}}}
                """u8)!,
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
        private ToolDef SessionSummaryTool() => new("session_summary",
            "Inspect live MCP session statistics: tool call counts, remaining circuit-breaker budget, recent policy blocks, DLP redaction count, audit-log hash-chain head, and recorded cassette entries.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}"""u8)!,
            _ => new ToolResult(tracker.BuildStatsJson(state, responseCache).ToJsonString(), IsError: false))
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };
    }
}
