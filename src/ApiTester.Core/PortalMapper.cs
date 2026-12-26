using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

public sealed record PortalMapOptions(
    int MaxDepth = 2,
    int MaxPages = 25,
    int MaxBodyBytes = 2 * 1024 * 1024,
    bool ProbeGetEndpoints = true,
    string? BearerToken = null,
    IReadOnlyList<KeyValuePair<string, string>>? Headers = null,
    IReadOnlyList<string>? ExcludePatterns = null);

public sealed class DiscoveredEndpoint
{
    public string Method { get; set; } = "GET";
    public string PathTemplate { get; set; } = "/";
    public string SamplePath { get; set; } = "/";
    public string Protocol { get; set; } = "http"; // http | graphql | websocket | signalr
    public string Source { get; set; } = "html"; // html | form | js | probe | mitm
    public int? ObservedStatus { get; set; }
    public string? ObservedContentType { get; set; }
    public string? CorsAllowOrigin { get; set; }
    public bool CorsAllowCredentials { get; set; }
    public List<string> SampleResponseBodies { get; } = new();

    /// <summary>The sample path is as a script writes it, with a placeholder where the running page
    /// puts a value, so it is no address by itself.</summary>
    internal bool SampleHasPlaceholders { get; set; }

    /// <summary>The site it was seen on (<c>https://api.example.com</c>), where that can be another one
    /// than the export's; null for the export's own.</summary>
    internal string? Origin { get; set; }
}

public sealed record PortalMapResult(
    string BaseOrigin,
    DateTime MappedUtc,
    int PagesVisited,
    int ScriptsScanned,
    List<DiscoveredEndpoint> Endpoints)
{
    /// <summary>Why the start page itself gave nothing to map: it could not be fetched, answered with
    /// an error, or redirects to where the crawl does not go. Null when it was read.</summary>
    internal string? StartProblem { get; init; }

    /// <summary>Further pages and scripts that could not be fetched, each with the reason.</summary>
    internal IReadOnlyList<string> Unfetched { get; init; } = Array.Empty<string>();
}

/// <summary>Autonomous legacy-portal reverse engineer: crawls an authenticated (mTLS/bearer) portal
/// strictly within its same-origin boundary (no off-origin redirects or protocol-relative escapes),
/// extracts REST/GraphQL/WebSocket/SignalR endpoints from HTML forms, links, and JS bundles,
/// optionally probes safe read-only GET endpoints to infer OpenAPI 3.1 JSON Schemas &amp; CORS
/// posture, and exports OpenAPI 3.1, AppState-compatible certapi collections, and Markdown docs.</summary>
public static class PortalMapper
{
    private static readonly string[] DefaultUnsafeGetTokens =
    {
        "logout", "log-out", "logoff", "signout", "sign-out", "signoff",
        "delete", "remove", "destroy", "revoke", "purge", "reset"
    };

    public static string SerializeJson(PortalMapResult result) =>
        ReportWriter.Write(result, ReportJson.PortalMap, indented: true);

    public static async Task<PortalMapResult> MapAsync(
        ApiClient client,
        string startUrl,
        X509Certificate2? clientCert,
        TransportOptions transport,
        PortalMapOptions? options = null,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(startUrl, UriKind.Absolute, out var startUri) ||
            (startUri.Scheme != "http" && startUri.Scheme != "https"))
            throw new ArgumentException($"Portal start URL must be an absolute http(s) URL, got '{startUrl}'.", nameof(startUrl));

        options ??= new PortalMapOptions();
        int maxDepth = Math.Clamp(options.MaxDepth, 0, 5);
        int maxPages = Math.Clamp(options.MaxPages, 1, 200);
        int maxBodyBytes = Math.Clamp(options.MaxBodyBytes, 16 * 1024, 16 * 1024 * 1024);

        // Enforce same-origin boundary strictly: never follow off-origin redirects with client
        // certificates or custom headers, and cap downloaded body size at the transport layer.
        var safeTransport = transport with
        {
            Retries = 0,
            FollowRedirects = false,
            MaxResponseBytes = maxBodyBytes
        };

        string origin = startUri.GetLeftPart(UriPartial.Authority);
        var baseHeaders = new List<KeyValuePair<string, string>>();
        if (options.Headers is not null) baseHeaders.AddRange(options.Headers);
        if (!string.IsNullOrWhiteSpace(options.BearerToken) &&
            !baseHeaders.Any(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)))
            baseHeaders.Add(new("Authorization", "Bearer " + options.BearerToken.Trim()));

        var visitedPages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var visitedScripts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(Uri Uri, int Depth)>();
        queue.Enqueue((StripFragment(startUri), 0));

        var endpoints = new Dictionary<string, DiscoveredEndpoint>(StringComparer.OrdinalIgnoreCase);
        int pagesVisited = 0;
        int scriptsScanned = 0;
        string? startProblem = null;
        var unfetched = new List<string>();

        while (queue.Count > 0 && pagesVisited < maxPages && !ct.IsCancellationRequested)
        {
            var (current, depth) = queue.Dequeue();
            string pageKey = current.GetLeftPart(UriPartial.Path);
            if (!visitedPages.Add(pageKey)) continue;
            if (!IsSameOrigin(startUri, current)) continue;
            if (depth > 0 && IsExcludedPath(current.PathAndQuery, options.ExcludePatterns)) continue;

            var resp = await client.SendAsync(
                new ApiRequest { Method = HttpMethod.Get, Url = current.AbsoluteUri, Headers = baseHeaders },
                clientCert, safeTransport, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
            if (resp.Error is not null)
            {
                if (depth == 0) startProblem = $"[{resp.Error.Kind}]: {resp.Error.Message}";
                else unfetched.Add($"{current.AbsolutePath}: {resp.Error.Message}");
                continue;
            }
            pagesVisited++;
            if (depth == 0 && resp.StatusCode >= 400)
                startProblem = $"[HttpStatus]: the server answered {resp.StatusCode} {resp.ReasonPhrase}".TrimEnd();

            // Follow redirects ONLY when Location resolves to the exact same origin!
            if (resp.StatusCode is >= 300 and < 400)
            {
                string? loc = resp.Headers.FirstOrDefault(h => h.Key.Equals("Location", StringComparison.OrdinalIgnoreCase)).Value;
                if (!string.IsNullOrWhiteSpace(loc) && depth < maxDepth &&
                    TryResolveSameOrigin(startUri, current, loc, out var redirectUri) &&
                    !IsExcludedPath(redirectUri.PathAndQuery, options.ExcludePatterns))
                {
                    queue.Enqueue((StripFragment(redirectUri), depth + 1));
                }
                else if (depth == 0)
                {
                    startProblem = "[Redirect]: it redirects to " +
                        (string.IsNullOrWhiteSpace(loc) ? "nowhere (no Location)"
                            : ApiResponse.PrintableText(MarkdownSecrets.RedactUrl(loc)) + (maxDepth == 0
                                ? ", which --depth 0 does not follow"
                                : ", which is not followed: only pages of the same origin are, and none that look like a sign-out or an excluded path"));
                }
                continue;
            }

            string contentType = resp.ContentType ?? "";
            int len = Math.Min(resp.Body.Length, maxBodyBytes);
            string text = Encoding.UTF8.GetString(resp.Body, 0, len);

            if (contentType.Contains("json", StringComparison.OrdinalIgnoreCase))
            {
                RecordEndpoint(endpoints, "GET", current.AbsolutePath, "http", "probe",
                    resp.StatusCode, contentType, text, resp.Headers);
                continue;
            }

            if (contentType.Contains("html", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<html", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<script", StringComparison.OrdinalIgnoreCase))
            {
                Uri pageBase = current;
                try { pageBase = LinkExtractor.BaseOfPage(text, current); }
                catch (RegexMatchTimeoutException) { }
                try
                {
                    ExtractFromHtml(startUri, current, pageBase, text, depth, maxDepth, options.ExcludePatterns, queue, endpoints);
                    foreach (Match m in InlineScriptRegex().Matches(text))
                        ExtractFromScript(startUri, m.Groups[1].Value, endpoints);
                }
                catch (RegexMatchTimeoutException) { /* skip pathological HTML/script without aborting crawl */ }

                MatchCollection scriptMatches;
                try { scriptMatches = ScriptSrcRegex().Matches(text); }
                catch (RegexMatchTimeoutException) { continue; }
                foreach (Match m in scriptMatches)
                {
                    string src = Attribute(m).Trim();
                    if (!TryResolveSameOrigin(startUri, pageBase, src, out var scriptUri)) continue;
                    string sKey = scriptUri.GetLeftPart(UriPartial.Path);
                    if (!visitedScripts.Add(sKey)) continue;
                    if (scriptsScanned >= maxPages * 2) break;

                    var jsResp = await client.SendAsync(
                        new ApiRequest { Method = HttpMethod.Get, Url = scriptUri.AbsoluteUri, Headers = baseHeaders },
                        clientCert, safeTransport, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
                    if (jsResp.Error is not null) unfetched.Add($"{scriptUri.AbsolutePath}: {jsResp.Error.Message}");
                    if (jsResp.Error is null && jsResp.IsSuccess)
                    {
                        scriptsScanned++;
                        int jsLen = Math.Min(jsResp.Body.Length, maxBodyBytes);
                        string jsText = Encoding.UTF8.GetString(jsResp.Body, 0, jsLen);
                        try { ExtractFromScript(startUri, jsText, endpoints); }
                        catch (RegexMatchTimeoutException) { }
                    }
                }
            }
            else if (contentType.Contains("javascript", StringComparison.OrdinalIgnoreCase))
            {
                scriptsScanned++;
                try { ExtractFromScript(startUri, text, endpoints); }
                catch (RegexMatchTimeoutException) { }
            }
        }

        // Optional safe read-only GET probe of discovered same-origin HTTP endpoints.
        if (options.ProbeGetEndpoints)
        {
            var probeTargets = endpoints.Values
                .Where(e => e.Protocol == "http" && e.Method == "GET" &&
                            e.ObservedStatus is null && !e.SampleHasPlaceholders && !e.SamplePath.Contains('{') &&
                            !IsExcludedPath(e.SamplePath, options.ExcludePatterns))
                .Take(maxPages)
                .ToList();
            foreach (var ep in probeTargets)
            {
                if (ct.IsCancellationRequested) break;
                if (!TryResolveSameOrigin(startUri, startUri, ep.SamplePath, out var probeUri))
                    continue;
                var probeHeaders = new List<KeyValuePair<string, string>>(baseHeaders)
                {
                    new("Origin", origin)
                };
                var resp = await client.SendAsync(
                    new ApiRequest { Method = HttpMethod.Get, Url = probeUri.AbsoluteUri, Headers = probeHeaders },
                    clientCert, safeTransport, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
                if (resp.Error is not null) continue;
                ep.ObservedStatus = resp.StatusCode;
                ep.ObservedContentType = resp.ContentType;
                ApplyCorsHeaders(ep, resp.Headers);
                if (resp.Body.Length > 0 && resp.Body.Length <= maxBodyBytes &&
                    (resp.ContentType ?? "").Contains("json", StringComparison.OrdinalIgnoreCase))
                {
                    ep.SampleResponseBodies.Add(Encoding.UTF8.GetString(resp.Body));
                }
            }
        }

        var ordered = endpoints.Values
            .OrderBy(e => e.PathTemplate, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.Method, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new PortalMapResult(RedactOrigin(origin), DateTime.UtcNow, pagesVisited, scriptsScanned, ordered)
        {
            StartProblem = startProblem,
            Unfetched = unfetched
        };
    }

    /// <summary>Builds a valid OpenAPI 3.1.0 JSON specification from discovered endpoints and their
    /// observed JSON response bodies (100% Native AOT safe via <see cref="Utf8JsonWriter"/>).</summary>
    public static string BuildOpenApi31Json(string title, string serverOrigin, IReadOnlyList<DiscoveredEndpoint> endpoints)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("openapi", "3.1.0");
            w.WriteStartObject("info");
            w.WriteString("title", title);
            w.WriteString("version", "1.0.0");
            w.WriteEndObject();

            w.WriteStartArray("servers");
            w.WriteStartObject();
            w.WriteString("url", RedactOrigin(serverOrigin));
            w.WriteEndObject();
            w.WriteEndArray();

            w.WriteStartObject("paths");
            foreach (var group in endpoints.GroupBy(e => e.PathTemplate, StringComparer.OrdinalIgnoreCase))
            {
                w.WritePropertyName(group.Key);
                w.WriteStartObject();
                var emittedMethods = new HashSet<string>(StringComparer.Ordinal);
                foreach (var ep in group)
                {
                    string method = OperationKey(ep);
                    if (!emittedMethods.Add(method)) continue;

                    w.WritePropertyName(method);
                    w.WriteStartObject();
                    w.WriteString("summary", $"{ep.Method} {ep.PathTemplate} ({ep.Protocol})");
                    if (ep.Protocol != "http")
                        w.WriteString("x-certapi-protocol", ep.Protocol);

                    // Every site that answers this path, unless that is the document's own alone.
                    var origins = group.Where(e => OperationKey(e) == method).Select(e => e.Origin ?? serverOrigin)
                        .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    if (origins.Count > 1 || !origins[0].Equals(serverOrigin, StringComparison.OrdinalIgnoreCase))
                    {
                        w.WriteStartArray("servers");
                        foreach (string origin in origins)
                        {
                            w.WriteStartObject();
                            w.WriteString("url", RedactOrigin(origin));
                            w.WriteEndObject();
                        }
                        w.WriteEndArray();
                    }

                    var paramNames = ExtractTemplateParams(ep.PathTemplate);
                    if (paramNames.Count > 0)
                    {
                        w.WriteStartArray("parameters");
                        foreach (string p in paramNames)
                        {
                            w.WriteStartObject();
                            w.WriteString("name", p);
                            w.WriteString("in", "path");
                            w.WriteBoolean("required", true);
                            w.WriteStartObject("schema");
                            w.WriteString("type", "string");
                            w.WriteEndObject();
                            w.WriteEndObject();
                        }
                        w.WriteEndArray();
                    }

                    string statusKey = (ep.ObservedStatus ?? 200).ToString();
                    w.WriteStartObject("responses");
                    w.WritePropertyName(statusKey);
                    w.WriteStartObject();
                    w.WriteString("description", $"Observed via {ep.Source}");
                    if (ep.SampleResponseBodies.Count > 0)
                    {
                        var schema = InferSchemaFromSamples(ep.SampleResponseBodies);
                        if (schema is not null)
                        {
                            w.WriteStartObject("content");
                            w.WritePropertyName("application/json");
                            w.WriteStartObject();
                            w.WritePropertyName("schema");
                            schema.WriteTo(w);
                            w.WriteEndObject();
                            w.WriteEndObject();
                        }
                    }
                    w.WriteEndObject();
                    w.WriteEndObject();

                    w.WriteEndObject();
                }
                w.WriteEndObject();
            }
            w.WriteEndObject();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>The name an endpoint's method has in an OpenAPI path; one that has none is listed as get.</summary>
    private static string OperationKey(DiscoveredEndpoint ep) =>
        ep.Method.ToLowerInvariant() is "get" or "post" or "put" or "patch" or "delete" or "head" or "options" or "trace"
            ? ep.Method.ToLowerInvariant() : "get";

    /// <summary>Builds a ready-to-run <see cref="AppState"/> workspace collection JSON directly
    /// consumable by <c>AppState.LoadFrom</c> and <c>certapi run --all --workspace &lt;file&gt;</c>.
    /// Endpoints of several sites get a folder for each site.</summary>
    public static string BuildCollectionJson(string collectionName, string serverOrigin, IReadOnlyList<DiscoveredEndpoint> endpoints)
    {
        var state = new AppState { SchemaVersion = AppState.CurrentSchemaVersion };
        var folder = new CollectionNode
        {
            Id = Guid.NewGuid().ToString("N")[..12],
            Name = collectionName,
            IsFolder = true
        };
        var sites = new Dictionary<string, CollectionNode>(StringComparer.OrdinalIgnoreCase);
        bool severalSites = endpoints.Select(e => e.Origin ?? serverOrigin).Distinct(StringComparer.OrdinalIgnoreCase).Skip(1).Any();
        foreach (var ep in endpoints.Where(e => e.Protocol is "http" or "graphql"))
        {
            string origin = RedactOrigin(ep.Origin ?? serverOrigin).TrimEnd('/');
            var parent = folder;
            if (severalSites && !sites.TryGetValue(origin, out parent!))
            {
                // The address without its slashes: a '/' in a name would have to be escaped in a path.
                bool plainHttp = origin.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
                string site = origin[(origin.IndexOf("://", StringComparison.Ordinal) + "://".Length)..];
                sites[origin] = parent = new CollectionNode
                {
                    Id = Guid.NewGuid().ToString("N")[..12],
                    Name = plainHttp ? site + " (http)" : site,
                    IsFolder = true
                };
                folder.Children.Add(parent);
            }
            var req = new RequestModel
            {
                Method = ep.Method,
                BaseUrl = origin,
                Path = ep.SampleHasPlaceholders ? RequestPath(ep.SamplePath) : AsWritten(ep.SamplePath)
            };
            if (ep.ObservedStatus is { } sc)
            {
                req.Assertions.Add(new AssertionRule
                {
                    Enabled = true,
                    Target = AssertTarget.Status,
                    Op = AssertOp.Equals,
                    Value = sc.ToString()
                });
            }
            parent.Children.Add(new CollectionNode
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                Name = $"{ep.Method} {ep.PathTemplate}",
                IsFolder = false,
                Request = req
            });
        }
        state.Collections.Add(folder);
        return state.ToJson(indented: true);
    }

    /// <summary>Builds an Obsidian/Markdown API inventory report with safely escaped frontmatter,
    /// endpoint matrix, CORS summary, and a Mermaid architecture flowchart.</summary>
    public static string BuildMarkdownDocs(PortalMapResult result)
    {
        string safeOrigin = SanitizeSingleLine(RedactOrigin(result.BaseOrigin));
        var sb = new StringBuilder();
        sb.AppendLine("---");
        sb.AppendLine($"title: \"API Map — {EscapeYamlQuoted(safeOrigin)}\"");
        sb.AppendLine($"mapped_utc: \"{result.MappedUtc:O}\"");
        sb.AppendLine($"endpoints: {result.Endpoints.Count}");
        sb.AppendLine("---");
        sb.AppendLine();
        sb.AppendLine($"# Portal API Inventory: `{EscapeMdCell(safeOrigin)}`");
        sb.AppendLine();
        sb.AppendLine($"- **Pages crawled:** {result.PagesVisited}");
        sb.AppendLine($"- **Scripts scanned:** {result.ScriptsScanned}");
        sb.AppendLine($"- **Endpoints discovered:** {result.Endpoints.Count}");
        sb.AppendLine();
        sb.AppendLine("## Discovered Endpoints");
        sb.AppendLine();
        sb.AppendLine("| Method | Path Template | Protocol | Source | Status | CORS Origin |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var ep in result.Endpoints)
        {
            string status = ep.ObservedStatus?.ToString() ?? "—";
            string cors = string.IsNullOrEmpty(ep.CorsAllowOrigin)
                ? "—"
                : ep.CorsAllowCredentials ? $"{ep.CorsAllowOrigin} (cred)" : ep.CorsAllowOrigin;
            sb.AppendLine($"| `{EscapeMdCell(ep.Method)}` | `{EscapeMdCell(ep.PathTemplate)}` | {EscapeMdCell(ep.Protocol)} | {EscapeMdCell(ep.Source)} | {status} | {EscapeMdCell(cors)} |");
        }
        sb.AppendLine();
        sb.AppendLine("## Surface Map");
        sb.AppendLine();
        sb.AppendLine("```mermaid");
        sb.AppendLine("flowchart LR");
        sb.AppendLine($"  portal[\"{EscapeMermaidLabel(safeOrigin)}\"]");
        int idx = 0;
        foreach (var ep in result.Endpoints.Take(25))
        {
            idx++;
            string label = EscapeMermaidLabel($"{ep.Method} {ep.PathTemplate}");
            sb.AppendLine($"  portal --> ep{idx}[\"{label}\"]");
        }
        sb.AppendLine("```");
        return sb.ToString();
    }

    /// <summary>Normalizes dynamic path segments (integers, UUIDs, 24-hex ObjectIds, JS template
    /// expressions <c>${id}</c>, and Express-style <c>:id</c>) into OpenAPI path templates.</summary>
    public static string NormalizePathTemplate(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return "/";
        string path = WithoutQuery(rawPath).Trim();
        if (!path.StartsWith('/')) path = "/" + path;
        string[] segs = SplitSegments(path);
        return segs.Length == 0 ? "/" : "/" + string.Join('/', Parameterize(segs, "{", "}", concreteToo: true));
    }

    /// <summary>A path from a script as a saved request sends it: what the page fills in becomes a
    /// variable with the name the OpenAPI template gives it, and everything else stays as written.</summary>
    internal static string RequestPath(string samplePath)
    {
        string[] segs = SplitSegments(samplePath);
        string path = "/" + string.Join('/', Parameterize(segs, "{{", "}}", concreteToo: false));
        return samplePath.EndsWith('/') && segs.Length > 0 ? path + "/" : path;
    }

    /// <summary>Braces as they go over the wire. A page's own <c>{{…}}</c> would be a variable in a saved
    /// request, and <c>{{env:NAME}}</c> one that sends the site an environment variable.</summary>
    private static string AsWritten(string path) => path.Replace("{{", "%7B%7B").Replace("}}", "%7D%7D");

    /// <summary>The variables in the requests <see cref="BuildCollectionJson"/> writes.</summary>
    internal static IReadOnlyList<string> CollectionVariables(IReadOnlyList<DiscoveredEndpoint> endpoints) =>
        endpoints.Where(e => e.SampleHasPlaceholders && e.Protocol is "http" or "graphql")
            .SelectMany(e => VariableResolver.Resolve(RequestPath(e.SamplePath), new Dictionary<string, string>()).Unresolved)
            .Distinct(StringComparer.Ordinal)
            .ToList();

    /// <summary>Segments with each dynamic part replaced by a numbered parameter. The numbers count
    /// every dynamic segment, so the same path gets the same names with and without
    /// <paramref name="concreteToo"/>, which also replaces real identifiers.</summary>
    private static string[] Parameterize(string[] segments, string open, string close, bool concreteToo)
    {
        int count = 0;
        string Next() => open + (++count == 1 ? "id" : "id" + count) + close;
        // In a saved request, only what is put in here may be a variable.
        string Text(string s) => open == "{{" ? AsWritten(s) : s;
        var result = new string[segments.Length];
        for (int i = 0; i < segments.Length; i++)
        {
            string s = segments[i];
            if (s.StartsWith('{') && s.IndexOf('}') == s.Length - 1)
                result[i] = open == "{{" && s[1..^1].Any(c => !char.IsLetterOrDigit(c) && c is not ('_' or '-' or '.')) ? Next() : open + s[1..^1] + close;
            else if (s.Length > 1 && s[0] == ':') result[i] = Next();
            else if (IsDynamicSegment(s))
            {
                string name = Next();
                result[i] = concreteToo ? name : Text(s);
            }
            else
            {
                var sb = new StringBuilder();
                int at = 0;
                for (int start; (start = s.IndexOf("${", at, StringComparison.Ordinal)) >= 0;)
                {
                    sb.Append(Text(s[at..start])).Append(Next());
                    at = EndOfExpression(s, start);
                }
                result[i] = sb.Append(Text(s[at..])).ToString();
            }
        }
        return result;
    }

    /// <summary>The path without its query and fragment. A '?' inside <c>${a ? b : c}</c> belongs to
    /// the expression.</summary>
    private static string WithoutQuery(string raw)
    {
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '$' && i + 1 < raw.Length && raw[i + 1] == '{') i = EndOfExpression(raw, i) - 1;
            else if (raw[i] is '?' or '#') return raw[..i];
        }
        return raw;
    }

    private static string[] SplitSegments(string path)
    {
        var segments = new List<string>();
        int from = 0;
        for (int i = 0; i <= path.Length; i++)
        {
            if (i < path.Length && path[i] == '$' && i + 1 < path.Length && path[i + 1] == '{') { i = EndOfExpression(path, i) - 1; continue; }
            if (i < path.Length && path[i] != '/') continue;
            if (i > from) segments.Add(path[from..i]);
            from = i + 1;
        }
        return segments.ToArray();
    }

    /// <summary>Just past the '}' that closes the <c>${</c> at <paramref name="start"/>, or the end of
    /// the text when nothing does.</summary>
    private static int EndOfExpression(string text, int start)
    {
        int depth = 0;
        for (int i = start + 1; i < text.Length; i++)
        {
            if (text[i] == '{') depth++;
            else if (text[i] == '}' && --depth == 0) return i + 1;
        }
        return text.Length;
    }

    /// <summary>Infers an OpenAPI 3.1 JSON Schema from one or more JSON response bodies, including
    /// nullable <c>["type", "null"]</c> unions and string format detection.</summary>
    public static JsonObject? InferSchemaFromSamples(IEnumerable<string> jsonSamples)
    {
        JsonObject? merged = null;
        foreach (string sample in jsonSamples)
        {
            try
            {
                using var doc = JsonDocument.Parse(sample);
                var current = InferElement(doc.RootElement, 0);
                merged = merged is null ? current : MergeSchemas(merged, current);
            }
            catch { /* skip malformed JSON samples */ }
        }
        return merged;
    }

    private static JsonObject InferElement(JsonElement el, int depth)
    {
        if (depth > 8) return new JsonObject { ["type"] = "object" };
        switch (el.ValueKind)
        {
            case JsonValueKind.Null:
                return new JsonObject { ["type"] = "null" };
            case JsonValueKind.True:
            case JsonValueKind.False:
                return new JsonObject { ["type"] = "boolean" };
            case JsonValueKind.Number:
                return new JsonObject { ["type"] = el.TryGetInt64(out _) ? "integer" : "number" };
            case JsonValueKind.String:
            {
                var obj = new JsonObject { ["type"] = "string" };
                string s = el.GetString() ?? "";
                if (Guid.TryParse(s, out _)) obj["format"] = "uuid";
                else if (DateTimeOffset.TryParse(s, out _) && s.Contains('T') && s.Length >= 19) obj["format"] = "date-time";
                else if (s.Contains('@') && s.Contains('.') && !s.Contains(' ')) obj["format"] = "email";
                else if (Uri.TryCreate(s, UriKind.Absolute, out var u) && u.Scheme is "http" or "https") obj["format"] = "uri";
                return obj;
            }
            case JsonValueKind.Array:
            {
                var obj = new JsonObject { ["type"] = "array" };
                JsonObject? itemSchema = null;
                int count = 0;
                foreach (var item in el.EnumerateArray())
                {
                    var cur = InferElement(item, depth + 1);
                    itemSchema = itemSchema is null ? cur : MergeSchemas(itemSchema, cur);
                    if (++count >= 25) break;
                }
                obj["items"] = itemSchema ?? new JsonObject { ["type"] = "object" };
                return obj;
            }
            case JsonValueKind.Object:
            {
                var obj = new JsonObject { ["type"] = "object" };
                var props = new JsonObject();
                foreach (var p in el.EnumerateObject())
                    props[p.Name] = InferElement(p.Value, depth + 1);
                obj["properties"] = props;
                return obj;
            }
            default:
                return new JsonObject { ["type"] = "string" };
        }
    }

    private static JsonObject MergeSchemas(JsonObject a, JsonObject b)
    {
        var types = new HashSet<string>(StringComparer.Ordinal);
        CollectTypes(a["type"], types);
        CollectTypes(b["type"], types);
        if (types.Contains("integer") && types.Contains("number")) types.Remove("integer");

        var merged = new JsonObject();
        if (types.Count == 1) merged["type"] = types.First();
        else
        {
            var arr = new JsonArray();
            foreach (string t in types.OrderBy(t => t == "null" ? 1 : 0).ThenBy(t => t, StringComparer.Ordinal))
                arr.Add((JsonNode?)JsonValue.Create(t));
            merged["type"] = arr;
        }

        if (a["format"]?.GetValue<string>() is { } fmtA && fmtA == b["format"]?.GetValue<string>())
            merged["format"] = fmtA;

        if (a["properties"] is JsonObject || b["properties"] is JsonObject)
        {
            var mProps = new JsonObject();
            if (a["properties"] is JsonObject pa)
                foreach (var kv in pa) mProps[kv.Key] = kv.Value?.DeepClone();
            if (b["properties"] is JsonObject pb)
            {
                foreach (var kv in pb)
                {
                    if (mProps[kv.Key] is JsonObject existing && kv.Value is JsonObject incoming)
                        mProps[kv.Key] = MergeSchemas(existing, incoming);
                    else if (mProps[kv.Key] is null)
                        mProps[kv.Key] = kv.Value?.DeepClone();
                }
            }
            merged["properties"] = mProps;
        }

        if (a["items"] is JsonObject ia && b["items"] is JsonObject ib)
            merged["items"] = MergeSchemas(ia, ib);
        else if (a["items"] is JsonObject onlyA)
            merged["items"] = onlyA.DeepClone();
        else if (b["items"] is JsonObject onlyB)
            merged["items"] = onlyB.DeepClone();

        return merged;
    }

    private static void CollectTypes(JsonNode? node, HashSet<string> types)
    {
        if (node is JsonValue v && v.TryGetValue<string>(out var s)) types.Add(s);
        else if (node is JsonArray arr)
        {
            foreach (var item in arr)
                if (item is JsonValue iv && iv.TryGetValue<string>(out var s2)) types.Add(s2);
        }
    }

    private static void ExtractFromHtml(
        Uri startUri, Uri current, Uri pageBase, string html, int depth, int maxDepth,
        IReadOnlyList<string>? excludePatterns,
        Queue<(Uri, int)> queue,
        Dictionary<string, DiscoveredEndpoint> endpoints)
    {
        if (depth < maxDepth)
        {
            foreach (Match m in HrefRegex().Matches(html))
            {
                string href = Attribute(m).Trim();
                if (href.StartsWith('#') || href.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
                    href.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)) continue;
                if (!TryResolveSameOrigin(startUri, pageBase, href, out var next)) continue;
                if (IsStaticAsset(next.AbsolutePath) || IsExcludedPath(next.PathAndQuery, excludePatterns)) continue;
                queue.Enqueue((StripFragment(next), depth + 1));
            }
        }

        foreach (Match m in FormRegex().Matches(html))
        {
            string tag = m.Value;
            // Without an action a form goes to the page itself, whatever its base address is.
            string action = AttrValue(tag, "action") is { } given && given.Trim().Length > 0 ? given : current.AbsoluteUri;
            // Per HTML spec, <form> defaults to GET when method attribute is omitted.
            string method = (AttrValue(tag, "method") ?? "GET").ToUpperInvariant();
            if (TryResolveSameOrigin(startUri, pageBase, action, out var formUri))
                RecordEndpoint(endpoints, method, formUri.AbsolutePath, "http", "form");
        }
    }

    private static void ExtractFromScript(Uri startUri, string js, Dictionary<string, DiscoveredEndpoint> endpoints)
    {
        foreach (Match m in FetchStartRegex().Matches(js))
        {
            string rawUrl = m.Groups[1].Value;
            string method = ExtractFetchMethod(js, m.Index + m.Length);
            AddExtractedUrl(startUri, method, rawUrl, "js", endpoints);
        }

        foreach (Match m in AxiosRegex().Matches(js))
        {
            string method = m.Groups[1].Value.ToUpperInvariant();
            string rawUrl = m.Groups[2].Value;
            AddExtractedUrl(startUri, method, rawUrl, "js", endpoints);
        }

        foreach (Match m in XhrOpenRegex().Matches(js))
        {
            string method = m.Groups[1].Value.ToUpperInvariant();
            string rawUrl = m.Groups[2].Value;
            AddExtractedUrl(startUri, method, rawUrl, "js", endpoints);
        }

        foreach (Match m in WebSocketRegex().Matches(js))
        {
            string rawUrl = m.Groups[1].Value;
            if (TryExtractPath(startUri, rawUrl, allowWs: true, out string path))
                RecordEndpoint(endpoints, "GET", path, "websocket", "js");
        }

        foreach (Match m in SignalRRegex().Matches(js))
        {
            string rawUrl = m.Groups[1].Value;
            if (TryExtractPath(startUri, rawUrl, allowWs: true, out string path))
                RecordEndpoint(endpoints, "POST", path, "signalr", "js");
        }
    }

    /// <summary>Scans the optional second object argument of <c>fetch(url, { ... })</c> with
    /// balanced-brace tracking so nested objects like <c>headers: { ... }</c> before
    /// <c>method: 'POST'</c> are parsed accurately.</summary>
    private static string ExtractFetchMethod(string js, int pos)
    {
        int i = pos;
        int limit = Math.Min(js.Length, pos + 512);
        while (i < limit && char.IsWhiteSpace(js[i])) i++;
        if (i >= limit || js[i] != ',') return "GET";
        i++;
        while (i < limit && char.IsWhiteSpace(js[i])) i++;
        if (i >= limit || js[i] != '{') return "GET";

        int start = i;
        int depth = 0;
        for (; i < limit; i++)
        {
            if (js[i] == '{') depth++;
            else if (js[i] == '}')
            {
                depth--;
                if (depth == 0) { i++; break; }
            }
        }
        string opts = js[start..i];
        var mm = MethodPropRegex().Match(opts);
        return mm.Success ? mm.Groups[1].Value.ToUpperInvariant() : "GET";
    }

    private static void AddExtractedUrl(Uri startUri, string method, string rawUrl, string source,
        Dictionary<string, DiscoveredEndpoint> endpoints)
    {
        if (!TryExtractPath(startUri, rawUrl, allowWs: false, out string path)) return;
        string proto = path.Contains("/graphql", StringComparison.OrdinalIgnoreCase) ? "graphql" : "http";
        RecordEndpoint(endpoints, method, path, proto, source);
    }

    public static void RecordEndpoint(
        Dictionary<string, DiscoveredEndpoint> endpoints,
        string method, string samplePath, string protocol, string source,
        int? status = null, string? contentType = null, string? body = null,
        IReadOnlyList<KeyValuePair<string, string>>? headers = null)
    {
        string normMethod = string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim().ToUpperInvariant();
        string cleanSample = WithoutQuery(samplePath).Trim();
        if (cleanSample.StartsWith("//", StringComparison.Ordinal) || cleanSample.Contains('\\')) return;
        if (!cleanSample.StartsWith('/')) cleanSample = "/" + cleanSample;
        string template = NormalizePathTemplate(cleanSample);
        // Only a script writes a path with placeholders; ':batch' in a real request's path is itself.
        bool placeholders = source == "js" && !RequestPath(cleanSample).Equals(cleanSample, StringComparison.Ordinal);
        string key = $"{normMethod} {template}";
        if (endpoints.TryGetValue(key, out var ep))
        {
            // A path with a real identifier in it can be sent as it is, so it is the better sample.
            if (ep.SampleHasPlaceholders && !placeholders)
            {
                ep.SamplePath = cleanSample;
                ep.SampleHasPlaceholders = false;
            }
        }
        else
        {
            ep = new DiscoveredEndpoint
            {
                Method = normMethod,
                PathTemplate = template,
                SamplePath = cleanSample,
                SampleHasPlaceholders = placeholders,
                Protocol = protocol,
                Source = source
            };
            endpoints[key] = ep;
        }
        if (status is not null) ep.ObservedStatus ??= status;
        if (!string.IsNullOrEmpty(contentType)) ep.ObservedContentType ??= contentType;
        if (headers is not null) ApplyCorsHeaders(ep, headers);
        if (!string.IsNullOrWhiteSpace(body) && ep.SampleResponseBodies.Count < 8)
            ep.SampleResponseBodies.Add(body);
    }

    private static void ApplyCorsHeaders(DiscoveredEndpoint ep, IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        foreach (var h in headers)
        {
            if (h.Key.Equals("Access-Control-Allow-Origin", StringComparison.OrdinalIgnoreCase))
                ep.CorsAllowOrigin = h.Value;
            else if (h.Key.Equals("Access-Control-Allow-Credentials", StringComparison.OrdinalIgnoreCase) &&
                     h.Value.Equals("true", StringComparison.OrdinalIgnoreCase))
                ep.CorsAllowCredentials = true;
        }
    }

    internal static bool TryExtractPath(Uri startUri, string raw, bool allowWs, out string path)
    {
        path = "/";
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string trimmed = raw.Trim();
        // Block protocol-relative URLs (//evil.com/...) and backslash tricks (/\evil.com/...)!
        if (trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.Contains('\\'))
            return false;
        if (trimmed.StartsWith('/'))
        {
            path = WithoutQuery(trimmed);
            return path.Length > 1 || path == "/";
        }
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var u))
        {
            if (u.Scheme is "http" or "https")
            {
                if (!IsSameOrigin(startUri, u)) return false;
                path = PathAsWritten(trimmed, u);
                return true;
            }
            if (allowWs && u.Scheme is "ws" or "wss")
            {
                bool sameHost = u.Host.Equals(startUri.Host, StringComparison.OrdinalIgnoreCase);
                if (!sameHost) return false;
                path = PathAsWritten(trimmed, u);
                return true;
            }
            return false;
        }
        return false;
    }

    /// <summary>The path of an absolute URL. <see cref="Uri"/> escapes the braces of a
    /// <c>${id}</c>, which would hide the placeholder.</summary>
    private static string PathAsWritten(string url, Uri parsed)
    {
        if (!url.Contains("${", StringComparison.Ordinal)) return parsed.AbsolutePath;
        int slash = url.IndexOf('/', url.IndexOf("//", StringComparison.Ordinal) + 2);
        return slash < 0 ? "/" : WithoutQuery(url[slash..]);
    }

    internal static bool TryResolveSameOrigin(Uri startUri, Uri current, string href, out Uri resolved)
    {
        resolved = startUri;
        if (string.IsNullOrWhiteSpace(href)) return false;
        string trimmed = href.Trim();
        if (trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.Contains('\\')) return false;
        if (!Uri.TryCreate(current, trimmed, out var u)) return false;
        if (!IsSameOrigin(startUri, u)) return false;
        resolved = u;
        return true;
    }

    private static bool IsSameOrigin(Uri a, Uri b) =>
        a.Scheme.Equals(b.Scheme, StringComparison.OrdinalIgnoreCase) &&
        a.Host.Equals(b.Host, StringComparison.OrdinalIgnoreCase) &&
        a.Port == b.Port;

    internal static bool IsExcludedPath(string pathAndQuery, IReadOnlyList<string>? userExcludes)
    {
        string decoded;
        try { decoded = Uri.UnescapeDataString(pathAndQuery); }
        catch { decoded = pathAndQuery; }

        int qIdx = decoded.IndexOf('?');
        string path = qIdx >= 0 ? decoded[..qIdx] : decoded;
        string query = qIdx >= 0 ? decoded[(qIdx + 1)..] : "";

        foreach (string token in DefaultUnsafeGetTokens)
        {
            if (path.Contains("/" + token, StringComparison.OrdinalIgnoreCase))
                return true;
            if (query.Length > 0 && QueryContainsToken(query, token))
                return true;
        }
        if (userExcludes is not null)
        {
            foreach (string ex in userExcludes)
                if (!string.IsNullOrWhiteSpace(ex) &&
                    (pathAndQuery.Contains(ex, StringComparison.OrdinalIgnoreCase) ||
                     decoded.Contains(ex, StringComparison.OrdinalIgnoreCase)))
                    return true;
        }
        return false;
    }

    private static bool QueryContainsToken(string query, string token)
    {
        foreach (string pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string k = (eq >= 0 ? pair[..eq] : pair).Trim();
            string v = (eq >= 0 ? pair[(eq + 1)..] : "").Trim();
            if (k.Equals(token, StringComparison.OrdinalIgnoreCase) ||
                v.Equals(token, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static Uri StripFragment(Uri u)
    {
        var b = new UriBuilder(u) { Fragment = "" };
        return b.Uri;
    }

    private static string RedactOrigin(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url;
        var b = new UriBuilder(u) { UserName = "", Password = "", Query = "", Fragment = "" };
        return b.Uri.AbsoluteUri.TrimEnd('/');
    }

    private static string SanitizeSingleLine(string s) => s.Replace("\r", "").Replace("\n", " ");
    private static string EscapeYamlQuoted(string s) => SanitizeSingleLine(s).Replace("\\", "\\\\").Replace("\"", "\\\"");
    private static string EscapeMdCell(string s) => SanitizeSingleLine(s).Replace("|", "\\|").Replace("`", "'");
    private static string EscapeMermaidLabel(string s) => SanitizeSingleLine(s).Replace("\"", "'").Replace("[", "(").Replace("]", ")");

    private static bool IsStaticAsset(string path)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".css" or ".png" or ".jpg" or ".jpeg" or ".gif" or ".svg" or ".ico" or ".woff" or ".woff2" or ".ttf" or ".map";
    }

    private static bool IsDynamicSegment(string seg)
    {
        if (seg.Length == 0) return false;
        if (seg.All(char.IsDigit)) return true;
        if (Guid.TryParse(seg, out _)) return true;
        if (seg.Length == 24 && seg.All(Uri.IsHexDigit)) return true;
        return false;
    }

    private static List<string> ExtractTemplateParams(string template)
    {
        var list = new List<string>();
        for (int open; (open = template.IndexOf('{')) >= 0;)
        {
            int close = template.IndexOf('}', open);
            if (close < 0) break;
            string name = template[(open + 1)..close];
            if (name.Length > 0 && !list.Contains(name)) list.Add(name);
            template = template[(close + 1)..];
        }
        return list;
    }

    private static string? AttrValue(string tag, string attr)
    {
        // Not \b before the name: data-action is another attribute.
        var m = Regex.Match(tag, $@"[\s""'/]{attr}\s*=\s*(?:""([^""]*)""|'([^']*)'|([^\s>]+))",
            RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(500));
        return m.Success ? Attribute(m) : null;
    }

    /// <summary>The value of an attribute matched in double quotes, in single quotes or bare, with
    /// <c>&amp;amp;</c> and the like as the characters they stand for.</summary>
    private static string Attribute(Match m) =>
        System.Net.WebUtility.HtmlDecode(m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value);

    // Made at run time: compiled into the program, an expression takes several KB and is no faster here.
    private static Regex? _hrefRegex;
    private static Regex HrefRegex() => _hrefRegex ??= new Regex(@"<a\b[^>]*[\s""'/]href\s*=\s*(?:""([^""]+)""|'([^']+)'|([^\s""'>]+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _formRegex;
    private static Regex FormRegex() => _formRegex ??= new Regex(@"<form\b[^>]*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _scriptSrcRegex;
    private static Regex ScriptSrcRegex() => _scriptSrcRegex ??= new Regex(@"<script\b[^>]*[\s""'/]src\s*=\s*(?:""([^""]+)""|'([^']+)'|([^\s""'>]+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _inlineScriptRegex;
    private static Regex InlineScriptRegex() => _inlineScriptRegex ??= new Regex(@"<script\b(?![^>]*[\s""'/]src\s*=)[^>]*>([\s\S]*?)</script>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _fetchStartRegex;
    private static Regex FetchStartRegex() => _fetchStartRegex ??= new Regex(@"\bfetch\s*\(\s*[""'`]([^""'`]+)[""'`]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _methodPropRegex;
    private static Regex MethodPropRegex() => _methodPropRegex ??= new Regex(@"\bmethod\s*:\s*[""'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)[""']", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(500));

    private static Regex? _axiosRegex;
    private static Regex AxiosRegex() => _axiosRegex ??= new Regex(@"\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*[""'`]([^""'`]+)[""'`]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _xhrOpenRegex;
    private static Regex XhrOpenRegex() => _xhrOpenRegex ??= new Regex(@"\.open\s*\(\s*[""'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)[""']\s*,\s*[""'`]([^""'`]+)[""'`]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _webSocketRegex;
    private static Regex WebSocketRegex() => _webSocketRegex ??= new Regex(@"new\s+WebSocket\s*\(\s*[""'`]([^""'`]+)[""'`]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));

    private static Regex? _signalRRegex;
    private static Regex SignalRRegex() => _signalRRegex ??= new Regex(@"\.withUrl\s*\(\s*[""'`]([^""'`]+)[""'`]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(1000));
}
