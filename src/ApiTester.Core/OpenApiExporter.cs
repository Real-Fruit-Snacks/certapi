using System.Text.Json;
using System.Text.Json.Nodes;

namespace ApiTester.Core;

/// <summary>An OpenAPI document, how many operations are really in it, and the requests that have no
/// place there, each with the reason.</summary>
public sealed class OpenApiExport(string json, int operations, IReadOnlyList<string> leftOut)
{
    public string Json => json;
    public int Operations => operations;
    public IReadOnlyList<string> LeftOut => leftOut;
}

/// <summary>Builds an OpenAPI 3.0 JSON document from a <see cref="ParsedCollection"/> — the
/// reverse of <see cref="OpenApiImporter"/>. Folders become tags, each request becomes an
/// operation with its query parameters, headers, and body example. Auth is exported as a
/// security *scheme* only — tokens and passwords are never written to the file.</summary>
public static class OpenApiExporter
{
    public static string ToJson(ParsedCollection collection) => Export(collection).Json;

    public static OpenApiExport Export(ParsedCollection collection)
    {
        var root = new JsonObject
        {
            ["openapi"] = "3.0.3",
            ["info"] = new JsonObject
            {
                ["title"] = string.IsNullOrWhiteSpace(collection.Name) ? "API collection" : collection.Name,
                ["version"] = "1.0.0"
            }
        };

        // A base that is one request's whole address is no server for the others.
        string? server = NormalizeServer(collection.BaseUrl);
        if (server is not null && First(collection, r => HoldsWholeAddress(r) && server.Equals(NormalizeServer(r.BaseUrl), StringComparison.Ordinal) ? server : null) is not null)
            server = null;
        server ??= First(collection, r => HoldsWholeAddress(r) ? null : NormalizeServer(r.BaseUrl))
            ?? First(collection, r => SplitUrl(r, null).Server);
        if (server is not null)
            root["servers"] = Servers(server);

        var paths = new JsonObject();
        var tags = new List<string>();
        var authSchemes = new HashSet<string>();
        var leftOut = new List<string>();

        void Walk(ParsedCollection c, string? tag)
        {
            foreach (var r in c.Requests) AddOperation(r, tag, server, authSchemes, paths, leftOut);
            foreach (var f in c.Folders)
            {
                var t = string.IsNullOrWhiteSpace(f.Name) ? tag : MarkdownSecrets.RedactUrl(f.Name);
                if (t is not null && !tags.Contains(t)) tags.Add(t);
                Walk(f, t);
            }
        }
        Walk(collection, null);

        int operations = 0;
        foreach (var path in paths)
        {
            // One server for the whole path is written once; servers that differ stay on each operation,
            // or an operation would be read as one of a host that never had it.
            var item = (JsonObject)path.Value!;
            string? shared = null;
            bool same = true;
            int before = operations;
            foreach (var op in item)
            {
                string? own = ServerOf(op.Value!);
                if (operations++ == before) shared = own;
                same &= string.Equals(shared, own, StringComparison.OrdinalIgnoreCase);
            }
            if (!same || shared is null) continue;
            foreach (var op in item) ((JsonObject)op.Value!).Remove("servers");
            item.Insert(0, "servers", Servers(shared));
        }

        if (tags.Count > 0)
        {
            var arr = new JsonArray();
            foreach (var t in tags) arr.Add((JsonNode)new JsonObject { ["name"] = t });
            root["tags"] = arr;
        }
        root["paths"] = paths;

        if (authSchemes.Count > 0)
        {
            var schemes = new JsonObject();
            if (authSchemes.Contains("bearer"))
                schemes["bearerAuth"] = new JsonObject { ["type"] = "http", ["scheme"] = "bearer" };
            if (authSchemes.Contains("basic"))
                schemes["basicAuth"] = new JsonObject { ["type"] = "http", ["scheme"] = "basic" };
            root["components"] = new JsonObject { ["securitySchemes"] = schemes };
        }

        return new OpenApiExport(root.ToJsonString(IndentedOptions), operations, leftOut);
    }

    private static JsonArray Servers(string url) => new(new JsonObject { ["url"] = url });

    /// <summary>The server an operation names for itself; null where it is the document's own.</summary>
    private static string? ServerOf(JsonNode operation) => (string?)operation["servers"]?[0]!["url"];

    private static readonly JsonSerializerOptions IndentedOptions = new() { WriteIndented = true };

    private static void AddOperation(
        ParsedRequest r, string? tag, string? server, HashSet<string> authSchemes, JsonObject paths, List<string> leftOut)
    {
        // Judged against the document's server, not the request's own base: a request whose URL
        // lives elsewhere (another host in the same HAR, another base) gets a server of its own.
        var (opServer, pathKey, query) = SplitUrl(r, server);
        string method = r.Method.ToLowerInvariant();
        // A request that goes by its address has the key in it that is left out below.
        string name = MarkdownSecrets.RedactUrl(r.Name ?? "");
        string label = $"{r.Method.ToUpperInvariant()} {opServer ?? server}{pathKey}" + (string.IsNullOrWhiteSpace(name) || name.EndsWith(pathKey, StringComparison.Ordinal) ? "" : $" ('{name}')");
        if (method is not ("get" or "put" or "post" or "delete" or "options" or "head" or "patch" or "trace"))
        {
            leftOut.Add($"{label}: OpenAPI has no {r.Method.ToUpperInvariant()} operation");
            return;
        }
        var item = paths[pathKey] as JsonObject;
        if (item?[method] is { } taken)   // the first one wins
        {
            leftOut.Add($"{label}: the document already has {r.Method.ToUpperInvariant()} {pathKey}" +
                (string.Equals(ServerOf(taken), opServer, StringComparison.OrdinalIgnoreCase) ? "" : $" for {ServerOf(taken) ?? server}"));
            return;
        }

        var op = new JsonObject();
        if (tag is not null) op["tags"] = new JsonArray(tag);
        if (!string.IsNullOrWhiteSpace(name)) op["summary"] = name;
        if (!string.IsNullOrWhiteSpace(r.Description)) op["description"] = r.Description;

        var parameters = new JsonArray();
        foreach (string inPath in PathParameterNames(pathKey))
            parameters.Add((JsonNode)new JsonObject
            {
                ["name"] = inPath,
                ["in"] = "path",
                ["required"] = true,
                ["schema"] = TextSchema()
            });
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var q in query)
        {
            // A document names each parameter once, so a repeated one is a parameter that takes a list.
            if (!names.Add(q.Key)) continue;
            var values = new List<string>();
            foreach (var p in query) if (p.Key == q.Key) values.Add(p.Value);
            // A spec is shared; an api_key's value is not part of the contract.
            JsonNode? example = MarkdownSecrets.IsSecretField(q.Key) ? null
                : values.Count == 1 ? JsonValue.Create(values[0]) : new JsonArray([.. values.Select(v => (JsonNode)JsonValue.Create(v)!)]);
            parameters.Add((JsonNode)new JsonObject
            {
                ["name"] = q.Key,
                ["in"] = "query",
                ["required"] = false,
                ["schema"] = values.Count == 1 ? TextSchema() : new JsonObject { ["type"] = "array", ["items"] = TextSchema() },
                ["example"] = example
            });
        }
        foreach (var h in r.Headers)
        {
            // Content-Type belongs to the request body; Authorization is a security scheme.
            if (h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)) continue;
            parameters.Add((JsonNode)new JsonObject
            {
                ["name"] = h.Key,
                ["in"] = "header",
                ["required"] = false,
                ["schema"] = new JsonObject { ["type"] = "string" },
                ["example"] = SecretHeaders.IsSecret(h.Key) ? null : h.Value
            });
        }
        if (parameters.Count > 0) op["parameters"] = parameters;

        if (!string.IsNullOrEmpty(r.Body))
        {
            string ct = string.IsNullOrWhiteSpace(r.ContentType) ? "application/json" : r.ContentType!;
            JsonNode example;
            string bodyExample = MarkdownSecrets.RedactBody(r.Body!, ct);
            try { example = JsonNode.Parse(bodyExample) ?? JsonValue.Create(bodyExample)!; }
            catch (JsonException) { example = JsonValue.Create(bodyExample)!; }
            op["requestBody"] = new JsonObject
            {
                ["content"] = new JsonObject { [ct] = new JsonObject { ["example"] = example } }
            };
        }

        else if (r.FormParts.Count > 0)
        {
            var fields = new JsonObject();
            foreach (var part in r.FormParts)
            {
                if (fields[part.Name] is JsonObject repeated)
                {
                    if (repeated["items"] is not null) continue;
                    fields[part.Name] = null;   // lets go of the first field, and keeps its place
                    fields[part.Name] = new JsonObject { ["type"] = "array", ["items"] = repeated };
                    continue;
                }
                // A file is described, not named: where it lies on this machine is nobody else's business.
                var field = TextSchema();
                if (part.IsFile) field["format"] = "binary";
                else if (!MarkdownSecrets.IsSecretField(part.Name)) field["example"] = MarkdownSecrets.RedactBody(part.Value ?? "", part.ContentType);
                fields[part.Name] = field;
            }
            op["requestBody"] = new JsonObject
            {
                ["content"] = new JsonObject
                {
                    ["multipart/form-data"] = new JsonObject { ["schema"] = new JsonObject { ["type"] = "object", ["properties"] = fields } }
                }
            };
        }

        if (r.BearerToken is not null)
        {
            authSchemes.Add("bearer");
            op["security"] = new JsonArray(new JsonObject { ["bearerAuth"] = new JsonArray() });
        }
        else if (r.BasicUser is not null || r.BasicPassword is not null)
        {
            authSchemes.Add("basic");
            op["security"] = new JsonArray(new JsonObject { ["basicAuth"] = new JsonArray() });
        }

        op["responses"] = new JsonObject { ["default"] = new JsonObject { ["description"] = "Response" } };

        if (opServer is not null) op["servers"] = Servers(opServer);
        if (item is null) paths[pathKey] = item = new JsonObject();
        item[method] = op;
    }

    private static JsonObject TextSchema() => new() { ["type"] = "string" };

    /// <summary>Splits a request's address into the server that answers it (null where that is
    /// <paramref name="server"/>, the document's own), the OpenAPI path key and the query pairs. Done on
    /// the text, because an address may still hold <c>{{variables}}</c> or a <c>{template}</c>.</summary>
    private static (string? Server, string PathKey, List<KeyValuePair<string, string>> Query) SplitUrl(ParsedRequest r, string? server)
    {
        var (address, rawQuery) = QueryString.Split((r.Url ?? "").Trim());
        var query = QueryString.Parse(rawQuery);
        bool whole = HoldsWholeAddress(r);
        if (whole)
        {
            (address, rawQuery) = QueryString.Split(r.BaseUrl!.Trim());
            query.InsertRange(0, QueryString.Parse(rawQuery));
        }
        address = WithoutUserInfo(address);

        // A prefix at a segment boundary: https://a/v1 contains https://a/v1/items, not https://a/v10.
        if (server is not null && address.StartsWith(server, StringComparison.OrdinalIgnoreCase) &&
            (address.Length == server.Length || address[server.Length] == '/'))
            return (null, PathKey(address[server.Length..]), query);

        string? own = whole ? null : NormalizeServer(r.BaseUrl);
        int slash = address.IndexOf('/');
        int scheme = address.IndexOf("://", StringComparison.Ordinal);
        // The server ends where the path begins: after "https://host", or after a leading {{base}},
        // which stands for the server unless the request has a base of its own.
        int end = scheme > 0 && scheme < slash ? address.IndexOf('/', scheme + 3)
            : own is null && address.StartsWith("{{", StringComparison.Ordinal) ? slash
            : 0;
        if (end != 0)
        {
            own = NormalizeServer(end < 0 ? address : address[..end]);
            address = end < 0 ? "" : address[end..];
        }
        return (own is not null && own.Equals(server, StringComparison.OrdinalIgnoreCase) ? null : own, PathKey(address), query);
    }

    /// <summary>Whether a request keeps its whole address, path included, in its base and has no path
    /// beside it, which is how a request saved with a full URL is stored.</summary>
    private static bool HoldsWholeAddress(ParsedRequest r)
    {
        if (string.IsNullOrWhiteSpace(r.BaseUrl) || QueryString.Split((r.Url ?? "").Trim()).Path.Length > 0) return false;
        string address = r.BaseUrl.Trim();
        int scheme = address.IndexOf("://", StringComparison.Ordinal);
        int end = address.IndexOfAny(['/', '?'], scheme < 0 ? 0 : scheme + 3);
        return end >= 0 && end < address.Length - 1;
    }

    /// <summary>A path as OpenAPI writes it: with a leading slash, and a <c>{{variable}}</c> as the
    /// <c>{parameter}</c> it is there.</summary>
    private static string PathKey(string path)
    {
        path = path.Replace("{{", "{", StringComparison.Ordinal).Replace("}}", "}", StringComparison.Ordinal);
        return path.StartsWith('/') ? path : "/" + path;
    }

    /// <summary>The name of each <c>{parameter}</c> in a path, once, in order.</summary>
    internal static List<string> PathParameterNames(string path)
    {
        var names = new List<string>();
        for (int open = path.IndexOf('{'); open >= 0; open = path.IndexOf('{', open + 1))
        {
            int close = path.IndexOf('}', open);
            if (close < 0) break;
            string name = path[(open + 1)..close];
            if (name.Length > 0 && name.IndexOfAny(['{', '/']) < 0 && !names.Contains(name)) names.Add(name);
        }
        return names;
    }

    private static string? NormalizeServer(string? baseUrl)
    {
        baseUrl = baseUrl?.Trim();
        return string.IsNullOrEmpty(baseUrl) ? null : ShareableServer(baseUrl).TrimEnd('/');
    }

    /// <summary>A server address for a file that gets passed on: without <c>user:password@</c>, and
    /// with the value of a secret query parameter blanked out.</summary>
    internal static string ShareableServer(string url) => MarkdownSecrets.RedactUrl(WithoutUserInfo(url));

    internal static string WithoutUserInfo(string url)
    {
        int start = url.IndexOf("://", StringComparison.Ordinal);
        if (start < 0) return url;
        start += 3;
        int end = url.IndexOfAny(['/', '?', '#'], start);
        if (end < 0) end = url.Length;
        int at = url.AsSpan(start, end - start).LastIndexOf('@');
        return at < 0 ? url : string.Concat(url.AsSpan(0, start), url.AsSpan(start + at + 1));
    }

    private static string? First(ParsedCollection c, Func<ParsedRequest, string?> serverOf)
    {
        foreach (var r in c.Requests)
            if (serverOf(r) is { } s) return s;
        foreach (var f in c.Folders)
            if (First(f, serverOf) is { } s) return s;
        return null;
    }
}
