using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Builds a <see cref="ParsedCollection"/> from a JSON OpenAPI/Swagger document.
/// Supports OpenAPI 3.x (<c>servers</c>) and Swagger 2.0 (<c>host</c>/<c>basePath</c>/<c>schemes</c>);
/// operations are grouped into folders by their first tag.</summary>
/// <summary>One parameter of an operation: query, path, header, cookie or (Swagger 2) formData.</summary>
/// <param name="ListSeparator">How several values are written when the parameter is a list: "" for one
/// name=value pair each, otherwise what goes between them in a single value. Null when it is not a list.</param>
public sealed record OpenApiParameter(string Name, string In, bool Required, string? ListSeparator = null);

/// <summary>An operation found by <see cref="OpenApiImporter.FindOperation"/>. <see cref="ResponseSchemas"/>
/// maps each documented status (or "default", "2XX") to its JSON body schema, null when it has none.</summary>
public sealed record OpenApiOperation(string? OperationId, string Method, string PathTemplate, string? BaseUrl,
    IReadOnlyList<OpenApiParameter> Parameters, string? RequestContentType, bool RequestBodyRequired,
    IReadOnlyDictionary<string, string?> ResponseSchemas)
{
    /// <summary>The schema documented for a status: the exact code, then "2XX"-style, then "default".</summary>
    public (string? Key, string? Schema) SchemaForStatus(int status)
    {
        string code = status.ToString(System.Globalization.CultureInfo.InvariantCulture);
        foreach (var key in new[] { code, code[0] + "XX", code[0] + "xx", "default" })
            if (ResponseSchemas.TryGetValue(key, out var schema)) return (key, schema);
        return (null, null);
    }
}

public static class OpenApiImporter
{
    private static readonly HashSet<string> Methods =
        new(StringComparer.OrdinalIgnoreCase) { "get", "post", "put", "patch", "delete", "head", "options", "trace" };

    public static ParsedCollection Parse(string json)
    {
        // YAML is the other common way an OpenAPI document is written; this importer reads JSON,
        // and says so rather than reporting "'o' is an invalid start of a value".
        string start = json.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (start.Length > 0 && start[0] is not ('{' or '['))
            throw new FormatException("this looks like YAML; certapi imports OpenAPI documents in JSON. Convert it first (for example with a YAML-to-JSON converter, or your API tool's \"export as JSON\").");
        using var doc = Read(json);
        var root = doc.RootElement;

        var collection = new ParsedCollection { Name = Title(root), BaseUrl = ResolveBaseUrl(root) };

        if (!root.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object)
            return collection;

        var schemas = new OpenApiSchemas(root);
        List<string> parameters = new(), bodies = new(), credentials = new(), elsewhere = new(), unknown = new();
        var folders = new Dictionary<string, ParsedCollection>(StringComparer.OrdinalIgnoreCase);
        ParsedCollection FolderFor(string tag)
        {
            if (!folders.TryGetValue(tag, out var f))
            {
                f = new ParsedCollection { Name = tag, BaseUrl = collection.BaseUrl };
                folders[tag] = f;
                collection.Folders.Add(f);
            }
            return f;
        }

        foreach (var pathProp in paths.EnumerateObject())
        {
            var path = pathProp.Name;
            if (pathProp.Value.ValueKind != JsonValueKind.Object) continue;
            var item = PathItem(pathProp.Value, root, out string? missing);
            if (missing is not null) elsewhere.Add($"{path} ({missing})");
            unknown.AddRange(OtherOperations(item).Select(method => method + " " + path));

            foreach (var opProp in item.EnumerateObject())
            {
                if (!Methods.Contains(opProp.Name)) continue;
                var op = opProp.Value;
                if (op.ValueKind != JsonValueKind.Object) continue;

                var req = new ParsedRequest
                {
                    Method = opProp.Name.ToUpperInvariant(),
                    BaseUrl = NearestServer(op, item, collection.BaseUrl),
                    Url = path,
                    Name = OperationName(op, opProp.Name, path),
                    Description = op.TryGetProperty("description", out var desc) &&
                                  desc.ValueKind == JsonValueKind.String ? desc.GetString() : null
                };
                AddResponseAssertions(req, op, schemas, root);
                NoteLeftOut(op, item, root, req.Method + " " + path, parameters, bodies, credentials);
                FolderFor(Tag(op)).Requests.Add(req);
            }
        }

        Warn("these paths were not imported, because what their $ref names is not in this document: ", elsewhere);
        Warn("these operations were not imported, because certapi does not know their method: ", unknown);
        Warn("the query, header and cookie parameters were not imported: ", parameters);
        Warn("the request bodies were not imported: ", bodies);
        Warn("the requests have no credentials, and the document asks for ", credentials);
        void Warn(string what, List<string> names) { if (names.Count > 0) collection.Warnings.Add(what + ImportText.Listed(names)); }
        foreach (string reference in schemas.Unresolved) collection.Warnings.Add(LeadsNowhere(reference));
        return collection;
    }

    /// <summary>A path of the document, with what its <c>$ref</c> names in place of it. What stands beside
    /// the <c>$ref</c> is the path's own and comes first, and so on where one names another.</summary>
    /// <param name="missing">The <c>$ref</c>, when what it names is not in this document.</param>
    internal static JsonElement PathItem(JsonElement item, JsonElement root, out string? missing, int hops = 0)
    {
        missing = null;
        if (!item.TryGetProperty("$ref", out _)) return item;
        JsonElement? found = hops < 8 && Target(item, root) is { ValueKind: JsonValueKind.Object } next ? PathItem(next, root, out missing, hops + 1) : null;
        if (found is null) missing = StringOf(item, "$ref") is { } name ? CassetteArchive.RedactUrlOrRelative(name) : "a $ref that is no text";
        var parts = new List<string>();
        foreach (var p in item.EnumerateObject())
            if (p.Name != "$ref") parts.Add(p.ToString());
        if (found is { } whole && parts.Count == 0) return whole;
        if (found is { } place)
            foreach (var p in place.EnumerateObject())
                if (!item.TryGetProperty(p.Name, out _)) parts.Add(p.ToString());
        // The text of a part can still have the comments its document was read with.
        using var doc = JsonDocument.Parse("{" + string.Join(",", parts) + "}",
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        return doc.RootElement.Clone();
    }

    /// <summary>The methods of a path that are not among those read here: OpenAPI 3.2 has "query", and
    /// "additionalOperations" for any other.</summary>
    internal static List<string> OtherOperations(JsonElement item)
    {
        var methods = new List<string>();
        foreach (var p in item.EnumerateObject())
        {
            if (p.Value.ValueKind != JsonValueKind.Object || Methods.Contains(p.Name) || p.Name.StartsWith("x-", StringComparison.OrdinalIgnoreCase)) continue;
            if (p.Name != "additionalOperations") methods.Add(p.Name.ToUpperInvariant());
            else foreach (var other in p.Value.EnumerateObject()) methods.Add(other.Name);
        }
        return methods;
    }

    private static JsonDocument Read(string json)
    {
        try { return JsonDocument.Parse(json); }
        catch (JsonException ex) { throw new JsonException(ImportText.Reason(ex)); }
    }

    /// <summary>Notes what an operation needs and an imported request does not have.</summary>
    private static void NoteLeftOut(JsonElement op, JsonElement path, JsonElement root, string operation,
        List<string> parameters, List<string> bodies, List<string> credentials)
    {
        var declared = new List<OpenApiParameter>();
        AddParameters(path, root, declared);
        AddParameters(op, root, declared);
        bool body = op.TryGetProperty("requestBody", out _);
        foreach (var parameter in declared)
            if (parameter.In is "body" or "formData") body = true;
            else if (parameter.In != "path") parameters.Add(parameter.Name + " (" + operation + ")");
        if (body) bodies.Add(operation);
        if ((op.TryGetProperty("security", out var security) || root.TryGetProperty("security", out security)) && security.ValueKind == JsonValueKind.Array)
            foreach (var way in security.EnumerateArray())
                if (way.ValueKind == JsonValueKind.Object)
                    foreach (var scheme in way.EnumerateObject())
                        if (!credentials.Contains(scheme.Name)) credentials.Add(scheme.Name);
    }

    /// <summary>Adds the parameters a path or an operation declares. True when one is a file to upload.</summary>
    private static bool AddParameters(JsonElement holder, JsonElement root, List<OpenApiParameter> parameters)
    {
        bool uploadsFile = false;
        if (!holder.TryGetProperty("parameters", out var list) || list.ValueKind != JsonValueKind.Array) return false;
        foreach (var raw in list.EnumerateArray())
        {
            var p = Deref(raw, root);
            if (p.ValueKind != JsonValueKind.Object || StringOf(p, "name") is not { } name || StringOf(p, "in") is not { } where) continue;
            bool required = where == "path" || (p.TryGetProperty("required", out var r) && r.ValueKind == JsonValueKind.True);
            parameters.RemoveAll(x => x.Name == name && x.In == where);   // operation level beats path level
            parameters.Add(new OpenApiParameter(name, where, required, ListSeparator(p, where, root)));
            uploadsFile |= StringOf(p, "type") == "file";
        }
        return uploadsFile;
    }

    private static string LeadsNowhere(string reference) =>
        $"the reference '{CassetteArchive.RedactUrlOrRelative(reference)}' leads nowhere in the document, so its schema check accepts any value there";

    /// <summary>The operation's first documented 2xx response becomes "status == N" and, when it
    /// declares a JSON body schema, "body $ matches schema" — so an imported suite checks the API
    /// against its own spec from its first run. The schema carries the document's
    /// components/definitions so its $refs resolve. Nothing is added when the spec documents no
    /// success response.</summary>
    private static void AddResponseAssertions(ParsedRequest req, JsonElement op, OpenApiSchemas schemas, JsonElement root)
    {
        if (!op.TryGetProperty("responses", out var responses) || responses.ValueKind != JsonValueKind.Object) return;
        var success = responses.EnumerateObject()
            .Where(r => r.Name.Length == 3 && r.Name[0] == '2' && int.TryParse(r.Name, out _))
            .OrderBy(r => r.Name, StringComparer.Ordinal).FirstOrDefault();
        if (success.Value.ValueKind != JsonValueKind.Object) return;
        req.Assertions.Add(new AssertionRule { Target = AssertTarget.Status, Op = AssertOp.Equals, Value = success.Name });

        if (SchemaFor(Deref(success.Value, root), schemas, root, OpenApiSchemas.RequestLimit) is not { } schemaText) return;
        req.Assertions.Add(new AssertionRule
        {
            Target = AssertTarget.Body, Path = "$", Op = AssertOp.MatchesSchema, Value = schemaText
        });
    }

    /// <summary>A response's JSON body schema as standalone JSON (with the components it reaches),
    /// or null when it documents none.</summary>
    private static string? SchemaFor(JsonElement response, OpenApiSchemas schemas, JsonElement root, int? limit = null)
    {
        JsonElement? schema = null;
        if (response.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
        {
            // OpenAPI 3: the JSON media type's schema.
            var json = content.EnumerateObject().FirstOrDefault(c =>
                c.Name.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) ||
                c.Name.EndsWith("+json", StringComparison.OrdinalIgnoreCase));
            // "Any type" says JSON only when its schema can be nothing else: a string may be plain text.
            if (json.Value.ValueKind == JsonValueKind.Undefined)
                json = content.EnumerateObject().FirstOrDefault(c => c.Name is "*/*" or "application/*" &&
                    c.Value.ValueKind == JsonValueKind.Object && c.Value.TryGetProperty("schema", out var any) &&
                    Deref(any, root) is { ValueKind: JsonValueKind.Object } shape &&
                    (StringOf(shape, "type") is "object" or "array" || shape.TryGetProperty("properties", out _)));
            if (json.Value.ValueKind == JsonValueKind.Object && json.Value.TryGetProperty("schema", out var s3)) schema = s3;
        }
        else if (response.TryGetProperty("schema", out var s2)) schema = s2;   // Swagger 2
        if (schema is not { } found || found.ValueKind != JsonValueKind.Object) return null;

        return schemas.Standalone(found, limit);
    }

    /// <summary>One operation of a document, by operationId or "METHOD /path", for
    /// <c>certapi call</c>: where it lives, what it takes, and what each response should look like.</summary>
    /// <param name="warnings">Gets a sentence for each part of a response that cannot be checked.</param>
    public static OpenApiOperation? FindOperation(string json, string idOrMethodPath, List<string>? warnings = null)
    {
        string start = json.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (start.Length > 0 && start[0] is not ('{' or '['))
            throw new FormatException("this looks like YAML; certapi reads OpenAPI documents in JSON. Convert it first.");
        using var doc = Read(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object) return null;
        string want = idOrMethodPath.Trim();
        foreach (var pathProp in paths.EnumerateObject())
        {
            if (pathProp.Value.ValueKind != JsonValueKind.Object) continue;
            var item = PathItem(pathProp.Value, root, out _);
            foreach (var opProp in item.EnumerateObject())
            {
                if (!Methods.Contains(opProp.Name) || opProp.Value.ValueKind != JsonValueKind.Object) continue;
                var op = opProp.Value;
                string? id = op.TryGetProperty("operationId", out var oid) && oid.ValueKind == JsonValueKind.String ? oid.GetString() : null;
                bool match = string.Equals(id, want, StringComparison.Ordinal) ||
                             string.Equals($"{opProp.Name} {pathProp.Name}", want, StringComparison.OrdinalIgnoreCase);
                if (!match) continue;

                var parameters = new List<OpenApiParameter>();
                bool uploadsFile = AddParameters(item, root, parameters) | AddParameters(op, root, parameters);

                var schemas = new OpenApiSchemas(root);
                var responses = new Dictionary<string, string?>(StringComparer.Ordinal);
                if (op.TryGetProperty("responses", out var resp) && resp.ValueKind == JsonValueKind.Object)
                    foreach (var r in resp.EnumerateObject())
                        responses[r.Name] = SchemaFor(Deref(r.Value, root), schemas, root);
                foreach (string reference in schemas.Unresolved) warnings?.Add(LeadsNowhere(reference));

                string? bodyType = null;
                bool bodyRequired = false;
                if (op.TryGetProperty("requestBody", out var rb) && Deref(rb, root) is { ValueKind: JsonValueKind.Object } body)
                {
                    bodyRequired = body.TryGetProperty("required", out var req) && req.ValueKind == JsonValueKind.True;
                    if (body.TryGetProperty("content", out var bc) && bc.ValueKind == JsonValueKind.Object)
                        bodyType = PreferredBodyType(bc.EnumerateObject().Select(c => c.Name));
                }
                else if (parameters.FirstOrDefault(p => p.In == "body") is { } bodyParameter)
                {
                    bodyType = PreferredBodyType(Consumes(op, root)) ?? "application/json";
                    bodyRequired = bodyParameter.Required;
                }
                else if (parameters.Any(p => p.In == "formData"))
                    bodyType = uploadsFile || PreferredBodyType(Consumes(op, root))?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true
                        ? "multipart/form-data" : "application/x-www-form-urlencoded";

                return new OpenApiOperation(id, opProp.Name.ToUpperInvariant(), pathProp.Name, NearestServer(op, item, ResolveBaseUrl(root)),
                    parameters.Where(p => p.In != "body").ToList(), bodyType, bodyRequired, responses);
            }
        }
        return null;
    }

    /// <summary>JSON when the operation takes it, and multipart only when it takes nothing else: a
    /// body given as text or as a file is not multipart.</summary>
    private static string? PreferredBodyType(IEnumerable<string> types) =>
        types.OrderBy(t => t.Contains("json", StringComparison.OrdinalIgnoreCase) ? 0
            : t.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) ? 2 : 1).FirstOrDefault();

    /// <summary>Swagger 2's body types: the operation's own list, or else the document's.</summary>
    private static IEnumerable<string> Consumes(JsonElement op, JsonElement root) =>
        (op.TryGetProperty("consumes", out var types) || root.TryGetProperty("consumes", out types)) && types.ValueKind == JsonValueKind.Array
            ? types.EnumerateArray().Where(t => t.ValueKind == JsonValueKind.String).Select(t => t.GetString()!)
            : [];

    /// <summary>The operation's server, or else its path's, or else the document's.</summary>
    private static string? NearestServer(JsonElement op, JsonElement path, string? shared)
    {
        string? own = FirstServer(op) ?? FirstServer(path);
        if (own is null) return shared;
        // A relative one ("/admin") is on the document's own server.
        return !own.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(shared, UriKind.Absolute, out var origin) &&
               Uri.TryCreate(origin, own, out var onOrigin) ? onOrigin.ToString() : own;
    }

    /// <summary>The first <c>servers</c> entry, with each <c>{variable}</c> at its default.</summary>
    internal static string? FirstServer(JsonElement holder)
    {
        if (!holder.TryGetProperty("servers", out var servers) || servers.ValueKind != JsonValueKind.Array || servers.GetArrayLength() == 0 ||
            servers[0].ValueKind != JsonValueKind.Object || StringOf(servers[0], "url") is not { } url) return null;
        if (servers[0].TryGetProperty("variables", out var variables) && variables.ValueKind == JsonValueKind.Object)
            foreach (var variable in variables.EnumerateObject())
                if (variable.Value.ValueKind == JsonValueKind.Object && StringOf(variable.Value, "default") is { } value)
                    url = url.Replace("{" + variable.Name + "}", value, StringComparison.Ordinal);
        return url.Trim();
    }

    /// <summary>What a request starts with when the document names no server, or only a path on one.</summary>
    public const string ServerVariable = "{{baseUrl}}";

    /// <summary>Puts <see cref="ServerVariable"/> in front of the addresses that have no host of their own, so
    /// that they can be filled in in one place. The start of the first one as the document writes it, "" when it
    /// names no server at all; null when every request has its server.</summary>
    public static string? NameTheServer(ParsedCollection collection)
    {
        string? first = null;
        foreach (var request in collection.Requests)
            if (request.BaseUrl?.Contains("://", StringComparison.Ordinal) != true)
            {
                first ??= request.BaseUrl ?? "";
                request.BaseUrl = UrlHelper.Combine(ServerVariable, request.BaseUrl);
            }
        foreach (var folder in collection.Folders) first = NameTheServer(folder) is { } inFolder ? first ?? inFolder : first;
        return first;
    }

    /// <summary>Turns the path parameters of a document, <c>/pet/{petId}</c>, into variables:
    /// <c>/pet/{{petId}}</c>.</summary>
    public static void NameThePathParameters(ParsedCollection collection)
    {
        foreach (var request in collection.Requests) request.Url = WithVariables(request.Url);
        foreach (var folder in collection.Folders) NameThePathParameters(folder);
    }

    private static string WithVariables(string path)
    {
        // A path that has variables already is left as it is.
        if (path.Contains("{{", StringComparison.Ordinal)) return path;
        for (int open = path.IndexOf('{'); open >= 0; open = path.IndexOf('{', open + 1))
        {
            int close = open + 1;
            while (close < path.Length && (char.IsAsciiLetterOrDigit(path[close]) || path[close] is '_' or '-' or '.')) close++;
            if (close == open + 1 || close == path.Length || path[close] != '}') continue;
            path = path.Insert(close, "}").Insert(open, "{");
            open = close + 2;
        }
        return path;
    }

    private static string? StringOf(JsonElement e, string name) =>
        e.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>See <see cref="OpenApiParameter.ListSeparator"/>.</summary>
    private static string? ListSeparator(JsonElement parameter, string where, JsonElement root)
    {
        // Swagger 2 describes the value on the parameter itself.
        if (!parameter.TryGetProperty("schema", out var schema))
            return !IsArray(parameter, root, 0) ? null : StringOf(parameter, "collectionFormat") switch
            {
                "multi" => "", "ssv" => " ", "tsv" => "\t", "pipes" => "|", _ => ","
            };
        if (!IsArray(schema, root, 0)) return null;
        if (where is "path" or "header") return ",";
        string style = StringOf(parameter, "style") ?? "form";
        bool pairs = parameter.TryGetProperty("explode", out var explode) ? explode.ValueKind == JsonValueKind.True : style == "form";
        return pairs ? "" : style switch { "spaceDelimited" => " ", "pipeDelimited" => "|", _ => "," };
    }

    private static bool IsArray(JsonElement schema, JsonElement root, int depth)
    {
        schema = Deref(schema, root);
        if (schema.ValueKind != JsonValueKind.Object || depth > 8) return false;
        if (schema.TryGetProperty("type", out var type))
            return type.ValueKind == JsonValueKind.Array
                ? type.EnumerateArray().Any(t => t.ValueKind == JsonValueKind.String && t.GetString() == "array")
                : type.ValueKind == JsonValueKind.String && type.GetString() == "array";
        if (schema.TryGetProperty("items", out _)) return true;
        foreach (var name in new[] { "allOf", "anyOf", "oneOf" })
            if (schema.TryGetProperty(name, out var choices) && choices.ValueKind == JsonValueKind.Array &&
                choices.EnumerateArray().Any(c => IsArray(c, root, depth + 1))) return true;
        return false;
    }

    /// <summary>The operations a document has, "operationId  METHOD /path", for an error message.</summary>
    public static IReadOnlyList<string> ListOperations(string json)
    {
        using var doc = Read(json);
        var list = new List<string>();
        if (!doc.RootElement.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object) return list;
        foreach (var path in paths.EnumerateObject())
            if (path.Value.ValueKind == JsonValueKind.Object)
                foreach (var op in PathItem(path.Value, doc.RootElement, out _).EnumerateObject().Where(o => Methods.Contains(o.Name) && o.Value.ValueKind == JsonValueKind.Object))
                    list.Add((op.Value.TryGetProperty("operationId", out var id) && id.ValueKind == JsonValueKind.String ? id.GetString() + "  " : "") +
                             op.Name.ToUpperInvariant() + " " + path.Name);
        return list;
    }

    private static JsonElement Deref(JsonElement e, JsonElement root)
    {
        for (int hops = 0; hops < 8 && Target(e, root) is { } place; hops++) e = place;
        return e.Clone();
    }

    /// <summary>What the <c>$ref</c> of an element names in this document, or null.</summary>
    private static JsonElement? Target(JsonElement e, JsonElement root) =>
        e.ValueKind == JsonValueKind.Object && StringOf(e, "$ref") is { } r && r.StartsWith("#/", StringComparison.Ordinal)
            ? JsonSchemaCheck.Resolve(root, r) : null;

    private static string Title(JsonElement root) =>
        root.TryGetProperty("info", out var info) &&
        info.TryGetProperty("title", out var title) &&
        title.ValueKind == JsonValueKind.String
            ? title.GetString()!
            : "Imported API";

    private static string Tag(JsonElement op) =>
        op.TryGetProperty("tags", out var tags) && tags.ValueKind == JsonValueKind.Array && tags.GetArrayLength() > 0 &&
        tags[0].ValueKind == JsonValueKind.String
            ? tags[0].GetString()!
            : "default";

    private static string OperationName(JsonElement op, string method, string path)
    {
        if (op.TryGetProperty("summary", out var s) && s.ValueKind == JsonValueKind.String && s.GetString()!.Length > 0)
            return s.GetString()!;
        if (op.TryGetProperty("operationId", out var oid) && oid.ValueKind == JsonValueKind.String && oid.GetString()!.Length > 0)
            return oid.GetString()!;
        return $"{method.ToUpperInvariant()} {path}";
    }

    private static string? ResolveBaseUrl(JsonElement root)
    {
        // OpenAPI 3.x
        if (FirstServer(root) is { } server) return server;

        // Swagger 2.0
        if (root.TryGetProperty("host", out var host) && host.ValueKind == JsonValueKind.String)
        {
            string scheme = "https";
            if (root.TryGetProperty("schemes", out var schemes) && schemes.ValueKind == JsonValueKind.Array &&
                schemes.GetArrayLength() > 0 && schemes[0].ValueKind == JsonValueKind.String)
                scheme = schemes[0].GetString()!;
            string basePath = root.TryGetProperty("basePath", out var bp) && bp.ValueKind == JsonValueKind.String
                ? bp.GetString()! : "";
            return $"{scheme}://{host.GetString()}{basePath}";
        }

        return null;
    }
}
