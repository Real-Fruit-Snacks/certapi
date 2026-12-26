using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Package-free intermediate representation of an API schema (services, operations, DTO types,
/// fields, enums) shared by <see cref="SdkGenerator"/> in <c>ApiTester.Core</c> and populated from
/// OpenAPI 3.x / Swagger 2.0, HAR 1.2, or <c>.certsnap</c> cassettes.</summary>
public sealed class SdkSchema
{
    public string Title { get; set; } = "ApiClient";
    public string Version { get; set; } = "1.0.0";
    public string? BaseUrl { get; set; }
    public string SourceKind { get; set; } = "openapi";
    public List<SdkType> Types { get; set; } = new();
    public List<SdkOperation> Operations { get; set; } = new();
    /// <summary>What the source asks for and a generated client does not do, one sentence each.</summary>
    public List<string> Warnings { get; set; } = new();
}

public sealed class SdkType
{
    public string Name { get; set; } = "";
    public bool IsEnum { get; set; }
    /// <summary>The enum's values are whole numbers and travel as numbers.</summary>
    public bool EnumIsInteger { get; set; }
    public List<SdkField> Fields { get; set; } = new();
    public List<string> EnumValues { get; set; } = new();
    /// <summary>How many recorded objects this type was read from.</summary>
    internal int Seen { get; set; }
}

public sealed class SdkField
{
    public string Name { get; set; } = "";
    public string WireName { get; set; } = "";
    /// <summary>Canonical type name: <c>string</c>, <c>int32</c>, <c>int64</c>, <c>number</c>,
    /// <c>bool</c>, <c>bytes</c>, <c>any</c>, or a named <see cref="SdkType.Name"/>. An array inside
    /// an array is <c>list:</c> and the type of its items.</summary>
    public string TypeName { get; set; } = "any";
    public bool IsArray { get; set; }
    public bool IsNullable { get; set; }
    public bool IsRequired { get; set; }
    /// <summary>The name of the member in the client being written; the generator sets it.</summary>
    internal string Member { get; set; } = "";
    /// <summary>The server sets it, and a request leaves it out.</summary>
    internal bool IsReadOnly { get; set; }
    /// <summary>In how many recorded objects the field was there, and whether it was null in one.</summary>
    internal int Seen { get; set; }
    internal bool WasNull { get; set; }
}

public sealed class SdkParam
{
    public string Name { get; set; } = "";
    public string WireName { get; set; } = "";
    /// <summary>A canonical type name, or <c>file</c> for a file field of a multipart form.</summary>
    public string TypeName { get; set; } = "string";
    public bool IsRequired { get; set; }
    public bool IsArray { get; set; }
    /// <summary>What stands between the values of an array sent as one value; null when the name is
    /// repeated for every value.</summary>
    public string? Separator { get; set; }
    /// <summary>The name of the argument in the client being written; the generator sets it.</summary>
    internal string Argument { get; set; } = "";
}

public sealed class SdkOperation
{
    public string Name { get; set; } = "";
    public string HttpMethod { get; set; } = "GET";
    public string PathTemplate { get; set; } = "/";
    public List<SdkParam> PathParams { get; set; } = new();
    public List<SdkParam> QueryParams { get; set; } = new();
    public List<SdkParam> HeaderParams { get; set; } = new();
    /// <summary>The server of this operation when it is not the client's own.</summary>
    public string? BaseUrl { get; set; }
    public string? RequestType { get; set; }
    public bool RequestIsArray { get; set; }
    public string RequestMediaType { get; set; } = "application/json";
    /// <summary>The body is neither JSON nor a form: the caller hands over its bytes.</summary>
    public bool RequestIsRaw { get; set; }
    /// <summary>The fields of a form body, urlencoded or multipart by <see cref="RequestMediaType"/>.</summary>
    public List<SdkParam> FormParams { get; set; } = new();
    public string? ResponseType { get; set; }
    public bool ResponseIsArray { get; set; }
    /// <summary>The response is a file (a PDF, an image, an archive): the client gives its bytes.</summary>
    public bool ResponseIsBinary { get; set; }
    public string? Summary { get; set; }
}

/// <summary>Builds <see cref="SdkSchema"/> IR documents from OpenAPI 3.x / Swagger 2.0 JSON,
/// HAR 1.2 archives, and <c>.certsnap</c> session cassettes.</summary>
public static class SdkSchemaModel
{
    private const int MaxDepth = 16;
    private static readonly HashSet<string> HttpMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "get", "post", "put", "patch", "delete", "head", "options"
    };

    public static SdkSchema FromOpenApi(string openApiJson)
    {
        if (string.IsNullOrWhiteSpace(openApiJson))
            throw new FormatException("OpenAPI specification is empty.");
        string start = openApiJson.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (start.Length > 0 && start[0] != '{')
            throw new FormatException("OpenAPI specification must be JSON.");

        using var doc = JsonDocument.Parse(openApiJson, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.EnumerateObject().Any(p => p.Name is "openapi" or "swagger" or "paths" or "components" or "definitions"))
            throw new FormatException("this is not an OpenAPI document: it has no \"openapi\" and no \"paths\"." +
                                      (root.TryGetProperty("log", out _) ? " It looks like a HAR file: give it with --from-har." : ""));
        var schema = new SdkSchema { SourceKind = "openapi" };
        var typeMap = new Dictionary<string, SdkType>(StringComparer.OrdinalIgnoreCase);

        if (root.TryGetProperty("info", out var info) && info.ValueKind == JsonValueKind.Object)
        {
            if (info.TryGetProperty("title", out var t) && t.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(t.GetString()))
                schema.Title = t.GetString()!;
            if (info.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(v.GetString()))
                schema.Version = v.GetString()!;
        }
        string? server = FirstServer(root) ?? SwaggerServer(root);
        schema.BaseUrl = AbsoluteServer(server);
        if (!IsAbsoluteUrl(server))
            schema.Warnings.Add($"the specification names no server address{(server is null ? "" : $" beyond '{CassetteArchive.RedactUrlOrRelative(server)}'")}; the client's default is the placeholder {CassetteArchive.RedactUrlOrRelative(schema.BaseUrl ?? PlaceholderServer)}, so pass it the real base URL");

        // Parse named schemas from components.schemas (OpenAPI 3.x) or definitions (Swagger 2.0)
        if (root.TryGetProperty("components", out var comps) && comps.ValueKind == JsonValueKind.Object &&
            comps.TryGetProperty("schemas", out var schemasEl) && schemasEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in schemasEl.EnumerateObject())
            {
                RegisterOpenApiSchema(prop.Name, prop.Value, root, typeMap, depth: 0);
                if (!typeMap.ContainsKey(prop.Name) && prop.Value.ValueKind == JsonValueKind.Object &&
                    (prop.Value.TryGetProperty("oneOf", out _) || prop.Value.TryGetProperty("anyOf", out _)) &&
                    ResolveOpenApiType(prop.Value, prop.Name, root, typeMap, 0) is ("any", false))
                    schema.Warnings.Add($"the schema {prop.Name} is a choice of several (oneOf, anyOf): what uses it has no type in the client");
            }
        }
        else if (root.TryGetProperty("definitions", out var defsEl) && defsEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in defsEl.EnumerateObject())
                RegisterOpenApiSchema(prop.Name, prop.Value, root, typeMap, depth: 0);
        }

        // Parse paths
        if (root.TryGetProperty("paths", out var paths) && paths.ValueKind == JsonValueKind.Object)
        {
            foreach (var pathProp in paths.EnumerateObject())
            {
                string rawPath = pathProp.Name;
                if (pathProp.Value.ValueKind != JsonValueKind.Object) continue;
                var item = OpenApiImporter.PathItem(pathProp.Value, root, out string? missing);
                if (missing is not null)
                    schema.Warnings.Add($"{rawPath} is not in the client: what its $ref names ({missing}) is not in this specification");
                var others = OpenApiImporter.OtherOperations(item);
                if (Has(item, "trace", out _, JsonValueKind.Object)) others.Add("TRACE");
                foreach (string other in others)
                    schema.Warnings.Add($"{other} {rawPath} is not in the client: certapi writes no call for that method");
                var pathLevelParams = ParseOpenApiParams(item, root);
                string? pathServer = FirstServer(item);

                foreach (var opProp in item.EnumerateObject())
                {
                    if (!HttpMethods.Contains(opProp.Name) || opProp.Value.ValueKind != JsonValueKind.Object)
                        continue;

                    var opEl = opProp.Value;
                    string method = opProp.Name.ToUpperInvariant();
                    string opName = opEl.TryGetProperty("operationId", out var oid) && oid.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(oid.GetString())
                        ? oid.GetString()!
                        : BuildOperationName(method, rawPath);
                    string? summary = opEl.TryGetProperty("summary", out var sum) && sum.ValueKind == JsonValueKind.String ? sum.GetString() : null;

                    var op = new SdkOperation
                    {
                        Name = opName,
                        HttpMethod = method,
                        PathTemplate = rawPath,
                        Summary = summary
                    };
                    if ((FirstServer(opEl) ?? pathServer) is { } own && IsAbsoluteUrl(own) && AbsoluteServer(own) is { } ownServer &&
                        !ownServer.Equals(schema.BaseUrl, StringComparison.OrdinalIgnoreCase))
                        op.BaseUrl = ownServer;

                    var allParams = new Dictionary<string, (string In, SdkParam Param)>(StringComparer.OrdinalIgnoreCase);
                    foreach (var p in pathLevelParams) allParams[$"{p.In}:{p.Param.WireName}"] = p;
                    foreach (var p in ParseOpenApiParams(opEl, root)) allParams[$"{p.In}:{p.Param.WireName}"] = p;
                    foreach (var (_, (loc, param)) in allParams)
                    {
                        if (loc.Equals("path", StringComparison.OrdinalIgnoreCase)) op.PathParams.Add(param);
                        else if (loc.Equals("query", StringComparison.OrdinalIgnoreCase)) op.QueryParams.Add(param);
                        // The specification says to ignore a parameter by one of these names: the
                        // body, the answer and the security scheme describe them.
                        else if (loc.Equals("header", StringComparison.OrdinalIgnoreCase) &&
                                 param.WireName.ToLowerInvariant() is not ("accept" or "content-type" or "authorization")) op.HeaderParams.Add(param);
                        else if (loc.Equals("formData", StringComparison.OrdinalIgnoreCase)) op.FormParams.Add(param);
                        else if (loc.Equals("cookie", StringComparison.OrdinalIgnoreCase))
                            schema.Warnings.Add($"{method} {rawPath}: the client has no argument for the cookie '{param.WireName}'; send it as a Cookie header");
                    }
                    AddUndeclaredPathParams(op);

                    // Request body: requestBody in OpenAPI 3.x, in:body or in:formData parameters in Swagger 2.0.
                    if (opEl.TryGetProperty("requestBody", out var reqBody))
                        ReadRequestBody(op, Deref(reqBody, root), root, typeMap);
                    else if ((SwaggerBodySchema(opEl, root) ?? SwaggerBodySchema(item, root)) is { } bodySchema)
                        ReadBodySchema(op, bodySchema, SwaggerConsumes(opEl, root), root, typeMap);
                    else if (op.FormParams.Count > 0)
                        op.RequestMediaType = op.FormParams.Any(p => p.TypeName == "file") ||
                            SwaggerConsumes(opEl, root) is { } form && form.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase)
                                ? "multipart/form-data" : "application/x-www-form-urlencoded";

                    // Response body (first 2xx JSON response)
                    if (opEl.TryGetProperty("responses", out var responses) && responses.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var r in responses.EnumerateObject())
                        {
                            if (!r.Name.StartsWith('2')) continue;
                            var rObj = Deref(r.Value, root);
                            if (IsBinaryContent(rObj, opEl, root))
                            {
                                op.ResponseIsBinary = true;
                                break;
                            }
                            if (ExtractJsonContentSchema(rObj) is { } respSchema)
                            {
                                var (typeName, isArray) = ResolveOpenApiType(respSchema, opName + "Response", root, typeMap, 0);
                                op.ResponseType = typeName;
                                op.ResponseIsArray = isArray;
                                break;
                            }
                        }
                    }

                    schema.Operations.Add(op);
                }
            }
        }

        var sent = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var op in schema.Operations)
            if (op.RequestType is not null) LeaveOutReadOnly(op.RequestType, typeMap, sent);
        schema.Types.AddRange(typeMap.Values.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase));
        return schema;
    }

    /// <summary>Makes the readOnly fields of a type that a request holds, and of the types in it, optional.
    /// Where answers hold the same type, they are optional there as well.</summary>
    private static void LeaveOutReadOnly(string typeName, Dictionary<string, SdkType> typeMap, HashSet<string> seen)
    {
        while (typeName.StartsWith("list:", StringComparison.Ordinal)) typeName = typeName["list:".Length..];
        if (!typeMap.TryGetValue(typeName, out var type) || !seen.Add(typeName)) return;
        foreach (var field in type.Fields)
        {
            if (field.IsReadOnly) (field.IsRequired, field.IsNullable) = (false, true);
            LeaveOutReadOnly(field.TypeName, typeMap, seen);
        }
    }

    private static bool IsReadOnly(JsonElement schemaEl, JsonElement root)
    {
        var parts = new List<JsonElement> { schemaEl };   // the mark can be beside a $ref
        AddParts(schemaEl, root, parts, 0);
        return parts.Exists(static part => Has(part, "readOnly", out _, JsonValueKind.True));
    }

    /// <summary>The member <paramref name="name"/> of an object, when it is there and of that kind.</summary>
    internal static bool Has(JsonElement el, string name, out JsonElement value, JsonValueKind kind = JsonValueKind.Undefined)
    {
        value = default;
        return el.ValueKind == JsonValueKind.Object && el.TryGetProperty(name, out value) && (kind == JsonValueKind.Undefined || value.ValueKind == kind);
    }

    /// <summary>Whether a documented response is a file: its schema says so, or no type it can have is text.</summary>
    private static bool IsBinaryContent(JsonElement response, JsonElement op, JsonElement root)
    {
        if (response.ValueKind != JsonValueKind.Object) return false;
        bool SaysFile(JsonElement holder) => holder.ValueKind == JsonValueKind.Object && holder.TryGetProperty("schema", out var schema) && ValueType(schema, root) is ("file", false);
        if (response.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
        {
            var kinds = content.EnumerateObject().Where(kind => kind.Name != "*/*" || SaysFile(kind.Value)).ToList();
            return kinds.Count > 0 && kinds.All(kind => SaysFile(kind.Value) || !IsText(kind.Name));
        }
        // Swagger 2.0 keeps the types beside the responses, for the operation or for the whole document.
        if (SaysFile(response)) return true;
        return response.TryGetProperty("schema", out _) && (op.TryGetProperty("produces", out var types) || root.TryGetProperty("produces", out types)) &&
               types.ValueKind == JsonValueKind.Array && types.GetArrayLength() > 0 &&
               types.EnumerateArray().All(t => t.ValueKind == JsonValueKind.String && !IsText(t.GetString()!));

        static bool IsText(string mediaType)
        {
            string type = MediaTypeOf(mediaType);
            return type is "*/*" or "" or "application/x-www-form-urlencoded" or "application/graphql" || type.StartsWith("text/", StringComparison.Ordinal) ||
                   type.Contains("json", StringComparison.Ordinal) || type.Contains("xml", StringComparison.Ordinal) && !type.Contains("openxml", StringComparison.Ordinal) ||
                   type.Contains("yaml", StringComparison.Ordinal) || type.Contains("javascript", StringComparison.Ordinal) || type.Contains("csv", StringComparison.Ordinal);
        }
    }

    public static SdkSchema FromHar(Har har, string? host = null)
    {
        ArgumentNullException.ThrowIfNull(har);
        var cas = CassetteArchive.FromHar(har, includeSecrets: false);
        if (!string.IsNullOrWhiteSpace(host))
        {
            string h = host.Trim();
            cas.Entries = cas.Entries
                .Where(e => Uri.TryCreate(e.Url, UriKind.Absolute, out var u) && u.Host.Equals(h, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }
        var schema = FromCassette(cas);
        schema.SourceKind = "har";
        return schema;
    }

    public static SdkSchema FromCassette(CassetteDocument cassette)
    {
        ArgumentNullException.ThrowIfNull(cassette);
        var schema = new SdkSchema
        {
            Title = "CassetteApiClient",
            SourceKind = "cassette"
        };
        var typeMap = new Dictionary<string, SdkType>(StringComparer.OrdinalIgnoreCase);
        var opsByKey = new Dictionary<string, SdkOperation>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in cassette.Entries)
        {
            if (entry.Protocol is "ws" or "sse") continue;
            if (entry.StatusCode >= 400) continue;
            string safeUrl = HarWriter.RecordedUrl(entry.Url, includeSecrets: false);
            string path = "/";
            string? query = null;
            string? origin = null;
            if (Uri.TryCreate(safeUrl, UriKind.Absolute, out var uri))
            {
                origin = OpenApiExporter.WithoutUserInfo(uri.GetLeftPart(UriPartial.Authority));
                schema.BaseUrl ??= origin;
                if (origin.Equals(schema.BaseUrl, StringComparison.OrdinalIgnoreCase)) origin = null;
                path = uri.AbsolutePath;
                query = uri.Query;
            }
            else
            {
                int q = safeUrl.IndexOf('?');
                path = q >= 0 ? safeUrl[..q] : safeUrl;
                query = q >= 0 ? safeUrl[q..] : null;
            }

            string method = string.IsNullOrWhiteSpace(entry.Method) ? "GET" : entry.Method.Trim().ToUpperInvariant();
            // CONNECT opens a tunnel, and fetch refuses the other two.
            if (!RawHttp2BenchWorker.IsHttpToken(method) || method is "CONNECT" or "TRACE" or "TRACK")
            {
                string left = $"{method} {path} is not in the client: certapi writes no call for that method";
                if (!schema.Warnings.Contains(left)) schema.Warnings.Add(left);
                continue;
            }
            string key = $"{method} {origin}{path}";
            if (!opsByKey.TryGetValue(key, out var op))
            {
                string opName = BuildOperationName(method, path);
                op = new SdkOperation
                {
                    Name = opName,
                    HttpMethod = method,
                    PathTemplate = path,
                    BaseUrl = origin
                };
                opsByKey[key] = op;
                schema.Operations.Add(op);
            }

            if (!string.IsNullOrWhiteSpace(query))
            {
                foreach (var pair in QueryString.Parse(query))
                {
                    if (string.IsNullOrWhiteSpace(pair.Key)) continue;
                    if (!op.QueryParams.Any(p => p.WireName.Equals(pair.Key, StringComparison.OrdinalIgnoreCase)))
                        op.QueryParams.Add(new SdkParam { Name = pair.Key, WireName = pair.Key, TypeName = "string" });
                }
            }

            // The kind of body is the first request's; the fields are those of all of them.
            if (!op.RequestIsRaw && !string.IsNullOrWhiteSpace(entry.RequestBody))
            {
                string media = MediaTypeOf(entry.RequestContentType);
                var (reqType, reqIsArray) = entry.RequestBodyEncoding is null
                    ? InferFromJsonSample(entry.RequestBody, op.Name + "Request", typeMap) : (null, false);
                bool isForm = media == "application/x-www-form-urlencoded" && entry.RequestBodyEncoding is null;
                if (op.RequestType is not null)
                {
                    if (reqType is not null && !isForm) (op.RequestType, op.RequestIsArray) = Merge(op.RequestType, op.RequestIsArray, reqType, reqIsArray);
                }
                else if (op.FormParams.Count > 0 && !isForm) { }
                else if (isForm)
                {
                    op.RequestMediaType = media;
                    foreach (var pair in QueryString.Parse(entry.RequestBody))
                        if (!string.IsNullOrWhiteSpace(pair.Key) && op.FormParams.All(p => p.WireName != pair.Key))
                            op.FormParams.Add(new SdkParam { Name = pair.Key, WireName = pair.Key, TypeName = "string" });
                }
                else if (reqType is not null)
                {
                    op.RequestType = reqType;
                    op.RequestIsArray = reqIsArray;
                    if (media.Contains("json", StringComparison.Ordinal)) op.RequestMediaType = media;
                }
                else SetRawBody(op, media);
            }
            if (!string.IsNullOrWhiteSpace(entry.ResponseBody) && entry.ResponseBodyEncoding is not null)
                op.ResponseIsBinary = op.ResponseType is null;
            else if (!string.IsNullOrWhiteSpace(entry.ResponseBody))
            {
                var (respType, isArr) = InferFromJsonSample(entry.ResponseBody, op.Name + "Response", typeMap);
                if (respType is not null)
                    (op.ResponseType, op.ResponseIsArray) = op.ResponseType is null ? (respType, isArr) : Merge(op.ResponseType, op.ResponseIsArray, respType, isArr);
                op.ResponseIsBinary &= op.ResponseType is null;
            }
        }

        foreach (var type in typeMap.Values)
            foreach (var field in type.Fields)
            {
                field.TypeName = Known(field.TypeName);
                field.IsRequired = field.Seen == type.Seen && !field.WasNull;
                field.IsNullable = !field.IsRequired;
            }
        foreach (var op in schema.Operations)
        {
            if (op.RequestType is not null) op.RequestType = Known(op.RequestType);
            if (op.ResponseType is not null) op.ResponseType = Known(op.ResponseType);
        }
        schema.Types.AddRange(typeMap.Values.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase));
        return schema;
    }

    private static (string? TypeName, bool IsArray) InferFromJsonSample(
        string jsonText, string suggestedName, Dictionary<string, SdkType> typeMap)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            return InferJsonElement(doc.RootElement, suggestedName, typeMap, depth: 0);
        }
        catch (JsonException)
        {
            return (null, false);
        }
    }

    // What a null or an empty list says about a type: nothing. It becomes "any" when no other sample says more.
    private const string Unknown = "";

    private static string Known(string type) => type.EndsWith("list:", StringComparison.Ordinal) || type.Length == 0 ? type + "any" : type;

    /// <summary>The type that fits both samples.</summary>
    private static (string TypeName, bool IsArray) Merge(string type, bool isArray, string other, bool otherIsArray)
    {
        if (type == other && isArray == otherIsArray) return (type, isArray);
        if (type == Unknown && !isArray) return (other, otherIsArray);
        if (other == Unknown && !otherIsArray) return (type, isArray);
        return isArray != otherIsArray ? ("any", false) : (MergeItems(type, other), isArray);

        static string MergeItems(string a, string b)
        {
            const string list = "list:";
            if (a == b || b == Unknown) return a;
            if (a == Unknown) return b;
            if (a.StartsWith(list, StringComparison.Ordinal) && b.StartsWith(list, StringComparison.Ordinal)) return list + MergeItems(a[list.Length..], b[list.Length..]);
            static int Width(string number) => number switch { "int32" => 1, "int64" => 2, "number" => 3, _ => 0 };
            return Width(a) > 0 && Width(b) > 0 ? Width(a) > Width(b) ? a : b : "any";
        }
    }

    private static (string TypeName, bool IsArray) InferJsonElement(
        JsonElement el, string suggestedName, Dictionary<string, SdkType> typeMap, int depth)
    {
        if (depth >= MaxDepth) return ("any", false);
        switch (el.ValueKind)
        {
            case JsonValueKind.String: return ("string", false);
            case JsonValueKind.True:
            case JsonValueKind.False: return ("bool", false);
            case JsonValueKind.Number:
                return el.TryGetInt64(out long iv)
                    ? (iv is >= int.MinValue and <= int.MaxValue ? "int32" : "int64", false)
                    : ("number", false);
            case JsonValueKind.Array:
                string items = Unknown;
                bool lists = false;
                foreach (var item in el.EnumerateArray())
                {
                    var (itemType, itemIsArray) = InferJsonElement(item, suggestedName + "Item", typeMap, depth + 1);
                    (items, lists) = Merge(items, lists, itemType, itemIsArray);
                }
                return (lists ? "list:" + items : items, true);
            case JsonValueKind.Object:
                if (!typeMap.TryGetValue(suggestedName, out var t))
                {
                    t = new SdkType { Name = suggestedName };
                    typeMap[suggestedName] = t;
                }
                t.Seen++;
                foreach (var prop in el.EnumerateObject())
                {
                    var (ft, isArr) = InferJsonElement(prop.Value, suggestedName + "_" + prop.Name, typeMap, depth + 1);
                    var field = t.Fields.Find(f => f.WireName == prop.Name);
                    if (field is null) t.Fields.Add(field = new SdkField { Name = prop.Name, WireName = prop.Name, TypeName = ft, IsArray = isArr });
                    else (field.TypeName, field.IsArray) = Merge(field.TypeName, field.IsArray, ft, isArr);
                    field.Seen++;
                    field.WasNull |= prop.Value.ValueKind == JsonValueKind.Null;
                }
                return (suggestedName, false);
            default:
                return (Unknown, false);
        }
    }

    private static void RegisterOpenApiSchema(
        string name, JsonElement schemaEl, JsonElement root, Dictionary<string, SdkType> typeMap, int depth)
    {
        if (depth >= MaxDepth || typeMap.ContainsKey(name)) return;
        schemaEl = Deref(schemaEl, root);
        if (schemaEl.ValueKind != JsonValueKind.Object) return;

        if (schemaEl.TryGetProperty("enum", out var enumEl) && enumEl.ValueKind == JsonValueKind.Array)
        {
            // null in the list makes the value nullable; it is not a value of its own.
            var values = enumEl.EnumerateArray().Where(v => v.ValueKind != JsonValueKind.Null).ToList();
            bool integers = values.Count > 0 && values.All(v => v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out _));
            // Only words and whole numbers can be the members of an enum in every language.
            if (!integers && values.Any(v => v.ValueKind != JsonValueKind.String)) return;
            var et = new SdkType { Name = name, IsEnum = true, EnumIsInteger = integers };
            foreach (var v in values)
            {
                string text = integers ? v.GetInt64().ToString(System.Globalization.CultureInfo.InvariantCulture) : v.GetString() ?? "";
                if (!et.EnumValues.Contains(text)) et.EnumValues.Add(text);
            }
            typeMap[name] = et;
            return;
        }

        // The schema's own fields, and those of everything an allOf puts together with it.
        var parts = new List<JsonElement>();
        AddParts(schemaEl, root, parts, depth);
        if (parts.Any(part => part.TryGetProperty("properties", out _)))
        {
            var reqSet = new HashSet<string>(StringComparer.Ordinal);
            foreach (var part in parts)
                if (part.TryGetProperty("required", out var reqEl) && reqEl.ValueKind == JsonValueKind.Array)
                    foreach (var r in reqEl.EnumerateArray())
                        if (r.ValueKind == JsonValueKind.String && r.GetString() is { } rs) reqSet.Add(rs);

            var t = new SdkType { Name = name };
            typeMap[name] = t; // insert early to break cycles cleanly
            foreach (var part in parts)
            foreach (var prop in part.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object ? props.EnumerateObject() : default)
            {
                bool nullable = prop.Value.ValueKind == JsonValueKind.Object &&
                    prop.Value.TryGetProperty("nullable", out var nEl) && nEl.ValueKind == JsonValueKind.True;
                var (ft, isArr) = ResolveOpenApiType(prop.Value, name + "_" + prop.Name, root, typeMap, depth + 1);
                // The last description of a field counts: it is the one that refines the others.
                t.Fields.RemoveAll(f => f.WireName == prop.Name);
                t.Fields.Add(new SdkField
                {
                    Name = prop.Name,
                    WireName = prop.Name,
                    TypeName = ft,
                    IsArray = isArr,
                    IsNullable = nullable || !reqSet.Contains(prop.Name),
                    IsRequired = reqSet.Contains(prop.Name),
                    IsReadOnly = IsReadOnly(prop.Value, root)
                });
            }
        }
    }

    /// <summary>What an allOf puts together, references followed, and then the schema itself.</summary>
    private static void AddParts(JsonElement schemaEl, JsonElement root, List<JsonElement> parts, int depth)
    {
        schemaEl = Deref(schemaEl, root);
        if (depth >= MaxDepth || schemaEl.ValueKind != JsonValueKind.Object || parts.Count > 200) return;
        if (schemaEl.TryGetProperty("allOf", out var all) && all.ValueKind == JsonValueKind.Array)
            foreach (var part in all.EnumerateArray()) AddParts(part, root, parts, depth + 1);
        parts.Add(schemaEl);
    }

    /// <summary>Whether a branch of an allOf says anything about the type, and is not only a description.</summary>
    private static bool SaysAType(JsonElement part) =>
        part.ValueKind == JsonValueKind.Object && part.EnumerateObject().Any(p => p.Name is "$ref" or "properties" or "required" or "allOf" or "anyOf" or "oneOf" or "enum" or "items" ||
            p.Name == "type" && TypeOf(part) != "object");

    private static (string TypeName, bool IsArray) ResolveOpenApiType(
        JsonElement schemaEl, string fallbackName, JsonElement root, Dictionary<string, SdkType> typeMap, int depth)
    {
        if (depth >= MaxDepth || schemaEl.ValueKind != JsonValueKind.Object) return ("any", false);

        if (schemaEl.TryGetProperty("$ref", out var refEl) && refEl.ValueKind == JsonValueKind.String &&
            refEl.GetString() is { } refStr && refStr.StartsWith("#/", StringComparison.Ordinal))
        {
            // A place elsewhere in the document has no name of its own, and many of them end in "schema".
            string[] path = refStr.Split('/');
            string refName = path.Length == 4 && path[1] == "components" || path.Length == 3
                ? Uri.UnescapeDataString(path[^1]).Replace("~1", "/").Replace("~0", "~") : refStr[2..];
            var target = Deref(schemaEl, root);
            if (!typeMap.ContainsKey(refName))
                RegisterOpenApiSchema(refName, target, root, typeMap, depth + 1);
            if (typeMap.ContainsKey(refName)) return (refName, false);
            // A name for something without fields of its own (a list, a plain value) is what it names.
            return target.ValueKind == JsonValueKind.Object && !target.TryGetProperty("$ref", out _)
                ? ResolveOpenApiType(target, refName, root, typeMap, depth + 1) : ("any", false);
        }

        if (schemaEl.TryGetProperty("allOf", out var all) && all.ValueKind == JsonValueKind.Array)
        {
            var parts = all.EnumerateArray().Where(SaysAType).ToList();
            // One reference with a description beside it is that type; more together are a type of their own.
            if (parts.Count == 1 && !schemaEl.TryGetProperty("properties", out _) && !schemaEl.TryGetProperty("required", out _))
                return ResolveOpenApiType(parts[0], fallbackName, root, typeMap, depth + 1);
            RegisterOpenApiSchema(fallbackName, schemaEl, root, typeMap, depth + 1);
            if (typeMap.ContainsKey(fallbackName)) return (fallbackName, false);
            foreach (var part in parts)
                if (ResolveOpenApiType(part, fallbackName, root, typeMap, depth + 1) is { TypeName: not "any" } plain) return plain;
            return ("any", false);
        }
        // "X or null", as OpenAPI 3.1 writes an optional value.
        if ((schemaEl.TryGetProperty("anyOf", out var choice) || schemaEl.TryGetProperty("oneOf", out choice)) && choice.ValueKind == JsonValueKind.Array)
        {
            var choices = choice.EnumerateArray().Where(c => !(c.ValueKind == JsonValueKind.Object && c.TryGetProperty("type", out var none) && none.ValueKind == JsonValueKind.String && none.GetString() == "null")).ToList();
            if (choices.Count == 1) return ResolveOpenApiType(choices[0], fallbackName, root, typeMap, depth + 1);
        }

        string? type = TypeOf(schemaEl);
        string? format = schemaEl.TryGetProperty("format", out var fEl) && fEl.ValueKind == JsonValueKind.String ? fEl.GetString() : null;

        if (type == "array" && schemaEl.TryGetProperty("items", out var itemsEl))
        {
            var (itemType, itemIsArray) = ResolveOpenApiType(itemsEl, fallbackName + "Item", root, typeMap, depth + 1);
            return (itemIsArray ? "list:" + itemType : itemType, true);
        }

        if (type == "object" || schemaEl.TryGetProperty("properties", out _))
        {
            if (schemaEl.TryGetProperty("properties", out _))
            {
                RegisterOpenApiSchema(fallbackName, schemaEl, root, typeMap, depth + 1);
                return (fallbackName, false);
            }
            return ("any", false);
        }

        return type switch
        {
            "string" => format == "byte" ? ("bytes", false) : ("string", false),
            "integer" => format == "int64" ? ("int64", false) : ("int32", false),
            "number" => ("number", false),
            "boolean" => ("bool", false),
            _ => ("any", false)
        };
    }

    private static List<(string In, SdkParam Param)> ParseOpenApiParams(JsonElement container, JsonElement root)
    {
        var list = new List<(string, SdkParam)>();
        if (!container.TryGetProperty("parameters", out var arr) || arr.ValueKind != JsonValueKind.Array)
            return list;

        foreach (var item in arr.EnumerateArray())
        {
            var p = Deref(item, root);
            if (p.ValueKind != JsonValueKind.Object) continue;
            string? loc = p.TryGetProperty("in", out var inEl) && inEl.ValueKind == JsonValueKind.String ? inEl.GetString() : null;
            string? name = p.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(loc) || string.IsNullOrWhiteSpace(name)) continue;
            bool req = p.TryGetProperty("required", out var rEl) && rEl.ValueKind == JsonValueKind.True;
            // OpenAPI 3.x describes the value under "schema", Swagger 2.0 on the parameter itself.
            var (pType, isArray) = ValueType(p.TryGetProperty("schema", out var sEl) ? sEl : p, root);
            list.Add((loc, new SdkParam
            {
                Name = name, WireName = name, TypeName = pType, IsArray = isArray,
                Separator = isArray ? ArraySeparator(p, loc, isSwagger: root.TryGetProperty("swagger", out _)) : null,
                IsRequired = req || loc.Equals("path", StringComparison.OrdinalIgnoreCase)
            }));
        }
        return list;
    }

    /// <summary>The type of a parameter or a form field. It travels as text, so whatever is not a
    /// number, a truth value or a file is a string.</summary>
    private static (string TypeName, bool IsArray) ValueType(JsonElement schemaEl, JsonElement root, int depth = 0)
    {
        schemaEl = Deref(schemaEl, root);
        if (depth >= MaxDepth || schemaEl.ValueKind != JsonValueKind.Object) return ("string", false);
        string? format = schemaEl.TryGetProperty("format", out var f) && f.ValueKind == JsonValueKind.String ? f.GetString() : null;
        return TypeOf(schemaEl) switch
        {
            "integer" => (format == "int64" ? "int64" : "int32", false),
            "number" => ("number", false),
            "boolean" => ("bool", false),
            "file" => ("file", false),
            "string" when format == "binary" => ("file", false),
            "array" => (schemaEl.TryGetProperty("items", out var items) ? ValueType(items, root, depth + 1).TypeName : "string", true),
            _ => ("string", false)
        };
    }

    private static string? TypeOf(JsonElement schemaEl)
    {
        if (!schemaEl.TryGetProperty("type", out var type)) return null;
        if (type.ValueKind == JsonValueKind.String) return type.GetString();
        if (type.ValueKind == JsonValueKind.Array)
            foreach (var item in type.EnumerateArray())
                if (item.ValueKind == JsonValueKind.String && item.GetString() != "null") return item.GetString();
        return null;
    }

    /// <summary>How an array parameter is written. Swagger 2.0 names it (<c>collectionFormat</c>,
    /// commas unless it says otherwise); OpenAPI 3.x repeats the name in a query unless
    /// <c>explode</c> is false, and uses commas in a path or a header.</summary>
    private static string? ArraySeparator(JsonElement p, string loc, bool isSwagger)
    {
        string? Text(string name) => p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        if (isSwagger)
            return Text("collectionFormat") switch { "multi" => null, "ssv" => " ", "tsv" => "\t", "pipes" => "|", _ => "," };
        if (!loc.Equals("query", StringComparison.OrdinalIgnoreCase)) return ",";
        string style = Text("style") ?? "form";
        bool explode = p.TryGetProperty("explode", out var e) ? e.ValueKind == JsonValueKind.True : style == "form";
        return explode ? null : style switch { "spaceDelimited" => " ", "pipeDelimited" => "|", _ => "," };
    }

    /// <summary>A <c>{name}</c> of the path that no parameter declares still has to be filled in, or
    /// the request goes out with the braces.</summary>
    private static void AddUndeclaredPathParams(SdkOperation op)
    {
        foreach (string name in OpenApiExporter.PathParameterNames(op.PathTemplate))
            if (op.PathParams.All(p => p.WireName != name))
                op.PathParams.Add(new SdkParam { Name = name, WireName = name, IsRequired = true });
    }

    // ---- request bodies ------------------------------------------------------------------------

    private static void ReadRequestBody(SdkOperation op, JsonElement body, JsonElement root, Dictionary<string, SdkType> typeMap)
    {
        if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("content", out var content) ||
            content.ValueKind != JsonValueKind.Object) return;
        var kinds = content.EnumerateObject().ToList();
        if (kinds.Count == 0) return;
        // JSON when it is offered, then a form, then whatever comes first.
        int pick = kinds.FindIndex(k => IsJson(k.Name));
        if (pick < 0) pick = kinds.FindIndex(k => IsForm(k.Name));
        var kind = kinds[Math.Max(pick, 0)];
        if (kind.Value.ValueKind == JsonValueKind.Object && kind.Value.TryGetProperty("schema", out var schema))
            ReadBodySchema(op, schema, kind.Name, root, typeMap);
        else if (IsJson(kind.Name)) (op.RequestType, op.RequestMediaType) = ("any", JsonMediaType(kind.Name));
        else SetRawBody(op, MediaTypeOf(kind.Name));
    }

    /// <summary>"Any type" is how a specification that does not care says JSON.</summary>
    private static bool IsJson(string media) => media.Contains("json", StringComparison.OrdinalIgnoreCase) || media == "*/*";

    private static string JsonMediaType(string media) => media == "*/*" ? "application/json" : MediaTypeOf(media);

    private static void ReadBodySchema(SdkOperation op, JsonElement schema, string? mediaType, JsonElement root, Dictionary<string, SdkType> typeMap)
    {
        mediaType ??= "application/json";
        if (IsJson(mediaType))
        {
            (op.RequestType, op.RequestIsArray) = ResolveOpenApiType(schema, op.Name + "Request", root, typeMap, 0);
            op.RequestMediaType = JsonMediaType(mediaType);
            return;
        }
        string media = MediaTypeOf(mediaType);
        var target = Deref(schema, root);
        if (!IsForm(media) || target.ValueKind != JsonValueKind.Object ||
            !target.TryGetProperty("properties", out var fields) || fields.ValueKind != JsonValueKind.Object)
        {
            SetRawBody(op, media);
            return;
        }
        var required = target.TryGetProperty("required", out var req) && req.ValueKind == JsonValueKind.Array
            ? req.EnumerateArray().Where(r => r.ValueKind == JsonValueKind.String).Select(r => r.GetString()).ToHashSet() : [];
        foreach (var field in fields.EnumerateObject())
        {
            var (type, isArray) = ValueType(field.Value, root);
            op.FormParams.Add(new SdkParam { Name = field.Name, WireName = field.Name, TypeName = type, IsArray = isArray, IsRequired = required.Contains(field.Name) && !IsReadOnly(field.Value, root) });
        }
        op.RequestMediaType = media;
    }

    private static void SetRawBody(SdkOperation op, string media)
    {
        op.RequestIsRaw = true;
        op.RequestType = "bytes";
        op.RequestMediaType = media.Contains('*') ? "application/octet-stream" : media;
    }

    private static bool IsForm(string media) =>
        media.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ||
        media.StartsWith("multipart/form-data", StringComparison.OrdinalIgnoreCase);

    private static string MediaTypeOf(string? contentType)
    {
        string media = (contentType ?? "").Split(';')[0].Trim().ToLowerInvariant();
        // It becomes a header value in the generated code, so anything but a plain type is not kept.
        return media.Length > 0 && media.Count(c => c == '/') == 1 && media.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '.' or '+' or '-' or '_' or '*')
            ? media : "application/octet-stream";
    }

    private static JsonElement? SwaggerBodySchema(JsonElement container, JsonElement root)
    {
        if (!container.TryGetProperty("parameters", out var arr) || arr.ValueKind != JsonValueKind.Array) return null;
        foreach (var item in arr.EnumerateArray())
        {
            var p = Deref(item, root);
            if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("in", out var loc) && loc.ValueKind == JsonValueKind.String &&
                loc.GetString() == "body" && p.TryGetProperty("schema", out var schema)) return schema;
        }
        return null;
    }

    /// <summary>The body type a Swagger 2.0 operation takes, its own or the document's: JSON when that
    /// is one of them, null when neither says.</summary>
    private static string? SwaggerConsumes(JsonElement op, JsonElement root)
    {
        if (!op.TryGetProperty("consumes", out var consumes) && !root.TryGetProperty("consumes", out consumes)) return null;
        if (consumes.ValueKind != JsonValueKind.Array) return null;
        var kinds = consumes.EnumerateArray().Where(c => c.ValueKind == JsonValueKind.String).Select(c => c.GetString()!).ToList();
        return kinds.FirstOrDefault(k => k.Contains("json", StringComparison.OrdinalIgnoreCase)) ?? kinds.FirstOrDefault();
    }

    // ---- servers -------------------------------------------------------------------------------

    /// <summary>The address a client falls back on when its source names none.</summary>
    internal const string PlaceholderServer = "https://api.example.com";

    private static bool IsAbsoluteUrl(string? url) =>
        url is not null && (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase));

    private static string? FirstServer(JsonElement container) =>
        OpenApiImporter.FirstServer(container) is { Length: > 0 } url && url != "/" ? url : null;

    /// <summary>Swagger 2.0 spells its server as <c>schemes</c>, <c>host</c> and <c>basePath</c>.</summary>
    private static string? SwaggerServer(JsonElement root)
    {
        string? Text(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s.Trim() : null;
        string path = Text("basePath")?.Trim('/') is { Length: > 0 } p ? "/" + p : "";
        if (Text("host") is not { } host) return path.Length == 0 ? null : path;
        var schemes = root.TryGetProperty("schemes", out var s) && s.ValueKind == JsonValueKind.Array
            ? s.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()).ToList() : [];
        return (schemes.Contains("http") && !schemes.Contains("https") ? "http" : "https") + "://" + host.Trim('/') + path;
    }

    /// <summary>An address a client can use: credentials taken out, and a path alone put on the placeholder host.</summary>
    private static string? AbsoluteServer(string? server) =>
        server is null ? null
        : IsAbsoluteUrl(server) ? OpenApiExporter.ShareableServer(server)
        : PlaceholderServer + "/" + server.Trim('/');

    private static JsonElement? ExtractJsonContentSchema(JsonElement obj)
    {
        if (obj.ValueKind != JsonValueKind.Object) return null;
        if (obj.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
        {
            foreach (var mt in content.EnumerateObject())
            {
                if (mt.Name.Contains("json", StringComparison.OrdinalIgnoreCase) &&
                    mt.Value.ValueKind == JsonValueKind.Object &&
                    mt.Value.TryGetProperty("schema", out var s))
                    return s;
            }
        }
        if (obj.TryGetProperty("schema", out var direct))
            return direct;
        return null;
    }

    private static JsonElement Deref(JsonElement el, JsonElement root, int depth = 0)
    {
        if (depth > MaxDepth || el.ValueKind != JsonValueKind.Object) return el;
        if (!el.TryGetProperty("$ref", out var refEl) || refEl.ValueKind != JsonValueKind.String) return el;
        string? pointer = refEl.GetString();
        if (string.IsNullOrEmpty(pointer) || !pointer.StartsWith("#/", StringComparison.Ordinal)) return el;
        return JsonSchemaCheck.Resolve(root, pointer) is { } place ? Deref(place, root, depth + 1) : el;
    }

    internal static string BuildOperationName(string method, string path)
    {
        var sb = new StringBuilder();
        sb.Append(method.ToLowerInvariant());
        foreach (string seg in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            string clean = seg.Trim('{', '}');
            if (clean.Length == 0) continue;
            sb.Append('_');
            if (seg.StartsWith('{')) sb.Append("by_");
            sb.Append(clean);
        }
        return sb.Length > 0 ? sb.ToString() : method.ToLowerInvariant() + "_root";
    }
}
