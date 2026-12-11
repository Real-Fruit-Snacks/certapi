using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Package-free intermediate representation of an API schema (services, operations, DTO types,
/// fields, enums) shared by <see cref="SdkGenerator"/> in <c>ApiTester.Core</c> and populated from
/// OpenAPI 3.x / Swagger 2.0, HAR 1.2, <c>.certsnap</c> cassettes, or <c>.proto</c> via
/// <c>ApiTester.Grpc.ProtoSdkAdapter</c> without introducing any circular project dependency.</summary>
public sealed class SdkSchema
{
    public string Title { get; set; } = "ApiClient";
    public string Version { get; set; } = "1.0.0";
    public string? BaseUrl { get; set; }
    public string SourceKind { get; set; } = "openapi";
    public List<SdkType> Types { get; set; } = new();
    public List<SdkOperation> Operations { get; set; } = new();
}

public sealed class SdkType
{
    public string Name { get; set; } = "";
    public bool IsEnum { get; set; }
    public List<SdkField> Fields { get; set; } = new();
    public List<string> EnumValues { get; set; } = new();
}

public sealed class SdkField
{
    public string Name { get; set; } = "";
    public string WireName { get; set; } = "";
    /// <summary>Canonical type name: <c>string</c>, <c>int32</c>, <c>int64</c>, <c>number</c>,
    /// <c>bool</c>, <c>bytes</c>, <c>any</c>, or a named <see cref="SdkType.Name"/>.</summary>
    public string TypeName { get; set; } = "any";
    public bool IsArray { get; set; }
    public bool IsNullable { get; set; }
    public bool IsRequired { get; set; }
}

public sealed class SdkParam
{
    public string Name { get; set; } = "";
    public string WireName { get; set; } = "";
    public string TypeName { get; set; } = "string";
    public bool IsRequired { get; set; }
}

public sealed class SdkOperation
{
    public string Name { get; set; } = "";
    public string? ServiceName { get; set; }
    public string HttpMethod { get; set; } = "GET";
    public string PathTemplate { get; set; } = "/";
    public List<SdkParam> PathParams { get; set; } = new();
    public List<SdkParam> QueryParams { get; set; } = new();
    public string? RequestType { get; set; }
    public string? ResponseType { get; set; }
    public bool ResponseIsArray { get; set; }
    public bool IsGrpc { get; set; }
    public bool ClientStreaming { get; set; }
    public bool ServerStreaming { get; set; }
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
        var schema = new SdkSchema { SourceKind = "openapi" };
        var typeMap = new Dictionary<string, SdkType>(StringComparer.OrdinalIgnoreCase);

        if (root.TryGetProperty("info", out var info) && info.ValueKind == JsonValueKind.Object)
        {
            if (info.TryGetProperty("title", out var t) && t.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(t.GetString()))
                schema.Title = t.GetString()!;
            if (info.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(v.GetString()))
                schema.Version = v.GetString()!;
        }
        if (root.TryGetProperty("servers", out var servers) && servers.ValueKind == JsonValueKind.Array &&
            servers.GetArrayLength() > 0 && servers[0].TryGetProperty("url", out var urlEl) && urlEl.ValueKind == JsonValueKind.String)
        {
            schema.BaseUrl = MarkdownSecrets.RedactUrl(urlEl.GetString() ?? "");
        }

        // Parse named schemas from components.schemas (OpenAPI 3.x) or definitions (Swagger 2.0)
        if (root.TryGetProperty("components", out var comps) && comps.ValueKind == JsonValueKind.Object &&
            comps.TryGetProperty("schemas", out var schemasEl) && schemasEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in schemasEl.EnumerateObject())
                RegisterOpenApiSchema(prop.Name, prop.Value, root, typeMap, depth: 0);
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
                var pathLevelParams = ParseOpenApiParams(pathProp.Value, root);

                foreach (var opProp in pathProp.Value.EnumerateObject())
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

                    var allParams = new Dictionary<string, (string In, SdkParam Param)>(StringComparer.OrdinalIgnoreCase);
                    foreach (var p in pathLevelParams) allParams[$"{p.In}:{p.Param.WireName}"] = p;
                    foreach (var p in ParseOpenApiParams(opEl, root)) allParams[$"{p.In}:{p.Param.WireName}"] = p;
                    foreach (var (_, (loc, param)) in allParams)
                    {
                        if (loc.Equals("path", StringComparison.OrdinalIgnoreCase)) op.PathParams.Add(param);
                        else if (loc.Equals("query", StringComparison.OrdinalIgnoreCase)) op.QueryParams.Add(param);
                    }

                    // Request body (OpenAPI 3.x requestBody or Swagger 2.0 in:body parameter)
                    if (opEl.TryGetProperty("requestBody", out var reqBody))
                    {
                        var rb = Deref(reqBody, root);
                        if (ExtractJsonContentSchema(rb) is { } rbSchema)
                        {
                            var (typeName, _) = ResolveOpenApiType(rbSchema, opName + "Request", root, typeMap, 0);
                            op.RequestType = typeName;
                        }
                    }

                    // Response body (first 2xx JSON response)
                    if (opEl.TryGetProperty("responses", out var responses) && responses.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var r in responses.EnumerateObject())
                        {
                            if (!r.Name.StartsWith('2')) continue;
                            var rObj = Deref(r.Value, root);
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

        schema.Types.AddRange(typeMap.Values.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase));
        return schema;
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
            if (Uri.TryCreate(safeUrl, UriKind.Absolute, out var uri))
            {
                schema.BaseUrl ??= uri.GetLeftPart(UriPartial.Authority);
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
            string key = $"{method} {path}";
            if (!opsByKey.TryGetValue(key, out var op))
            {
                string opName = BuildOperationName(method, path);
                op = new SdkOperation
                {
                    Name = opName,
                    HttpMethod = method,
                    PathTemplate = path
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

            if (op.RequestType is null && !string.IsNullOrWhiteSpace(entry.RequestBody) && entry.RequestBodyEncoding is null)
            {
                var (reqType, _) = InferFromJsonSample(entry.RequestBody, op.Name + "Request", typeMap);
                if (reqType is not null) op.RequestType = reqType;
            }
            if (op.ResponseType is null && !string.IsNullOrWhiteSpace(entry.ResponseBody) && entry.ResponseBodyEncoding is null)
            {
                var (respType, isArr) = InferFromJsonSample(entry.ResponseBody, op.Name + "Response", typeMap);
                if (respType is not null)
                {
                    op.ResponseType = respType;
                    op.ResponseIsArray = isArr;
                }
            }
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
                if (el.GetArrayLength() == 0) return ("any", true);
                var (itemType, _) = InferJsonElement(el[0], suggestedName + "Item", typeMap, depth + 1);
                return (itemType, true);
            case JsonValueKind.Object:
                if (!typeMap.TryGetValue(suggestedName, out var t))
                {
                    t = new SdkType { Name = suggestedName };
                    typeMap[suggestedName] = t;
                }
                foreach (var prop in el.EnumerateObject())
                {
                    if (t.Fields.Any(f => f.WireName == prop.Name)) continue;
                    var (ft, isArr) = InferJsonElement(prop.Value, suggestedName + "_" + prop.Name, typeMap, depth + 1);
                    t.Fields.Add(new SdkField
                    {
                        Name = prop.Name,
                        WireName = prop.Name,
                        TypeName = ft,
                        IsArray = isArr,
                        IsNullable = prop.Value.ValueKind == JsonValueKind.Null,
                        IsRequired = prop.Value.ValueKind != JsonValueKind.Null
                    });
                }
                return (suggestedName, false);
            default:
                return ("any", false);
        }
    }

    private static void RegisterOpenApiSchema(
        string name, JsonElement schemaEl, JsonElement root, Dictionary<string, SdkType> typeMap, int depth)
    {
        if (depth >= MaxDepth || typeMap.ContainsKey(name)) return;
        schemaEl = Deref(schemaEl, root);

        if (schemaEl.TryGetProperty("enum", out var enumEl) && enumEl.ValueKind == JsonValueKind.Array)
        {
            var et = new SdkType { Name = name, IsEnum = true };
            foreach (var v in enumEl.EnumerateArray())
                et.EnumValues.Add(v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.GetRawText());
            typeMap[name] = et;
            return;
        }

        if (schemaEl.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
        {
            var reqSet = new HashSet<string>(StringComparer.Ordinal);
            if (schemaEl.TryGetProperty("required", out var reqEl) && reqEl.ValueKind == JsonValueKind.Array)
                foreach (var r in reqEl.EnumerateArray())
                    if (r.ValueKind == JsonValueKind.String && r.GetString() is { } rs) reqSet.Add(rs);

            var t = new SdkType { Name = name };
            typeMap[name] = t; // insert early to break cycles cleanly
            foreach (var prop in props.EnumerateObject())
            {
                bool nullable = prop.Value.ValueKind == JsonValueKind.Object &&
                    prop.Value.TryGetProperty("nullable", out var nEl) && nEl.ValueKind == JsonValueKind.True;
                var (ft, isArr) = ResolveOpenApiType(prop.Value, name + "_" + prop.Name, root, typeMap, depth + 1);
                t.Fields.Add(new SdkField
                {
                    Name = prop.Name,
                    WireName = prop.Name,
                    TypeName = ft,
                    IsArray = isArr,
                    IsNullable = nullable || !reqSet.Contains(prop.Name),
                    IsRequired = reqSet.Contains(prop.Name)
                });
            }
        }
    }

    private static (string TypeName, bool IsArray) ResolveOpenApiType(
        JsonElement schemaEl, string fallbackName, JsonElement root, Dictionary<string, SdkType> typeMap, int depth)
    {
        if (depth >= MaxDepth || schemaEl.ValueKind != JsonValueKind.Object) return ("any", false);

        if (schemaEl.TryGetProperty("$ref", out var refEl) && refEl.ValueKind == JsonValueKind.String &&
            refEl.GetString() is { } refStr && refStr.StartsWith("#/", StringComparison.Ordinal))
        {
            string refName = refStr.Split('/')[^1];
            if (!typeMap.ContainsKey(refName))
            {
                var target = Deref(schemaEl, root);
                RegisterOpenApiSchema(refName, target, root, typeMap, depth + 1);
            }
            return typeMap.ContainsKey(refName) ? (refName, false) : ("any", false);
        }

        string? type = null;
        if (schemaEl.TryGetProperty("type", out var tEl))
        {
            if (tEl.ValueKind == JsonValueKind.String) type = tEl.GetString();
            else if (tEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in tEl.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String && item.GetString() != "null")
                    { type = item.GetString(); break; }
            }
        }

        string? format = schemaEl.TryGetProperty("format", out var fEl) && fEl.ValueKind == JsonValueKind.String ? fEl.GetString() : null;

        if (type == "array" && schemaEl.TryGetProperty("items", out var itemsEl))
        {
            var (itemType, _) = ResolveOpenApiType(itemsEl, fallbackName + "Item", root, typeMap, depth + 1);
            return (itemType, true);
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
            string pType = "string";
            if (p.TryGetProperty("schema", out var sEl) && sEl.ValueKind == JsonValueKind.Object &&
                sEl.TryGetProperty("type", out var stEl) && stEl.ValueKind == JsonValueKind.String)
            {
                pType = stEl.GetString() switch
                {
                    "integer" => "int32",
                    "number" => "number",
                    "boolean" => "bool",
                    _ => "string"
                };
            }
            list.Add((loc, new SdkParam { Name = name, WireName = name, TypeName = pType, IsRequired = req || loc.Equals("path", StringComparison.OrdinalIgnoreCase) }));
        }
        return list;
    }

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
        JsonElement cur = root;
        foreach (string rawSeg in pointer[2..].Split('/'))
        {
            string seg = rawSeg.Replace("~1", "/").Replace("~0", "~");
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(seg, out cur))
                return el;
        }
        return Deref(cur, root, depth + 1);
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
