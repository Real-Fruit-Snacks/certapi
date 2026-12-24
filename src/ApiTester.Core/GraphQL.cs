using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Builds a GraphQL request body — <c>{ "query": …, "variables": …, "operationName": … }</c> —
/// sent as application/json, and classifies GraphQL executable documents as <c>query</c>,
/// <c>mutation</c>, <c>subscription</c>, or <c>unknown</c> for safe-mode / read-only enforcement.</summary>
public static class GraphQL
{
    /// <summary>Build the JSON body for a GraphQL query, optionally with a JSON object of variables
    /// and/or an explicit operation name.</summary>
    /// <exception cref="JsonException">The variables text is not a JSON object.</exception>
    public static string BuildBody(string query, string? variablesJson = null, string? operationName = null)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("query", query ?? "");
            if (!string.IsNullOrWhiteSpace(operationName))
                writer.WriteString("operationName", operationName.Trim());
            if (!string.IsNullOrWhiteSpace(variablesJson))
            {
                using var doc = JsonDocument.Parse(variablesJson);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    throw new JsonException("GraphQL variables must be a JSON object, e.g. {\"id\":1}.");
                writer.WritePropertyName("variables");
                doc.RootElement.WriteTo(writer);
            }
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <summary>True when <paramref name="document"/> resolves to a read-only GraphQL <c>query</c>
    /// operation (including anonymous shorthand <c>{ ... }</c> and <c>__schema</c> introspection).
    /// Fails closed (returns false) for mutations, subscriptions, mixed multi-operation documents
    /// without a read-only <paramref name="operationName"/>, duplicate operation names, or
    /// malformed/empty documents.</summary>
    public static bool IsReadOnlyQuery(string? document, string? operationName = null) =>
        string.Equals(ClassifyOperation(document, operationName), "query", StringComparison.Ordinal);

    /// <summary>Classifies the executable GraphQL operation in <paramref name="document"/> as
    /// <c>"query"</c>, <c>"mutation"</c>, <c>"subscription"</c>, or <c>"unknown"</c>.</summary>
    public static string ClassifyOperation(string? document, string? operationName = null)
    {
        if (string.IsNullOrWhiteSpace(document))
            return "unknown";

        var ops = new List<(string Kind, string? Name)>();
        int i = 0;
        int n = document.Length;

        while (i < n)
        {
            SkipIgnored(document, ref i);
            if (i >= n) break;

            char c = document[i];

            if (c == '{')
            {
                // Shorthand anonymous query: `{ field }`
                ops.Add(("query", null));
                if (!SkipBalancedSelectionSet(document, ref i))
                    return "unknown";
                continue;
            }

            if (IsNameStart(c))
            {
                string kw = ReadName(document, ref i);
                if (kw is "query" or "mutation" or "subscription")
                {
                    SkipIgnored(document, ref i);
                    string? name = null;
                    if (i < n && IsNameStart(document[i]))
                        name = ReadName(document, ref i);
                    ops.Add((kw, name));

                    if (!SkipHeaderAndSelectionSet(document, ref i))
                        return "unknown";
                    continue;
                }
                if (kw == "fragment")
                {
                    if (!SkipHeaderAndSelectionSet(document, ref i))
                        return "unknown";
                    continue;
                }
                // Unknown top-level keyword (e.g. SDL schema/type or malformed token): fail closed.
                return "unknown";
            }

            // Unexpected top-level token (e.g. stray ')' or '}' or unattached literal): fail closed.
            return "unknown";
        }

        if (ops.Count == 0)
            return "unknown";

        if (!string.IsNullOrWhiteSpace(operationName))
        {
            string wanted = operationName.Trim();
            string? matchedKind = null;
            foreach (var op in ops)
            {
                if (string.Equals(op.Name, wanted, StringComparison.Ordinal))
                {
                    // Duplicate operation names are invalid per GraphQL spec — fail closed!
                    if (matchedKind is not null)
                        return "unknown";
                    matchedKind = op.Kind;
                }
            }
            return matchedKind ?? "unknown";
        }

        if (ops.Count == 1)
            return ops[0].Kind;

        // Multiple executable operations without an explicit operationName: fail closed to the
        // highest-privilege operation present so safe mode can never be bypassed by bundling a
        // query ahead of a mutation.
        if (ops.Any(o => o.Kind == "mutation")) return "mutation";
        if (ops.Any(o => o.Kind == "subscription")) return "subscription";
        return "query";
    }

    /// <summary>Skips optional variable definitions <c>(...)</c> (which may contain nested input
    /// object defaults like <c>$x: In = { a: 1 }</c>), type conditions, and directives <c>@dir(...)</c>,
    /// then skips the balanced top-level selection set <c>{ ... }</c>.</summary>
    private static bool SkipHeaderAndSelectionSet(string s, ref int i)
    {
        int n = s.Length;
        int parenDepth = 0;
        int bracketDepth = 0;

        while (i < n)
        {
            SkipIgnored(s, ref i);
            if (i >= n) return false;
            char c = s[i];
            if (c == '"')
            {
                if (!SkipString(s, ref i)) return false;
                continue;
            }
            if (c == '(') { parenDepth++; i++; continue; }
            if (c == ')') { if (--parenDepth < 0) return false; i++; continue; }
            if (c == '[') { bracketDepth++; i++; continue; }
            if (c == ']') { if (--bracketDepth < 0) return false; i++; continue; }

            if (c == '{')
            {
                if (parenDepth == 0 && bracketDepth == 0)
                    return SkipBalancedSelectionSet(s, ref i);
                // Input-object literal inside (...) or [...] (e.g., `$filter: Filter = { a: 1 }`)
                if (!SkipBalancedSelectionSet(s, ref i)) return false;
                continue;
            }
            if (c == '}') return false;
            i++;
        }
        return false;
    }

    /// <summary>Skips a balanced <c>{ ... }</c> block (respecting strings, comments, parens, and
    /// brackets) starting at <c>s[i] == '{'</c>.</summary>
    private static bool SkipBalancedSelectionSet(string s, ref int i)
    {
        int n = s.Length;
        if (i >= n || s[i] != '{') return false;
        int braceDepth = 0;
        int parenDepth = 0;
        int bracketDepth = 0;

        while (i < n)
        {
            SkipIgnored(s, ref i);
            if (i >= n) return false;
            char c = s[i];
            if (c == '"')
            {
                if (!SkipString(s, ref i)) return false;
                continue;
            }
            if (c == '(') { parenDepth++; i++; continue; }
            if (c == ')') { if (--parenDepth < 0) return false; i++; continue; }
            if (c == '[') { bracketDepth++; i++; continue; }
            if (c == ']') { if (--bracketDepth < 0) return false; i++; continue; }
            if (c == '{') { braceDepth++; i++; continue; }
            if (c == '}')
            {
                braceDepth--;
                i++;
                if (braceDepth == 0)
                    return parenDepth == 0 && bracketDepth == 0;
                continue;
            }
            i++;
        }
        return false;
    }

    private static void SkipIgnored(string s, ref int i)
    {
        int n = s.Length;
        while (i < n)
        {
            char c = s[i];
            if (c is ' ' or '\t' or '\r' or '\n' or ',' or '\uFEFF')
            {
                i++;
                continue;
            }
            if (c == '#')
            {
                while (i < n && s[i] != '\n' && s[i] != '\r') i++;
                continue;
            }
            break;
        }
    }

    private static bool SkipString(string s, ref int i)
    {
        int n = s.Length;
        if (i + 2 < n && s[i] == '"' && s[i + 1] == '"' && s[i + 2] == '"')
        {
            i += 3;
            while (i < n)
            {
                if (s[i] == '\\' && i + 3 < n && s[i + 1] == '"' && s[i + 2] == '"' && s[i + 3] == '"')
                {
                    i += 4;
                    continue;
                }
                if (i + 2 < n && s[i] == '"' && s[i + 1] == '"' && s[i + 2] == '"')
                {
                    i += 3;
                    return true;
                }
                i++;
            }
            return false; // unclosed block string
        }

        i++; // opening '"'
        while (i < n)
        {
            char c = s[i++];
            if (c == '\\')
            {
                if (i >= n) return false;
                i++;
                continue;
            }
            if (c == '"') return true;
            if (c is '\n' or '\r') return false; // unescaped newline in single-line string
        }
        return false; // unclosed string
    }

    private static bool IsNameStart(char c) => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    private static bool IsNameContinue(char c) => IsNameStart(c) || (c >= '0' && c <= '9');

    private static string ReadName(string s, ref int i)
    {
        int start = i;
        while (i < s.Length && IsNameContinue(s[i])) i++;
        return s[start..i];
    }

    /// <summary>Standard GraphQL <c>__schema</c> introspection query.</summary>
    public const string IntrospectionQuery = """
        query IntrospectionQuery {
          __schema {
            queryType { name }
            mutationType { name }
            subscriptionType { name }
            types {
              kind
              name
              description
              fields(includeDeprecated: true) {
                name
                description
                args {
                  name
                  type { ...TypeRef }
                  defaultValue
                }
                type { ...TypeRef }
              }
              inputFields {
                name
                type { ...TypeRef }
                defaultValue
              }
              interfaces { name }
              enumValues(includeDeprecated: true) { name }
              possibleTypes { name }
            }
          }
        }
        fragment TypeRef on __Type {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                  ofType { kind name ofType { kind name ofType { kind name } } }
                }
              }
            }
          }
        }
        """;

    /// <summary>Renders a GraphQL <c>__schema</c> introspection JSON response as clean GraphQL SDL.</summary>
    public static string RenderSdl(string introspectionJson) => RenderSdl(introspectionJson, out _);

    /// <summary>The same, with the number of types the answer describes only down to a list or a
    /// non-null of something it does not name. Those are written as <c>Any</c>.</summary>
    public static string RenderSdl(string introspectionJson, out int cutTypes)
    {
        cutTypes = 0;
        using var doc = JsonDocument.Parse(introspectionJson);
        var schema = LocateSchema(doc.RootElement)
            ?? throw new FormatException("Response does not contain a GraphQL data.__schema object.");

        var sb = new StringBuilder();
        string? queryName = ReadNestedString(schema, "queryType", "name");
        string? mutationName = ReadNestedString(schema, "mutationType", "name");
        string? subName = ReadNestedString(schema, "subscriptionType", "name");

        if (queryName is not null || mutationName is not null || subName is not null)
        {
            sb.AppendLine("schema {");
            if (queryName is not null) sb.AppendLine($"  query: {queryName}");
            if (mutationName is not null) sb.AppendLine($"  mutation: {mutationName}");
            if (subName is not null) sb.AppendLine($"  subscription: {subName}");
            sb.AppendLine("}");
            sb.AppendLine();
        }

        if (schema.TryGetProperty("types", out var types) && types.ValueKind == JsonValueKind.Array)
        {
            foreach (var t in types.EnumerateArray())
            {
                if (t.ValueKind != JsonValueKind.Object) continue;
                string? name = ReadString(t, "name");
                string? kind = ReadString(t, "kind");
                if (string.IsNullOrEmpty(name) || name.StartsWith("__", StringComparison.Ordinal))
                    continue;
                if (kind == "SCALAR" && name is "String" or "Int" or "Float" or "Boolean" or "ID")
                    continue;

                switch (kind)
                {
                    case "SCALAR":
                        sb.AppendLine($"scalar {name}");
                        sb.AppendLine();
                        break;
                    case "ENUM":
                        sb.AppendLine($"enum {name} {{");
                        if (t.TryGetProperty("enumValues", out var evs) && evs.ValueKind == JsonValueKind.Array)
                            foreach (var ev in evs.EnumerateArray())
                                if (ReadString(ev, "name") is { } en) sb.AppendLine($"  {en}");
                        sb.AppendLine("}");
                        sb.AppendLine();
                        break;
                    case "UNION":
                        var members = new List<string>();
                        if (t.TryGetProperty("possibleTypes", out var pts) && pts.ValueKind == JsonValueKind.Array)
                            foreach (var pt in pts.EnumerateArray())
                                if (ReadString(pt, "name") is { } pn) members.Add(pn);
                        sb.AppendLine($"union {name} = {(members.Count > 0 ? string.Join(" | ", members) : "String")}");
                        sb.AppendLine();
                        break;
                    case "INPUT_OBJECT":
                        sb.AppendLine($"input {name} {{");
                        if (t.TryGetProperty("inputFields", out var inFields) && inFields.ValueKind == JsonValueKind.Array)
                            foreach (var f in inFields.EnumerateArray())
                            {
                                string? fn = ReadString(f, "name");
                                if (fn is null) continue;
                                string ft = f.TryGetProperty("type", out var fte) ? FormatTypeRef(fte, ref cutTypes) : "String";
                                sb.AppendLine($"  {fn}: {ft}{DefaultOf(f)}");
                            }
                        sb.AppendLine("}");
                        sb.AppendLine();
                        break;
                    case "OBJECT":
                    case "INTERFACE":
                        string kw = kind == "INTERFACE" ? "interface" : "type";
                        var ifaces = new List<string>();
                        if (kind == "OBJECT" && t.TryGetProperty("interfaces", out var ifs) && ifs.ValueKind == JsonValueKind.Array)
                            foreach (var i in ifs.EnumerateArray())
                                if (ReadString(i, "name") is { } iname) ifaces.Add(iname);
                        string impl = ifaces.Count > 0 ? " implements " + string.Join(" & ", ifaces) : "";
                        sb.AppendLine($"{kw} {name}{impl} {{");
                        if (t.TryGetProperty("fields", out var fields) && fields.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var f in fields.EnumerateArray())
                            {
                                string? fn = ReadString(f, "name");
                                if (fn is null) continue;
                                var argParts = new List<string>();
                                if (f.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
                                {
                                    foreach (var arg in argsEl.EnumerateArray())
                                    {
                                        string? an = ReadString(arg, "name");
                                        if (an is null) continue;
                                        string at = arg.TryGetProperty("type", out var ate) ? FormatTypeRef(ate, ref cutTypes) : "String";
                                        argParts.Add($"{an}: {at}{DefaultOf(arg)}");
                                    }
                                }
                                string argStr = argParts.Count > 0 ? $"({string.Join(", ", argParts)})" : "";
                                string ft = f.TryGetProperty("type", out var fte) ? FormatTypeRef(fte, ref cutTypes) : "String";
                                sb.AppendLine($"  {fn}{argStr}: {ft}");
                            }
                        }
                        sb.AppendLine("}");
                        sb.AppendLine();
                        break;
                }
            }
        }
        return sb.ToString().TrimEnd();
    }

    /// <summary>Summarizes a GraphQL <c>__schema</c> introspection JSON response as plain text.</summary>
    public static string FormatIntrospectionSummary(string introspectionJson)
    {
        using var doc = JsonDocument.Parse(introspectionJson);
        var schema = LocateSchema(doc.RootElement)
            ?? throw new FormatException("Response does not contain a GraphQL data.__schema object.");

        string? q = ReadNestedString(schema, "queryType", "name");
        string? m = ReadNestedString(schema, "mutationType", "name");
        string? s = ReadNestedString(schema, "subscriptionType", "name");
        var userTypes = new List<(string Kind, string Name, int FieldCount)>();
        if (schema.TryGetProperty("types", out var types) && types.ValueKind == JsonValueKind.Array)
        {
            foreach (var t in types.EnumerateArray())
            {
                string? name = ReadString(t, "name");
                string? kind = ReadString(t, "kind");
                if (string.IsNullOrEmpty(name) || name.StartsWith("__", StringComparison.Ordinal)) continue;
                if (kind == "SCALAR" && name is "String" or "Int" or "Float" or "Boolean" or "ID") continue;
                int count = 0;
                if (t.TryGetProperty("fields", out var f) && f.ValueKind == JsonValueKind.Array) count = f.GetArrayLength();
                else if (t.TryGetProperty("inputFields", out var inf) && inf.ValueKind == JsonValueKind.Array) count = inf.GetArrayLength();
                else if (t.TryGetProperty("enumValues", out var ev) && ev.ValueKind == JsonValueKind.Array) count = ev.GetArrayLength();
                userTypes.Add((kind ?? "TYPE", name, count));
            }
        }

        var sb = new StringBuilder();
        sb.AppendLine($"[ok] GraphQL schema: query={q ?? "(none)"}, mutation={m ?? "(none)"}, subscription={s ?? "(none)"}, types={userTypes.Count}");
        foreach (var (kind, name, count) in userTypes.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
            sb.AppendLine($"  {kind,-13} {name} ({count})");
        return sb.ToString().TrimEnd();
    }

    private static JsonElement? LocateSchema(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object &&
            data.TryGetProperty("__schema", out var sch) && sch.ValueKind == JsonValueKind.Object)
            return sch;
        if (root.TryGetProperty("__schema", out var direct) && direct.ValueKind == JsonValueKind.Object)
            return direct;
        return null;
    }

    private static string FormatTypeRef(JsonElement t, ref int cut, int depth = 0)
    {
        if (depth <= 10 && t.ValueKind == JsonValueKind.Object)
        {
            string? kind = ReadString(t, "kind");
            if (kind == "NON_NULL" && t.TryGetProperty("ofType", out var inner))
                return FormatTypeRef(inner, ref cut, depth + 1) + "!";
            if (kind == "LIST" && t.TryGetProperty("ofType", out var item))
                return "[" + FormatTypeRef(item, ref cut, depth + 1) + "]";
            if (ReadString(t, "name") is { } name) return name;
        }
        cut++;
        return "Any";
    }

    /// <summary>The default of an argument or input field, which the server gives as GraphQL text.</summary>
    private static string DefaultOf(JsonElement value) =>
        ReadString(value, "defaultValue") is { } text ? " = " + text : "";

    private static string? ReadString(JsonElement el, string prop) =>
        el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    private static string? ReadNestedString(JsonElement el, string prop, string child) =>
        el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Object
            ? ReadString(v, child) : null;
}
