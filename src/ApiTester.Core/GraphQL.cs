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
}
