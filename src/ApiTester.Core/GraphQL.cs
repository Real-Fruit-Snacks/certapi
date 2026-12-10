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
    /// without a read-only <paramref name="operationName"/>, or invalid/empty documents.</summary>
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
        int braceDepth = 0;
        int parenDepth = 0;

        while (i < n)
        {
            SkipIgnored(document, ref i);
            if (i >= n) break;

            char c = document[i];

            // Skip strings (both block """...""" and single-line "...") so keywords inside literals
            // never confuse top-level operation scanning.
            if (c == '"')
            {
                SkipString(document, ref i);
                continue;
            }

            if (c == '{')
            {
                if (braceDepth == 0 && parenDepth == 0)
                {
                    // Shorthand anonymous query: `{ field }`
                    ops.Add(("query", null));
                }
                braceDepth++;
                i++;
                continue;
            }
            if (c == '}')
            {
                if (braceDepth > 0) braceDepth--;
                i++;
                continue;
            }
            if (c == '(') { parenDepth++; i++; continue; }
            if (c == ')') { if (parenDepth > 0) parenDepth--; i++; continue; }

            if (braceDepth == 0 && parenDepth == 0 && IsNameStart(c))
            {
                string kw = ReadName(document, ref i);
                if (kw is "query" or "mutation" or "subscription")
                {
                    SkipIgnored(document, ref i);
                    string? name = null;
                    if (i < n && IsNameStart(document[i]))
                        name = ReadName(document, ref i);
                    ops.Add((kw, name));

                    // Advance past optional variable definitions, directives, and the selection set.
                    if (!SkipToMatchingSelectionSet(document, ref i))
                        return "unknown";
                    continue;
                }
                if (kw == "fragment")
                {
                    if (!SkipToMatchingSelectionSet(document, ref i))
                        return "unknown";
                    continue;
                }
                // Unknown top-level keyword (e.g., SDL type/schema or malformed syntax): fail closed.
                return "unknown";
            }

            // Unexpected top-level punctuation outside any definition: fail closed.
            if (braceDepth == 0 && parenDepth == 0)
                return "unknown";

            i++;
        }

        if (ops.Count == 0)
            return "unknown";

        if (!string.IsNullOrWhiteSpace(operationName))
        {
            string wanted = operationName.Trim();
            foreach (var op in ops)
            {
                if (string.Equals(op.Name, wanted, StringComparison.Ordinal))
                    return op.Kind;
            }
            return "unknown";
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

    private static bool SkipToMatchingSelectionSet(string s, ref int i)
    {
        int n = s.Length;
        int depth = 0;
        bool sawOpeningBrace = false;

        while (i < n)
        {
            SkipIgnored(s, ref i);
            if (i >= n) break;
            char c = s[i];
            if (c == '"')
            {
                SkipString(s, ref i);
                continue;
            }
            if (c == '{')
            {
                sawOpeningBrace = true;
                depth++;
                i++;
                continue;
            }
            if (c == '}')
            {
                if (!sawOpeningBrace) return false;
                depth--;
                i++;
                if (depth == 0) return true;
                continue;
            }
            i++;
        }
        return sawOpeningBrace && depth == 0;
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

    private static void SkipString(string s, ref int i)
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
                    return;
                }
                i++;
            }
            return;
        }

        i++; // opening '"'
        while (i < n)
        {
            char c = s[i++];
            if (c == '\\' && i < n) { i++; continue; }
            if (c == '"' || c == '\n' || c == '\r') return;
        }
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
