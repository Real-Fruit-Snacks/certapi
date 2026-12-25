using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>What the collection importers (Postman, Insomnia, Bruno, .http) have in common: path
/// parameters, percent-encoded rows, and variables whose values are built from other variables.</summary>
internal static class ImportText
{
    private static readonly Dictionary<string, string> NoVariables = new();

    /// <summary>Text as it is once <c>{{name}}</c> is filled in from <paramref name="values"/>; every other
    /// token stays, an <c>{{env:NAME}}</c> too: that one is read when the request is sent.</summary>
    public static string Fill(string text, IReadOnlyDictionary<string, string> values) =>
        VariableResolver.Resolve(text, values, static _ => null).Result;

    /// <summary>The variables a text refers to.</summary>
    public static IReadOnlyList<string> Tokens(string text) =>
        VariableResolver.Resolve(text, NoVariables, static _ => null).Unresolved;

    /// <summary>The JSON document an import starts from.</summary>
    public static JsonElement ParseJson(string text)
    {
        string start = text.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (start.StartsWith("type: collection.insomnia.rest/5", StringComparison.Ordinal))
            throw new FormatException("this is an Insomnia v5 export, which is YAML. Export it as Insomnia v4 (JSON) and import that.");
        if (start.Length > 0 && start[0] is not ('{' or '['))
            throw new FormatException("this is not JSON; it looks like YAML or other text. Export it as JSON.");
        try { return JsonDocument.Parse(text).RootElement; }
        catch (JsonException ex) { throw new FormatException("Not JSON: " + Reason(ex)); }
    }

    /// <summary>What is wrong with a text that is not JSON. The message for a word that is none of true,
    /// false and null quotes everything from there on, and the file can hold passwords and keys.</summary>
    public static string Reason(Exception ex)
    {
        const string literal = "' is an invalid JSON literal.";
        int at = ex.Message.LastIndexOf(literal, StringComparison.Ordinal);
        return at < 0 ? ex.Message : "There is an invalid JSON literal." + ex.Message[(at + literal.Length)..];
    }

    /// <summary>Puts <c>http://</c> before the addresses that name a host without a scheme, as the tools do
    /// that the requests come from. One that starts with a variable stays: the variable may hold the scheme.</summary>
    public static void AddScheme(CollectionNode node)
    {
        foreach (var child in node.Children) AddScheme(child);
        if (node.Request is { } request && request.Path.Trim() is { Length: > 0 } address && address[0] is not ('/' or '.' or '{'))
            request.Path = CurlParser.WithScheme(address);
    }

    /// <summary>A query value as it reads before it is percent-encoded, which this product does when it
    /// sends the row. The tools keep a value as it was typed, encoded or not.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static string Decoded(string value, bool plusIsSpace) =>
        value.IndexOfAny(['%', '+']) < 0 ? value
        : VariableResolver.EscapeOutsideTokens(value, s => Uri.UnescapeDataString(plusIsSpace ? s.Replace('+', ' ') : s));

    /// <summary>Adds the query parameters of a request, written as its tool keeps them (see
    /// <see cref="Decoded"/>). When a row cannot hold one of them, the enabled ones go into the address.</summary>
    /// <remarks>A null value is a name without a '=', as in <c>?wsdl</c>.</remarks>
    public static void AddQuery(RequestModel model, List<(string Key, string? Value, bool Enabled)> rows, bool plusIsSpace)
    {
        bool fits = true;
        string query = "";
        foreach (var (key, value, enabled) in rows)
        {
            if (!enabled) continue;
            fits &= QueryString.SurvivesDecoding(key) && QueryString.SurvivesDecoding(value ?? "");
            query += (query.Length > 0 ? "&" : "") + Part(key) + (value is null ? "" : "=" + Part(value));
        }
        fits &= !QueryString.HasBareName(query);
        if (!fits) model.Path = RequestUrl.WithParams(model.Path, [], _ => QueryString.ForAddress(query));
        foreach (var (key, value, enabled) in rows)
            if (fits || !enabled)
                model.QueryParams.Add(new ParamRow { Key = Decoded(key, plusIsSpace), Value = Decoded(value ?? "", plusIsSpace), Enabled = enabled });

        string Part(string typed) => QueryString.SurvivesDecoding(typed)
            ? VariableResolver.EscapeOutsideTokens(Decoded(typed, plusIsSpace), Uri.EscapeDataString) : typed;
    }

    /// <summary>A request without a list of parameters has them in its address only.</summary>
    public static void SplitQuery(RequestModel model, string url, bool exact = false)
    {
        (model.Path, var query) = RequestUrl.SplitForEditing(url, exact);
        foreach (var kv in query) model.QueryParams.Add(new ParamRow { Key = kv.Key, Value = kv.Value });
    }

    /// <summary>An address with its <c>:name</c> path parameters filled in. A parameter is a whole segment:
    /// <c>:id</c> is no part of <c>:idType</c>. A name <paramref name="valueOf"/> does not know stays.</summary>
    /// <param name="inParentheses">Also fill in the parameters of an OData call, <c>Users(':id')</c>.</param>
    public static string FillPath(string address, Func<string, string?> valueOf, bool inParentheses = false)
    {
        if (!address.Contains("/:", StringComparison.Ordinal) && !(inParentheses && address.Contains(':') && address.Contains('('))) return address;
        int end = address.IndexOfAny(['?', '#']);
        if (end < 0) end = address.Length;
        var segments = address[..end].Split('/');
        for (int i = 1; i < segments.Length; i++)
        {
            string segment = segments[i];
            if (segment.Length > 1 && segment[0] == ':') segments[i] = PathValue(valueOf(segment[1..])) ?? segment;
            else if (inParentheses && segment.IndexOf('(') > 0 && segment.EndsWith(')')) segments[i] = FillCall(segment, valueOf);
        }
        return string.Join("/", segments) + address[end..];
    }

    private static string FillCall(string segment, Func<string, string?> valueOf)
    {
        var filled = new StringBuilder();
        for (int i = 0; i < segment.Length; i++)
        {
            int end = i + 1;
            while (segment[i] == ':' && end < segment.Length && (char.IsAsciiLetterOrDigit(segment[end]) || segment[end] == '_')) end++;
            if (end > i + 1 && PathValue(valueOf(segment[(i + 1)..end])) is { } value) { filled.Append(value); i = end - 1; }
            else filled.Append(segment[i]);
        }
        return filled.ToString();
    }

    // A '?' or '#' in the value would end the path.
    private static string? PathValue(string? value) => value?.Replace("?", "%3F").Replace("#", "%23");

    /// <summary>Fills in the values that refer to other variables of the same set. The tools these files
    /// come from look a value up again until no token is left; here a value is used as it is stored. A
    /// value that takes in a secret one becomes a secret itself, and the token of a secret whose value
    /// the file leaves out stays. Returns the names of the values that changed.</summary>
    public static List<string> Expand(IReadOnlyList<Variable> variables)
    {
        const int longest = 100_000;   // values that double each other never grow past this
        var changed = new List<string>();
        if (!variables.Any(v => v.Value.Contains("{{", StringComparison.Ordinal))) return changed;
        var byName = new Dictionary<string, Variable>(StringComparer.Ordinal);
        foreach (var v in variables) byName[v.Key] = v;
        var known = new Dictionary<string, string>(StringComparer.Ordinal);
        var visited = new HashSet<string>(StringComparer.Ordinal);

        void Visit(Variable v, int depth)
        {
            if (!visited.Add(v.Key)) return;
            foreach (string name in Tokens(v.Value))
            {
                if (!byName.TryGetValue(name, out var used)) continue;
                if (depth < 100) Visit(used, depth + 1);
                // Not known yet: the values refer to each other in a circle, and the token stays.
                if (used.Secret && (known.ContainsKey(name) || used.Value.Length == 0)) v.Secret = true;
            }
            string value = Fill(v.Value, known);
            if (value != v.Value && value.Length <= longest) { v.Value = value; changed.Add(v.Key); }
            if (!v.Secret || v.Value.Length > 0) known[v.Key] = v.Value;
        }

        foreach (var v in byName.Values) Visit(v, 0);
        return changed;
    }

    /// <summary>As <see cref="Expand(IReadOnlyList{Variable})"/> for an environment, with a warning that
    /// names the values it changed: they no longer follow the ones they were built from.</summary>
    public static void Expand(ApiEnvironment environment, List<string> warnings)
    {
        if (Expand(environment.Variables) is { Count: > 0 } changed)
            warnings.Add($"environment '{environment.Name}': {Listed(changed)} {(changed.Count == 1 ? "is" : "are")} built from other variables. " +
                         "The value is filled in as it is in the file, so it does not change with them.");
        var empty = environment.Variables.Where(v => v.Secret && v.Value.Length == 0).Select(v => v.Key).ToHashSet(StringComparer.Ordinal);
        var open = environment.Variables.Where(v => Tokens(v.Value).Any(empty.Contains)).Select(v => v.Key).ToList();
        if (open.Count > 0)
            warnings.Add($"environment '{environment.Name}': {Listed(open)} {(open.Count == 1 ? "uses" : "use")} a secret whose value is not in the file. " +
                         "Write the whole value out: a variable's value is used as it stands, a {{name}} in it is not filled in.");
    }

    /// <summary>Fills in <paramref name="values"/> everywhere in a request.</summary>
    public static void Fill(RequestModel model, IReadOnlyDictionary<string, string> values)
    {
        if (values.Count == 0) return;
        string F(string? text) => Fill(text ?? "", values);
        model.Path = F(model.Path);
        if (model.Body is not null) model.Body = F(model.Body);
        if (model.AuthUser is not null) model.AuthUser = F(model.AuthUser);
        if (model.AuthSecret is not null) model.AuthSecret = F(model.AuthSecret);
        if (model.AuthScope is not null) model.AuthScope = F(model.AuthScope);
        foreach (var p in model.QueryParams) { p.Key = F(p.Key); p.Value = F(p.Value); }
        foreach (var h in model.Headers) { h.Name = F(h.Name); h.Value = F(h.Value); }
        foreach (var f in model.FormParts) { f.Name = F(f.Name); f.Value = F(f.Value); }
        foreach (var a in model.Assertions) { a.Path = F(a.Path); a.Value = F(a.Value); }
    }

    /// <summary>Names the values a request leaves to the tool it comes from: <c>{{$guid}}</c>,
    /// <c>{{$timestamp}}</c>, <c>{{process.env.X}}</c>.</summary>
    public static void WarnOfMadeUpValues(string name, RequestModel model, List<string> warnings) =>
        WarnOfMadeUpValues(name, Texts(model), warnings);

    public static void WarnOfMadeUpValues(string name, IEnumerable<string?> texts, List<string> warnings)
    {
        var found = new List<string>();
        foreach (var text in texts)
            if (text is not null && text.Contains("{{", StringComparison.Ordinal))
                foreach (string token in Tokens(text))
                    if ((token.StartsWith('$') || token.StartsWith("process.env.", StringComparison.Ordinal)) && !found.Contains(token)) found.Add(token);
        if (found.Count > 0)
            warnings.Add($"'{name}': {string.Join(", ", found.Select(t => "{{" + t + "}}"))} has no value here. Set a variable of that name, " +
                         "or write {{env:NAME}} for an environment variable.");
    }

    private static IEnumerable<string?> Texts(RequestModel m)
    {
        yield return m.Path;
        yield return m.Body;
        yield return m.AuthUser;
        yield return m.AuthSecret;
        foreach (var p in m.QueryParams) { yield return p.Key; yield return p.Value; }
        foreach (var h in m.Headers) yield return h.Value;
        foreach (var f in m.FormParts) yield return f.Value;
    }

    /// <summary>The body's type as an enabled Content-Type row names it, over <paramref name="otherwise"/>. A
    /// type with a variable in it is left to the row, whose value is filled in when the request is sent.</summary>
    public static string ContentTypeOf(RequestModel model, string otherwise)
    {
        var row = model.Headers.LastOrDefault(h => h.Enabled && h.Value.Trim().Length > 0 &&
            h.Name.Trim().Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
        return row is null ? otherwise : row.Value.Contains("{{", StringComparison.Ordinal) ? "(none)" : row.Value.Trim();
    }

    /// <summary>A JSON member as text: a string as it is, a number or anything else as it is written. Null
    /// when there is none.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static string? Text(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) ? Text(v) : null;

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static string? Text(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => v.GetString(),
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        _ => v.GetRawText()
    };

    /// <summary>"a, b and c", cut short when there are many.</summary>
    public static string Listed(IReadOnlyList<string> names)
    {
        if (names.Count > 6) return string.Join(", ", names.Take(5)) + $" and {names.Count - 5} more";
        return names.Count < 2 ? string.Concat(names) : string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1];
    }
}
