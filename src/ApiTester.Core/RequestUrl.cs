namespace ApiTester.Core;

/// <summary>URL composition shared by the request editor: base URL + path + query parameters.</summary>
public static class RequestUrl
{
    /// <summary>Combine a base URL, a path, and the enabled query parameters into a full URL. A query
    /// written in the address itself is sent as written, with the parameters after it.</summary>
    public static string Effective(string? baseUrl, string path,
        IEnumerable<KeyValuePair<string, string>> enabledParams) =>
        WithParams(UrlCombine(baseUrl, path), enabledParams, QueryString.Build);

    /// <summary>Like <see cref="Effective"/>, but for an export: <c>{{variable}}</c> tokens in the
    /// parameters stay literal instead of being percent-escaped.</summary>
    public static string EffectiveTemplate(string? baseUrl, string path,
        IEnumerable<KeyValuePair<string, string>> enabledParams) =>
        WithParams(UrlCombine(baseUrl, path), enabledParams, QueryString.BuildTemplate);

    /// <summary>Split a path or full URL into its path and the parsed query parameters. A fragment
    /// stays with the path: it is not part of the last parameter's value. A query that parameters cannot
    /// hold unchanged stays too, and is sent as written, with the variables in it encoded.</summary>
    /// <param name="exact">Also keep a query in the address that parameters would write in another way,
    /// <c>a+b</c> as <c>a%20b</c>.</param>
    public static (string PathNoQuery, List<KeyValuePair<string, string>> Params) SplitForEditing(string pathOrUrl, bool exact = false)
    {
        var (path, query, fragment) = Pieces(pathOrUrl ?? "");
        // A parameter is encoded when it is sent, so a variable in it is not to be encoded before.
        var pairs = QueryString.Parse(VariableResolver.PlainVariables(query));
        return QueryString.SurvivesDecoding(query) && !QueryString.HasBareName(query) &&
               (!exact || QueryString.BuildTemplate(pairs) == VariableResolver.PlainVariables(query))
            ? (path + fragment, pairs) : (path + "?" + QueryString.ForAddress(query) + fragment, []);
    }

    /// <summary>The address with the parameters in its query, before any fragment. A workspace can hold
    /// the same query twice, in the address and as rows made from it, so a row that only repeats a pair
    /// of the address is not sent a second time.</summary>
    internal static string WithParams(string address, IEnumerable<KeyValuePair<string, string>> enabledParams,
        Func<IEnumerable<KeyValuePair<string, string>>, string> build)
    {
        var (bare, own, fragment) = Pieces(address);
        string q;
        if (own.Length == 0) q = build(enabledParams);
        else
        {
            var rows = enabledParams.ToList();
            var added = new List<KeyValuePair<string, string>>(rows);
            bool rowsHoldItAll = true;
            foreach (var pair in QueryString.Parse(own))
            {
                int same = added.FindIndex(r => r.Key == pair.Key && r.Value == pair.Value);
                if (same >= 0) added.RemoveAt(same);
                else rowsHoldItAll = false;
            }
            string extra = build(added);
            q = rowsHoldItAll ? build(rows) : extra.Length == 0 ? own : own.EndsWith('&') ? own + extra : own + "&" + extra;
        }
        return q.Length == 0 ? bare + fragment : bare + "?" + q + fragment;
    }

    /// <summary>An address as the part before its query, the raw query (no leading '?') and the fragment
    /// ('#' included). A '?' after the '#' belongs to the fragment, and a '#' inside a
    /// <c>{{variable}}</c> token to the variable's name.</summary>
    private static (string Bare, string Query, string Fragment) Pieces(string address)
    {
        int hash = address.IndexOf('#');
        while (hash > 0)
        {
            int open = address.LastIndexOf("{{", hash, StringComparison.Ordinal);
            int close = open < 0 ? -1 : address.IndexOf("}}", open, StringComparison.Ordinal);
            if (close < hash) break;
            hash = address.IndexOf('#', close);
        }
        string fragment = hash < 0 ? "" : address[hash..];
        var (bare, query) = QueryString.Split(hash < 0 ? address : address[..hash]);
        return (bare, query, fragment);
    }

    /// <summary>Append query parameters to a URL, percent-encoded, after any query it already has
    /// and before any fragment. The existing query is left byte-for-byte as it was.</summary>
    public static string AppendQuery(string url, IEnumerable<KeyValuePair<string, string>> pairs)
    {
        var q = QueryString.Build(pairs);
        if (q.Length == 0) return url;
        int hash = url.IndexOf('#');
        string fragment = hash >= 0 ? url[hash..] : "";
        string head = hash >= 0 ? url[..hash] : url;
        string sep = !head.Contains('?') ? "?" : head.EndsWith('?') || head.EndsWith('&') ? "" : "&";
        return head + sep + q + fragment;
    }

    // As UrlHelper.Combine, except that a query in the base URL ends up behind the path, where the
    // server reads it as a query.
    private static string UrlCombine(string? baseUrl, string? path)
    {
        path = (path ?? "").Trim();
        baseUrl = (baseUrl ?? "").Trim();
        if (path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return path;
        if (string.IsNullOrEmpty(baseUrl)) return path;
        if (string.IsNullOrEmpty(path)) return baseUrl;
        if (baseUrl.Contains('?') && Pieces(baseUrl) is { Query.Length: > 0, Fragment: "" } based)
        {
            var (bare, query, fragment) = Pieces(path);
            return based.Bare.TrimEnd('/') + "/" + bare.TrimStart('/') + "?" + based.Query +
                   (query.Length > 0 ? "&" + query : "") + fragment;
        }
        return baseUrl.TrimEnd('/') + "/" + path.TrimStart('/');
    }
}
