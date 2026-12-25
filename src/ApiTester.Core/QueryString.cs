using System.Text;

namespace ApiTester.Core;

/// <summary>Parse and compose the query-string portion of a URL with correct encoding.</summary>
public static class QueryString
{
    /// <summary>Split a URL (or path) into the part before '?' and the raw query (no leading '?').</summary>
    public static (string Path, string Query) Split(string url)
    {
        url ??= "";
        int i = url.IndexOf('?');
        return i < 0 ? (url, "") : (url[..i], url[(i + 1)..]);
    }

    /// <summary>Parse a raw query string (no leading '?') into decoded key/value pairs.</summary>
    public static List<KeyValuePair<string, string>> Parse(string query)
    {
        var list = new List<KeyValuePair<string, string>>();
        if (string.IsNullOrEmpty(query)) return list;
        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            string k = eq < 0 ? part : part[..eq];
            string v = eq < 0 ? "" : part[(eq + 1)..];
            list.Add(new(Decode(k), Decode(v)));
        }
        return list;
    }

    /// <summary>Whether a raw query, or a part of one, is the same bytes again after <see cref="Parse"/>
    /// and <see cref="Build(IEnumerable{KeyValuePair{string, string}})"/>. One with an escape that is not
    /// UTF-8 (<c>%E9</c>) is not: no text stands for that byte, and it would be sent as <c>%25E9</c>.</summary>
    internal static bool SurvivesDecoding(string query)
    {
        if (!query.Contains('%')) return true;
        byte[] raw = Encoding.UTF8.GetBytes(query);
        return System.Net.WebUtility.UrlDecodeToBytes(raw, 0, raw.Length).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(Decode(query)));
    }

    /// <summary>Whether a raw query has a name without a '=', as in <c>?wsdl</c>, which would be sent as
    /// <c>?wsdl=</c> from a pair.</summary>
    internal static bool HasBareName(string query)
    {
        foreach (var part in query.Split('&'))
            if (part.Length > 0 && !part.Contains('=')) return true;
        return false;
    }

    /// <summary>A raw query that stays in the address: the variables in its pairs are percent-encoded as
    /// they are filled in, like those of a parameter. One that is a part by itself, <c>?{{query}}</c>, can
    /// hold several pairs and goes in as it is.</summary>
    internal static string ForAddress(string query) =>
        !query.Contains("{{", StringComparison.Ordinal) ? query
        : string.Join('&', query.Split('&').Select(part => part.Contains('=') ? VariableResolver.EncodeVariables(part) : part));

    /// <summary>Build a raw query string (encoded, no leading '?') from pairs; "" if none.</summary>
    public static string Build(IEnumerable<KeyValuePair<string, string>> pairs) =>
        Build(pairs, Uri.EscapeDataString);

    /// <summary>Build a raw query string for an *export*: escaped exactly as <see cref="Build"/>
    /// escapes it, except that <c>{{variable}}</c> tokens in a key or value stay literal.</summary>
    public static string BuildTemplate(IEnumerable<KeyValuePair<string, string>> pairs) =>
        Build(pairs, s => VariableResolver.EscapeOutsideTokens(s, Uri.EscapeDataString));

    private static string Build(IEnumerable<KeyValuePair<string, string>> pairs, Func<string, string> escape)
    {
        var sb = new StringBuilder();
        foreach (var p in pairs)
        {
            if (sb.Length > 0) sb.Append('&');
            sb.Append(escape(p.Key)).Append('=').Append(escape(p.Value));
        }
        return sb.ToString();
    }

    /// <summary>Replace the query portion of <paramref name="url"/> with the given pairs.</summary>
    public static string Compose(string url, IEnumerable<KeyValuePair<string, string>> pairs)
    {
        var (path, _) = Split(url);
        var q = Build(pairs);
        return q.Length == 0 ? path : path + "?" + q;
    }

    /// <summary>Like <see cref="Compose"/>, but keeps <c>{{variable}}</c> tokens literal —
    /// see <see cref="BuildTemplate"/>.</summary>
    public static string ComposeTemplate(string url, IEnumerable<KeyValuePair<string, string>> pairs)
    {
        var (path, _) = Split(url);
        var q = BuildTemplate(pairs);
        return q.Length == 0 ? path : path + "?" + q;
    }

    private static string Decode(string s) => Uri.UnescapeDataString(s.Replace('+', ' '));
}
