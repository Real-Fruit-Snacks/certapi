using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>Links on a page: the href/src/action/srcset values of HTML, and url(…) in CSS,
/// resolved against the page (and its &lt;base href&gt;).</summary>
public static class LinkExtractor
{
    private static readonly Regex Attribute = AttributeRegex();
    // Made at run time: compiled into the program, an expression takes several KB and is no faster here.
    private static Regex? _attributeRegex;
    private static Regex AttributeRegex() => _attributeRegex ??= new Regex(@"\b(?:href|src|action|data-src|poster)\s*=\s*(?:""([^""]*)""|'([^']*)'|([^\s>""']+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(2000));
    private static readonly Regex SrcSet = SrcSetRegex();
    private static Regex? _srcSetRegex;
    private static Regex SrcSetRegex() => _srcSetRegex ??= new Regex(@"\bsrcset\s*=\s*(?:""([^""]*)""|'([^']*)')", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(2000));
    private static readonly Regex CssUrl = CssUrlRegex();
    private static Regex? _cssUrlRegex;
    private static Regex CssUrlRegex() => _cssUrlRegex ??= new Regex(@"url\(\s*(?:""([^""]*)""|'([^']*)'|([^)\s]+))\s*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(2000));
    private static readonly Regex Base = BaseRegex();
    private static Regex? _baseRegex;
    private static Regex BaseRegex() => _baseRegex ??= new Regex(@"<base\b[^>]*\bhref\s*=\s*(?:""([^""]*)""|'([^']*)')", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(2000));
    private static readonly Regex Comments = CommentsRegex();
    private static Regex? _commentsRegex;
    private static Regex CommentsRegex() => _commentsRegex ??= new Regex(@"<!--.*?-->", RegexOptions.Singleline, TimeSpan.FromMilliseconds(2000));

    public static IReadOnlyList<Uri> Extract(string text, Uri page, bool css)
    {
        var found = new List<Uri>();
        var baseUri = page;
        try
        {
            if (!css)
            {
                text = Comments.Replace(text, "");
                baseUri = BaseOf(text, page);
                foreach (Match m in Attribute.Matches(text)) Add(Value(m));
                foreach (Match m in SrcSet.Matches(text))
                    AddCandidates(Value(m));
            }
            foreach (Match m in CssUrl.Matches(text)) Add(Value(m));
        }
        catch (RegexMatchTimeoutException) { /* a pathological page yields what was found so far */ }
        return found.Distinct().ToList();

        // srcset: an address up to white space, then its size up to a comma. An address may hold commas itself
        // (data:image/gif;base64,…), except as its last character, where they end the entry.
        void AddCandidates(string list)
        {
            for (int i = 0; i < list.Length;)
            {
                while (i < list.Length && (char.IsWhiteSpace(list[i]) || list[i] == ',')) i++;
                int start = i;
                while (i < list.Length && !char.IsWhiteSpace(list[i])) i++;
                string address = list[start..i];
                Add(address.TrimEnd(','));
                if (!address.EndsWith(','))
                    while (i < list.Length && list[i] != ',') i++;
            }
        }

        void Add(string raw)
        {
            string v = WebUtility.HtmlDecode(raw.Trim());
            if (v.Length == 0 || v.StartsWith('#')) return;
            if (v.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) || v.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
                v.StartsWith("data:", StringComparison.OrdinalIgnoreCase) || v.StartsWith("tel:", StringComparison.OrdinalIgnoreCase) ||
                v.StartsWith("blob:", StringComparison.OrdinalIgnoreCase)) return;
            if (!Uri.TryCreate(baseUri, v, out var abs) || abs.Scheme is not ("http" or "https")) return;
            found.Add(new UriBuilder(abs) { Fragment = "" }.Uri);
        }
    }

    /// <summary>The address the links of a page without comments are relative to: its
    /// &lt;base href&gt;, or its own.</summary>
    private static Uri BaseOf(string html, Uri page) =>
        Base.Match(html) is { Success: true } b && Uri.TryCreate(page, WebUtility.HtmlDecode(Value(b)), out var declared) ? declared : page;

    /// <summary>As above for a page as it came. Throws <see cref="RegexMatchTimeoutException"/>.</summary>
    internal static Uri BaseOfPage(string html, Uri page) => BaseOf(Comments.Replace(html, ""), page);

    /// <summary>A page or stylesheet as text: by its byte-order mark, the charset of its Content-Type,
    /// or the one a page names in a meta element at its start.</summary>
    internal static string Decode(byte[] body, string? contentType)
    {
        if (body is [0xFF, 0xFE, ..] or [0xFE, 0xFF, ..])
            contentType = "text/html; charset=utf-16";
        else if (contentType?.Contains("charset", StringComparison.OrdinalIgnoreCase) != true)
        {
            string start = Encoding.Latin1.GetString(body, 0, Math.Min(body.Length, 1024));
            int meta = start.IndexOf("<meta", StringComparison.OrdinalIgnoreCase);
            int named = meta < 0 ? -1 : start.IndexOf("charset=", meta, StringComparison.OrdinalIgnoreCase);
            if (named >= 0)
            {
                string charset = start[(named + "charset=".Length)..].TrimStart('"', '\'', ' ');
                int end = charset.AsSpan().IndexOfAny("\"' />;");
                if (end >= 0) charset = charset[..end];
                // A page that names UTF-16 where it can be read as ASCII is not UTF-16.
                if (!charset.StartsWith("utf-16", StringComparison.OrdinalIgnoreCase)) contentType = "text/html; charset=" + charset;
            }
        }
        return Encoding.UTF8.GetString(ResponseCharset.ToUtf8(body, contentType));
    }

    private static string Value(Match m) =>
        m.Groups.Cast<Group>().Skip(1).FirstOrDefault(g => g.Success)?.Value ?? "";
}

/// <summary>robots.txt's rules for every robot (<c>User-agent: *</c>): Allow and Disallow by
/// longest matching prefix, with <c>*</c> and <c>$</c>.</summary>
public sealed class RobotsRules
{
    private readonly List<(string Pattern, bool Allow)> _rules = new();

    public static RobotsRules Parse(string text)
    {
        var rules = new RobotsRules();
        bool applies = false, sawRule = false;
        foreach (var raw in text.TrimStart('\uFEFF').Split('\n'))
        {
            string line = raw.Split('#')[0].Trim();
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            string field = line[..colon].Trim().ToLowerInvariant(), value = line[(colon + 1)..].Trim();
            if (field == "user-agent")
            {
                if (sawRule) { applies = false; sawRule = false; }
                if (value == "*" || value.Contains("certapi", StringComparison.OrdinalIgnoreCase)) applies = true;
            }
            else if (field is "allow" or "disallow")
            {
                sawRule = true;
                if (applies && value.Length > 0) rules._rules.Add((value, field == "allow"));
            }
        }
        return rules;
    }

    public bool Allows(Uri uri)
    {
        string path = uri.PathAndQuery;
        (string Pattern, bool Allow)? best = null;
        foreach (var rule in _rules)
            if (Matches(rule.Pattern, path) && (best is null || rule.Pattern.Length > best.Value.Pattern.Length ||
                                                (rule.Pattern.Length == best.Value.Pattern.Length && rule.Allow)))
                best = rule;
        return best?.Allow ?? true;
    }

    private static bool Matches(string pattern, string path)
    {
        bool anchored = pattern.EndsWith('$');
        string body = anchored ? pattern[..^1] : pattern;
        // Piece by piece, each at the first place after the one before it. As an expression, a pattern
        // with many stars takes longer than anybody waits, and it is the site that writes them.
        string[] pieces = body.Split('*');
        if (!path.StartsWith(pieces[0], StringComparison.Ordinal)) return false;
        int at = pieces[0].Length;
        for (int i = 1; i < pieces.Length; i++)
        {
            if (anchored && i == pieces.Length - 1)
                return path.Length - at >= pieces[i].Length && path.EndsWith(pieces[i], StringComparison.Ordinal);
            int found = path.IndexOf(pieces[i], at, StringComparison.Ordinal);
            if (found < 0) return false;
            at = found + pieces[i].Length;
        }
        return !anchored || at == path.Length;
    }
}

/// <summary>Where a crawled URL's body is saved under a mirror folder: host/path, with a folder's
/// own page as index.html and a query folded into the file name.</summary>
public static class MirrorPath
{
    public static string For(string root, Uri uri, string? contentType)
    {
        var parts = new List<string> { Safe(uri.Port == (uri.Scheme == "https" ? 443 : 80) ? uri.Host : $"{uri.Host}_{uri.Port}") };
        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(s => Safe(Uri.UnescapeDataString(s))).ToList();
        bool folder = uri.AbsolutePath.EndsWith('/') || segments.Count == 0;
        if (folder) segments.Add("index.html");
        else if (!Path.HasExtension(segments[^1]) && contentType?.Contains("html", StringComparison.OrdinalIgnoreCase) == true)
            segments[^1] += ".html";
        if (uri.Query.Length > 1)
        {
            string name = segments[^1];
            string ext = Path.GetExtension(name);
            segments[^1] = Path.GetFileNameWithoutExtension(name) + "_" + Safe(uri.Query[1..]) + ext;
        }
        parts.AddRange(segments);
        string full = Path.GetFullPath(Path.Combine(new[] { root }.Concat(parts).ToArray()));
        // A path that climbs out of the mirror is never written.
        if (!full.StartsWith(Path.GetFullPath(root), StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("unsafe path");
        return full;
    }

    /// <summary>The file for a page whose own one another page of the same crawl has: two addresses can
    /// differ only in case, or in characters a file name cannot have.</summary>
    internal static string Beside(string taken, Uri uri)
    {
        string ext = Path.GetExtension(taken);
        return taken[..^ext.Length] + "_" + Hash(uri.AbsoluteUri) + ext;
    }

    private static string Hash(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)), 0, 4).ToLowerInvariant();

    private static string Safe(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s) sb.Append(Path.GetInvalidFileNameChars().Contains(c) || c is ':' or '?' or '*' ? '_' : c);
        string r = sb.ToString().Trim('.', ' ');
        if (r.Length == 0 || r is "." or "..") r = "_";
        // The part that tells two long names apart may be the part that is cut.
        return r.Length > 120 ? r[..111] + "_" + Hash(s) : r;
    }
}
