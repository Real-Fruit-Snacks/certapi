using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>Configuration for the enterprise DLP-safe MCP gateway policy.</summary>
public sealed class McpDlpOptions
{
    public bool ReadOnly { get; init; }
    public IReadOnlyList<string> AllowPaths { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> DenyPaths { get; init; } = Array.Empty<string>();
    public bool RedactPii { get; init; }
    public IReadOnlyList<string> RedactRegexPatterns { get; init; } = Array.Empty<string>();
    public long? SummarizeAboveBytes { get; init; }
    /// <summary>How long one of <see cref="RedactRegexPatterns"/> may take over one answer.</summary>
    internal TimeSpan RedactWithin { get; init; } = TimeSpan.FromSeconds(1);
}

/// <summary>Enterprise DLP, read-only enforcement, canonicalized path-glob filtering,
/// pre-LLM PII/secret redaction, and bounded JSON response distillation for <c>certapi mcp</c>.</summary>
public sealed class McpDlpPolicy
{
    private const int MaxDecodeRounds = 4;

    private readonly bool _readOnly;
    private readonly List<string> _allowPaths;
    private readonly List<string> _denyPaths;
    private readonly bool _redactPii;
    private readonly List<Regex> _customRegexes;
    private readonly long? _summarizeAboveBytes;

    // Made at run time: compiled into the program, an expression takes several KB and is no faster here.
    // SSN: reject 000/666/9xx area, 00 group, 0000 serial (SSA allocation rules)
    private static Regex? _ssnRegex;
    private static Regex SsnRegex() => _ssnRegex ??= new Regex(@"(?<![0-9\-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9\-])", RegexOptions.CultureInvariant);

    // Candidate payment card numbers (13-19 digits, optional single space or hyphen separators); verified with Luhn mod-10.
    private static Regex? _cardCandidateRegex;
    private static Regex CardCandidateRegex() => _cardCandidateRegex ??= new Regex(@"(?<![0-9A-Za-z])[0-9](?:[ \-]?[0-9]){12,18}(?![0-9A-Za-z])", RegexOptions.CultureInvariant);

    private static Regex? _emailRegex;
    private static Regex EmailRegex() => _emailRegex ??= new Regex(@"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+\-])", RegexOptions.CultureInvariant);

    private static Regex? _jwtRegex;
    private static Regex JwtRegex() => _jwtRegex ??= new Regex(@"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*(?![A-Za-z0-9_\-\.])", RegexOptions.CultureInvariant);

    private static Regex? _authSchemeRegex;
    private static Regex AuthSchemeRegex() => _authSchemeRegex ??= new Regex(@"(?i)\b(Bearer|Basic|Digest|Negotiate|NTLM|Token|ApiKey|AWS4-HMAC-SHA256)\s+([A-Za-z0-9._~+/=:-]{6,})", RegexOptions.CultureInvariant);

    private static Regex? _urlTokenRegex;
    private static Regex UrlTokenRegex() => _urlTokenRegex ??= new Regex(@"(?:https?|wss?)://[^\s""'<>]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private McpDlpPolicy(
        bool readOnly,
        List<string> allowPaths,
        List<string> denyPaths,
        bool redactPii,
        List<Regex> customRegexes,
        long? summarizeAboveBytes)
    {
        _readOnly = readOnly;
        _allowPaths = allowPaths;
        _denyPaths = denyPaths;
        _redactPii = redactPii;
        _customRegexes = customRegexes;
        _summarizeAboveBytes = summarizeAboveBytes;
    }

    public static McpDlpPolicy None { get; } = new(false, [], [], false, [], null);

    public bool ReadOnly => _readOnly;
    public bool HasRedaction => _redactPii || _customRegexes.Count > 0;
    public bool RedactPii => _redactPii;
    public int CustomRegexCount => _customRegexes.Count;
    public IReadOnlyList<string> AllowPaths => _allowPaths;
    public IReadOnlyList<string> DenyPaths => _denyPaths;
    public long? SummarizeAboveBytes => _summarizeAboveBytes;

    /// <summary>Validates and compiles options at CLI startup. Throws <see cref="FormatException"/>
    /// if any glob or <c>--redact-regex</c> pattern is invalid or unsupported by
    /// <see cref="RegexOptions.NonBacktracking"/> (e.g. lookarounds or backreferences).</summary>
    public static McpDlpPolicy Create(McpDlpOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.SummarizeAboveBytes is <= 0)
            throw new FormatException("--summarize-above must be a positive byte size.");

        var allow = new List<string>();
        foreach (string raw in options.AllowPaths)
            allow.Add(ValidateGlob("--allow-path", raw));

        var deny = new List<string>();
        foreach (string raw in options.DenyPaths)
            deny.Add(ValidateGlob("--deny-path", raw));

        var compiled = new List<Regex>();
        foreach (string pattern in options.RedactRegexPatterns)
        {
            if (string.IsNullOrEmpty(pattern))
                throw new FormatException("--redact-regex pattern cannot be empty.");
            try
            {
                // NonBacktracking guarantees linear-time matching and refuses lookarounds/backreferences.
                var rx = new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, options.RedactWithin);
                // Force full NFA/DFA construction at startup so unsupported constructs fail immediately.
                _ = rx.IsMatch("");
                compiled.Add(rx);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
            {
                throw new FormatException($"--redact-regex '{pattern}' is invalid or uses features disallowed under NonBacktracking (such as lookarounds or backreferences): {ex.Message}", ex);
            }
        }

        return new McpDlpPolicy(options.ReadOnly, allow, deny, options.RedactPii, compiled, options.SummarizeAboveBytes);
    }

    private static string ValidateGlob(string flag, string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new FormatException($"{flag} requires a non-empty path glob starting with '/'.");
        string trimmed = raw.Trim();
        if (!trimmed.StartsWith('/'))
            throw new FormatException($"{flag} '{raw}' must start with '/'.");
        if (trimmed.Contains('\r') || trimmed.Contains('\n') || trimmed.Contains('\0'))
            throw new FormatException($"{flag} '{raw}' contains control characters.");
        return CollapseSlashes(trimmed);
    }

    /// <summary>Checks whether <paramref name="method"/> is permitted under <c>--read-only</c>.
    /// Allows GET/HEAD/OPTIONS and read-only GraphQL <c>query</c> operations.</summary>
    public string? CheckHttpMethod(string method, string? graphQlDocument = null, string? graphQlOperationName = null)
    {
        if (!_readOnly) return null;
        string m = (method ?? "").Trim().ToUpperInvariant();
        if (m is "GET" or "HEAD" or "OPTIONS") return null;
        if (m == "POST" && graphQlDocument is not null && GraphQL.IsReadOnlyQuery(graphQlDocument, graphQlOperationName))
            return null;
        return $"Blocked by --read-only policy: HTTP method '{m}' is not permitted.";
    }

    /// <summary>Checks for a header that asks the server to carry out another method than the one the
    /// request is sent with.</summary>
    public string? CheckMethodOverride(IEnumerable<KeyValuePair<string, string>> headers)
    {
        if (!_readOnly) return null;
        foreach (var h in headers)
        {
            if (SafeModePolicy.IsMethodOverride(h.Key) && CheckHttpMethod(h.Value) is not null)
                return $"Blocked by --read-only policy: the {h.Key} header asks for {SafeModePolicy.AskedFor(h.Value)}, which is not permitted.";
        }
        return null;
    }

    /// <summary>Checks whether a non-HTTP action (such as <c>ws_exchange</c>
    /// outbound writes, mutating <c>cors_check</c>, or <c>diff_env --include-mutations</c>) is
    /// permitted under <c>--read-only</c>.</summary>
    public string? CheckAction(string actionDescription) =>
        _readOnly ? $"Blocked by --read-only policy: {actionDescription} is not permitted." : null;

    /// <summary>Canonicalizes the path component of <paramref name="url"/> (rejecting encoded
    /// slashes, backslashes, NUL bytes, multi-layer encoding tricks, and dot-segment traversals)
    /// and enforces <c>--deny-path</c> (deny wins) and <c>--allow-path</c> globs.</summary>
    public string? CheckPath(string url)
    {
        if (_allowPaths.Count == 0 && _denyPaths.Count == 0)
            return null;

        if (!TryExtractAndCanonicalizePath(url, out string canonical, out string? error))
            return error ?? "URL path rejected by path policy.";

        string withoutParameters = CutPathParameters(canonical);
        foreach (string deny in _denyPaths)
        {
            if (GlobMatches(deny, canonical) || GlobMatches(deny, withoutParameters))
                return $"Path '{canonical}' is blocked by --deny-path '{deny}'.";
        }

        if (_allowPaths.Count > 0)
        {
            bool permitted = false;
            foreach (string allow in _allowPaths)
            {
                if (GlobMatches(allow, canonical))
                {
                    permitted = true;
                    break;
                }
            }
            if (!permitted)
                return $"Path '{canonical}' is not permitted by --allow-path policy.";
        }

        return null;
    }

    /// <summary>Validates raw URL path syntax (rejecting dot segments, encoded slashes/backslashes,
    /// control chars, and excessive decoding/length) without enforcing <c>--allow-path</c> or
    /// <c>--deny-path</c> globs. Useful for validating base URLs before paths are appended.</summary>
    public static string? ValidateUrlPathSyntax(string url) =>
        TryExtractAndCanonicalizePath(url, out _, out string? error) ? null : error;

    /// <summary>Extracts the raw path from an absolute URL before .NET <see cref="Uri"/> dot-segment
    /// normalization so traversal tricks like <c>/v1/../admin</c> or <c>/%61dmin</c> or
    /// <c>/%2e%2e/admin</c> or <c>/a%2fb</c> are caught deterministically.</summary>
    public static bool TryExtractAndCanonicalizePath(string url, out string canonicalPath, out string? error)
    {
        canonicalPath = "";
        error = null;
        if (string.IsNullOrWhiteSpace(url))
        {
            error = "URL is empty.";
            return false;
        }
        if (url.Length > 16_384)
        {
            error = "URL rejected: exceeds maximum path inspection length (16 KiB).";
            return false;
        }
        string trimmed = url.Trim();
        int schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0)
        {
            error = "URL must be absolute.";
            return false;
        }
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var parsed) ||
            parsed.Scheme is not ("http" or "https" or "ws" or "wss"))
        {
            error = "URL must be an absolute http(s) or ws(s) URI.";
            return false;
        }

        // Extract raw path directly from the original string BEFORE Uri dot-segment collapsing!
        int authStart = schemeEnd + 3;
        int pathStart = trimmed.IndexOfAny(['/', '?', '#'], authStart);
        string rawPath;
        if (pathStart < 0 || trimmed[pathStart] is '?' or '#')
        {
            rawPath = "/";
        }
        else
        {
            int end = trimmed.IndexOfAny(['?', '#'], pathStart);
            rawPath = end >= 0 ? trimmed[pathStart..end] : trimmed[pathStart..];
        }

        // Check raw + iteratively percent-decoded layers for encoded slashes, backslashes, NUL, and dot segments.
        string current = rawPath;
        for (int round = 0; round < MaxDecodeRounds; round++)
        {
            if (ContainsForbiddenPathChars(current, out error))
                return false;
            if (HasDotSegment(current))
            {
                error = "URL path rejected: dot-segment traversal ('.' or '..') is not allowed when path policy is active.";
                return false;
            }

            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(current);
            }
            catch (UriFormatException)
            {
                error = "URL path rejected: malformed percent-encoding.";
                return false;
            }

            if (string.Equals(decoded, current, StringComparison.Ordinal))
            {
                canonicalPath = CollapseSlashes(decoded);
                if (!canonicalPath.StartsWith('/')) canonicalPath = "/" + canonicalPath;
                return true;
            }
            current = decoded;
        }

        // Final check after last decode round; if still percent-encoded, reject excessive encoding depth.
        if (ContainsForbiddenPathChars(current, out error))
            return false;
        if (HasDotSegment(current))
        {
            error = "URL path rejected: dot-segment traversal ('.' or '..') is not allowed when path policy is active.";
            return false;
        }
        if (current.Contains('%', StringComparison.Ordinal))
        {
            error = "URL path rejected: excessive nested percent-encoding.";
            return false;
        }

        canonicalPath = CollapseSlashes(current);
        if (!canonicalPath.StartsWith('/')) canonicalPath = "/" + canonicalPath;
        return true;
    }

    private static bool ContainsForbiddenPathChars(string path, out string? error)
    {
        error = null;
        for (int i = 0; i < path.Length; i++)
        {
            char c = path[i];
            if (c == '\\' || c < 0x20 || c == 0x7F)
            {
                error = "URL path rejected: backslash or ASCII control character is not allowed.";
                return true;
            }
            if (c == '%')
            {
                if (i + 2 >= path.Length || !Uri.IsHexDigit(path[i + 1]) || !Uri.IsHexDigit(path[i + 2]))
                {
                    error = "URL path rejected: malformed percent-encoding.";
                    return true;
                }
                int b = (HexVal(path[i + 1]) << 4) | HexVal(path[i + 2]);
                if (b == '/' || b == '\\' || b < 0x20 || b == 0x7F)
                {
                    error = "URL path rejected: encoded slash (%2f), backslash (%5c), or control byte is not allowed.";
                    return true;
                }
                i += 2;
            }
        }
        return false;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => 10 + (c - 'a'),
        >= 'A' and <= 'F' => 10 + (c - 'A'),
        _ => 0
    };

    private static bool HasDotSegment(string path)
    {
        foreach (string seg in CutPathParameters(path).Split('/'))
        {
            if (seg is "." or "..") return true;
        }
        return false;
    }

    /// <summary>The path as a server reads it that takes <c>;name=value</c> in a segment for parameters
    /// and not for part of the name: <c>/admin;a=1/x</c> is <c>/admin/x</c> there.</summary>
    private static string CutPathParameters(string path)
    {
        if (!path.Contains(';')) return path;
        var kept = new StringBuilder(path.Length);
        bool inParameters = false;
        foreach (char c in path)
        {
            if (c == '/') inParameters = false;
            else if (c == ';') inParameters = true;
            if (!inParameters) kept.Append(c);
        }
        return CollapseSlashes(kept.ToString());
    }

    private static string CollapseSlashes(string path)
    {
        if (!path.Contains("//", StringComparison.Ordinal)) return path;
        var sb = new StringBuilder(path.Length);
        bool prevSlash = false;
        foreach (char c in path)
        {
            if (c == '/')
            {
                if (!prevSlash) sb.Append('/');
                prevSlash = true;
            }
            else
            {
                sb.Append(c);
                prevSlash = false;
            }
        }
        return sb.ToString();
    }

    private enum GlobAtomKind { DoubleStarSlash, DoubleStar, Star, Question, Literal }
    private readonly record struct GlobAtom(GlobAtomKind Kind, char Ch = '\0');

    /// <summary>Matches a path glob supporting <c>**</c> (across segments, including optional trailing
    /// <c>/**</c> matching the prefix itself), <c>*</c> (within one segment), and <c>?</c> (one non-slash char).
    /// Implemented via iterative bottom-up DP (<c>O(|p| * |s|)</c> time, <c>O(|s|)</c> memory, <c>O(1)</c> stack)
    /// so neither exponential backtracking nor stack overflow is possible on crafted URLs.</summary>
    public static bool GlobMatches(string pattern, string path)
    {
        string p = pattern.Trim();
        string s = path;
        // Classic policy nuance: `/admin/**` must also match `/admin` and `/admin/`!
        if (p.EndsWith("/**", StringComparison.Ordinal))
        {
            string prefix = p[..^3];
            if (prefix.Length == 0) return true;
            if (s.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                s.Equals(prefix + "/", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        // Tokenize pattern into glob atoms
        var atoms = new List<GlobAtom>(p.Length);
        for (int i = 0; i < p.Length;)
        {
            if (p[i] == '*')
            {
                int start = i;
                while (i < p.Length && p[i] == '*') i++;
                if (i - start >= 2)
                {
                    if (i < p.Length && p[i] == '/' && (start == 0 || p[start - 1] == '/'))
                    {
                        atoms.Add(new GlobAtom(GlobAtomKind.DoubleStarSlash));
                        i++;
                    }
                    else
                    {
                        atoms.Add(new GlobAtom(GlobAtomKind.DoubleStar));
                    }
                }
                else
                {
                    atoms.Add(new GlobAtom(GlobAtomKind.Star));
                }
            }
            else if (p[i] == '?')
            {
                atoms.Add(new GlobAtom(GlobAtomKind.Question));
                i++;
            }
            else
            {
                atoms.Add(new GlobAtom(GlobAtomKind.Literal, char.ToUpperInvariant(p[i])));
                i++;
            }
        }

        int n = s.Length;
        bool[] prev = new bool[n + 1];
        bool[] curr = new bool[n + 1];
        prev[0] = true;

        foreach (var atom in atoms)
        {
            Array.Clear(curr);
            switch (atom.Kind)
            {
                case GlobAtomKind.DoubleStarSlash:
                {
                    // Matches zero segments (empty) OR any characters ending with '/'.
                    bool anyPrev = false;
                    for (int j = 0; j <= n; j++)
                    {
                        curr[j] = prev[j] || (j > 0 && s[j - 1] == '/' && anyPrev);
                        if (prev[j]) anyPrev = true;
                    }
                    break;
                }
                case GlobAtomKind.DoubleStar:
                {
                    bool anyPrev = false;
                    for (int j = 0; j <= n; j++)
                    {
                        if (prev[j]) anyPrev = true;
                        curr[j] = anyPrev;
                    }
                    break;
                }
                case GlobAtomKind.Star:
                {
                    bool segReach = false;
                    for (int j = 0; j <= n; j++)
                    {
                        if (j > 0 && s[j - 1] == '/') segReach = false;
                        if (prev[j]) segReach = true;
                        curr[j] = segReach;
                    }
                    break;
                }
                case GlobAtomKind.Question:
                {
                    for (int j = 1; j <= n; j++)
                        if (prev[j - 1] && s[j - 1] != '/') curr[j] = true;
                    break;
                }
                case GlobAtomKind.Literal:
                {
                    for (int j = 1; j <= n; j++)
                        if (prev[j - 1] && char.ToUpperInvariant(s[j - 1]) == atom.Ch) curr[j] = true;
                    break;
                }
            }
            (prev, curr) = (curr, prev);
        }

        return prev[n];
    }

    /// <summary>Central pre-LLM DLP redaction applied to ALL MCP tool outputs and resources
    /// BEFORE caching or writing JSON-RPC stdout. Preserves valid JSON structure when the input
    /// is JSON so <c>structuredContent</c> remains parseable.</summary>
    public string RedactOutput(string payload) => RedactOutput(payload, ownText: null);

    /// <param name="ownText">A field of the result that holds text the tool wrote itself, so its name says
    /// nothing about its value: only what looks like a secret in the text is replaced.</param>
    internal string RedactOutput(string payload, string? ownText)
    {
        if (!HasRedaction || string.IsNullOrEmpty(payload))
            return payload;

        string trimmed = payload.TrimStart();
        if (trimmed.Length > 0 && trimmed[0] is '{' or '[')
        {
            try
            {
                var node = JsonNode.Parse(payload);
                if (node is not null)
                {
                    string? text = ownText is not null && node is JsonObject result && result[ownText] is JsonValue own &&
                                   own.TryGetValue<string>(out var written) ? written : null;
                    bool changed = ScrubJsonNode(node);
                    if (text is not null) node[ownText!] = ScrubText(text, byName: false);
                    return changed ? node.ToJsonString() : payload;
                }
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
            {
                // Fall through to text scrubbing
            }
        }

        return ScrubText(payload);
    }

    private bool ScrubJsonNode(JsonNode node, bool inSecretContext = false)
    {
        bool changed = false;
        switch (node)
        {
            case JsonObject obj:
                // Detect header entry objects like { "name": "Authorization", "value": "Bearer ..." }
                if (obj.TryGetPropertyValue("name", out var hNameNode) &&
                    hNameNode is JsonValue hnVal && hnVal.TryGetValue<string>(out var headerName) &&
                    SecretHeaders.IsSecret(headerName) &&
                    obj.TryGetPropertyValue("value", out var hValNode) &&
                    hValNode is JsonValue hv && (hv.GetValueKind() == JsonValueKind.Number ||
                        (hv.TryGetValue<string>(out var hvStr) && hvStr.Length > 0 && hvStr != "[REDACTED]")))
                {
                    obj["value"] = "[REDACTED]";
                    changed = true;
                }

                foreach (string key in obj.Select(p => p.Key).ToList())
                {
                    var child = obj[key];
                    bool isSecretKey = inSecretContext || SecretHeaders.IsSecret(key) || MarkdownSecrets.IsSecretField(key);

                    // Scrub PII / custom regex matches in JSON object property names too.
                    string activeKey = key;
                    string scrubbedKey = ScrubText(key);
                    if (!string.Equals(scrubbedKey, key, StringComparison.Ordinal))
                    {
                        string targetKey = scrubbedKey;
                        int suffix = 2;
                        while (obj.ContainsKey(targetKey)) targetKey = $"{scrubbedKey}_{suffix++}";
                        obj.Remove(key);
                        obj[targetKey] = child;
                        activeKey = targetKey;
                        changed = true;
                    }

                    if (child is null) continue;

                    // Header-map style { "Authorization": "...", "Set-Cookie": ["..."] } or secret JSON key / nested secret context
                    if (isSecretKey)
                    {
                        if (child is JsonValue v)
                        {
                            if (ShouldRedactSecretValue(v, out string? replacement))
                            {
                                obj[activeKey] = replacement;
                                changed = true;
                            }
                        }
                        else
                        {
                            // Propagate secret context recursively through nested arrays and objects
                            changed |= ScrubJsonNode(child, inSecretContext: true);
                        }
                        continue;
                    }

                    if (child is JsonValue plain)
                    {
                        if (Scrubbed(plain) is { } scrubbed)
                        {
                            obj[activeKey] = scrubbed;
                            changed = true;
                        }
                    }
                    else
                    {
                        changed |= ScrubJsonNode(child, inSecretContext: false);
                    }
                }
                break;

            case JsonArray arr:
                for (int i = 0; i < arr.Count; i++)
                {
                    var item = arr[i];
                    if (item is null) continue;
                    if (inSecretContext)
                    {
                        if (item is JsonValue sv)
                        {
                            if (ShouldRedactSecretValue(sv, out string? replacement))
                            {
                                arr[i] = replacement;
                                changed = true;
                            }
                        }
                        else
                        {
                            changed |= ScrubJsonNode(item, inSecretContext: true);
                        }
                        continue;
                    }
                    if (item is JsonValue plain)
                    {
                        if (Scrubbed(plain) is { } scrubbed)
                        {
                            arr[i] = scrubbed;
                            changed = true;
                        }
                    }
                    else
                    {
                        changed |= ScrubJsonNode(item, inSecretContext: false);
                    }
                }
                break;
        }
        return changed;
    }

    /// <summary>What a string or a number becomes, or null when it stays as it is.</summary>
    private string? Scrubbed(JsonValue value)
    {
        switch (value.GetValueKind())
        {
            case JsonValueKind.String:
                string raw = value.GetValue<string>(), scrubbed = ScrubStringOrNestedJson(raw);
                return string.Equals(scrubbed, raw, StringComparison.Ordinal) ? null : scrubbed;
            case JsonValueKind.Number:
                // As it is written, and in plain digits: 4.2e5 is 420000 to whoever reads it.
                string written = value.ToJsonString();
                string digits = decimal.TryParse(written, NumberStyles.Float, CultureInfo.InvariantCulture, out decimal number) &&
                                number == decimal.Truncate(number)
                    ? Math.Abs(number).ToString("0", CultureInfo.InvariantCulture) : written;
                if (_redactPii && IsCardNumber(digits)) return "[REDACTED_CC]";
                foreach (var rx in _customRegexes)
                    if (rx.IsMatch(written) || rx.IsMatch(digits)) return "[REDACTED_CUSTOM]";
                return null;
            default:
                return null;
        }
    }

    /// <summary>Whether a whole number is a payment card's: it passes the checksum, as one number in ten does,
    /// and begins the way a card of its length does. A time in milliseconds, or a date and time written as
    /// digits, does not.</summary>
    private static bool IsCardNumber(string digits) => PassesLuhn(digits) && digits.Length switch
    {
        13 => digits[0] == '4',
        14 or 15 => digits[0] == '3',
        16 => digits[0] is >= '3' and <= '6' || string.CompareOrdinal(digits, "2221") >= 0 && string.CompareOrdinal(digits, "2721") < 0,
        _ => digits[0] is >= '3' and <= '6'
    };

    private bool ShouldRedactSecretValue(JsonValue v, out string? replacement)
    {
        replacement = null;
        var kind = v.GetValueKind();
        if (kind == JsonValueKind.Number)
        {
            replacement = "[REDACTED]";
            return true;
        }
        if (kind != JsonValueKind.String) return false;
        string s = v.GetValue<string>();
        if (s.Length == 0 || s == "[REDACTED]" || s == "(redacted)") return false;
        if (IsExactVariablePlaceholder(s))
        {
            // Never allow {{<JWT>}}, {{<SSN>}}, {{<card>}}, or {{<custom-regex>}} (including ^...$ anchored) to bypass redaction!
            string inner = s[2..^2];
            if (!string.Equals(ScrubText(s), s, StringComparison.Ordinal) ||
                !string.Equals(ScrubText(inner), inner, StringComparison.Ordinal))
            {
                replacement = "[REDACTED]";
                return true;
            }
            return false;
        }
        replacement = "[REDACTED]";
        return true;
    }

    /// <summary>MCP tool envelopes frequently carry an HTTP response body as a JSON-encoded string
    /// (e.g. <c>"body": "{\"email\":\"a@b.com\",\"ssn\":\"123-45-6789\"}"</c>). Parse nested JSON
    /// strings structurally too so secret fields inside response bodies are scrubbed cleanly without
    /// breaking JSON syntax.</summary>
    private static bool IsExactVariablePlaceholder(string value)
    {
        if (value.Length < 5 || !value.StartsWith("{{", StringComparison.Ordinal) || !value.EndsWith("}}", StringComparison.Ordinal))
            return false;
        for (int i = 2; i < value.Length - 2; i++)
        {
            char c = value[i];
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
                return false;
        }
        return true;
    }

    private string ScrubStringOrNestedJson(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return raw;
        string trimmed = raw.TrimStart();
        if (trimmed.Length > 0 && trimmed[0] is '{' or '[')
        {
            try
            {
                var nested = JsonNode.Parse(raw);
                if (nested is not null)
                {
                    bool changed = ScrubJsonNode(nested);
                    return changed ? nested.ToJsonString(CassetteArchive.RedactedJsonAsWritten) : raw;
                }
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
            {
                // Not valid JSON; scrub as plain text
            }
        }
        return ScrubText(raw);
    }

    /// <summary>The answer without the credentials and personal data in its body. The one rule for it:
    /// <list type="number">
    /// <item>The compression comes off, every layer. All bytes have to be part of it, and it may unpack to
    /// <paramref name="most"/> bytes.</item>
    /// <item>The credentials go first, by the names next to them, before a pattern can change such a name.</item>
    /// <item>Then the patterns, on the text of the body or of each part of a form, in the charset its bytes are
    /// in (<see cref="BodyBytes.Read"/>). What is left of the last character of a body that was cut is taken off.</item>
    /// <item>A body of which something cannot be read is left out: null. Two kinds are not: a picture and the like,
    /// and, without a pattern of one's own, text in another charset of ASCII and more, since credentials and
    /// personal data are ASCII.</item>
    /// </list>
    /// The same answer comes back when there is nothing to hide, and otherwise one that is not compressed.</summary>
    /// <param name="hidden">Whether something was replaced or left out.</param>
    internal ApiResponse? RedactBody(ApiResponse answer, long most, out bool hidden)
    {
        var found = RecordedBody.Uncover(answer.Body, RecordedBody.EncodingOf(answer.Headers), answer.ContentType, keep: false, most);
        bool unread = hidden = found.Unread is not null;
        if (unread) return null;
        byte[] body = Scrub(CassetteArchive.RedactBytes(found.Body, answer.ContentType), answer.ContentType, 0);
        hidden = unread || !ReferenceEquals(body, found.Body);
        return unread ? null : !hidden ? answer : found.Plain
            ? answer with { Body = body, Headers = [.. answer.Headers.Where(h => !(h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) || h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)))] }
            : answer with { Body = body };

        byte[] Scrub(byte[] body, string? type, int depth)
        {
            // Nobody nests forms this deep but to exhaust the stack.
            unread |= depth > 16;
            if (unread) return body;
            if (type?.TrimStart().StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true)
            {
                string form = BodyBytes.ToLetters(body);
                if (MarkdownSecrets.ReplaceParts(form, (_, own, _, value) => Letters(value, own ?? "text/plain"), head => Letters(head, "text/plain")) is { } parts)
                    return parts == form ? body : BodyBytes.FromLetters(parts);
            }

            if (BodyBytes.Read(body, type, answer.BodyTruncated, out int lost) is var (text, bytes))
            {
                string mark = text.StartsWith('\uFEFF') ? "\uFEFF" : "", scrubbed = mark + ScrubStringOrNestedJson(text[mark.Length..]);
                return scrubbed == text && lost == 0 ? body : bytes(scrubbed);
            }
            bool ascii = BodyBytes.IsText(body, type);
            if (!ascii && RecordedBody.IsMedia(type)) return body;
            unread = !ascii || _customRegexes.Count > 0 || BodyBytes.IsWide(body);
            return unread ? body : BodyBytes.Redact(body, type, ScrubStringOrNestedJson);

            string Letters(string part, string type) => BodyBytes.ToLetters(Scrub(BodyBytes.FromLetters(part), type, depth + 1));
        }
    }

    public string ScrubText(string text) => ScrubText(text, byName: true);

    /// <param name="byName">Whether what follows a name such as <c>password:</c> is replaced too. In program
    /// text a declaration follows it.</param>
    private string ScrubText(string text, bool byName)
    {
        if (!HasRedaction || string.IsNullOrEmpty(text))
            return text;

        string s = text;
        if (_redactPii)
        {
            s = JwtRegex().Replace(s, "[REDACTED_JWT]");
            if (byName) s = AuthSchemeRegex().Replace(s, "$1 [REDACTED]");
            if (s.Contains("://", StringComparison.Ordinal))
                s = UrlTokenRegex().Replace(s, m => MarkdownSecrets.RedactUrl(m.Value));
            if (byName) s = HtmlReportBuilder.RedactFreeText(s);
            s = SsnRegex().Replace(s, "[REDACTED_SSN]");
            s = CardCandidateRegex().Replace(s, m => PassesLuhn(m.Value) ? "[REDACTED_CC]" : m.Value);
            s = EmailRegex().Replace(s, "[REDACTED_EMAIL]");
        }

        foreach (var rx in _customRegexes)
            s = rx.Replace(s, "[REDACTED_CUSTOM]");

        return s;
    }

    /// <summary>Standard Luhn mod-10 checksum verification for 13–19 digit payment card numbers.</summary>
    public static bool PassesLuhn(string candidate)
    {
        int digits = 0;
        int sum = 0;
        bool alternate = false;
        for (int i = candidate.Length - 1; i >= 0; i--)
        {
            char c = candidate[i];
            if (c is ' ' or '-') continue;
            if (c is < '0' or > '9') return false;
            int d = c - '0';
            digits++;
            if (alternate)
            {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            alternate = !alternate;
        }
        return digits is >= 13 and <= 19 && (sum % 10) == 0;
    }
}

/// <summary>Bounded per-session LRU cache for <c>--summarize-above</c> MCP context distillation
/// (max 16 entries, max 32 MiB total). Stores ONLY post-DLP-redacted JSON payloads so
/// <c>query_response</c> can never surface unredacted secrets or PII.</summary>
public sealed class McpResponseCache
{
    public const int MaxEntries = 16;
    public const long MaxTotalBytes = 32L * 1024 * 1024;
    private const int DefaultSampleCount = 3;
    private const int MaxSampleChars = 8 * 1024;
    private const int MaxSampleText = 200;
    private const int MaxLimit = 100;

    private readonly object _sync = new();
    private readonly Dictionary<string, LinkedListNode<CacheEntry>> _map = new(StringComparer.Ordinal);
    private readonly LinkedList<CacheEntry> _lru = new();
    private long _totalBytes;
    private int _nextHandle;

    private sealed record CacheEntry(string Handle, string RedactedBodyJson, long ByteCount);

    public int Count { get { lock (_sync) return _map.Count; } }
    public long TotalBytes { get { lock (_sync) return _totalBytes; } }

    /// <summary>Attempts to distill an MCP HTTP/GraphQL tool envelope whose redacted response body
    /// is valid, non-truncated JSON exceeding <paramref name="thresholdBytes"/>. Returns the
    /// distilled envelope JSON if summarized, or <c>null</c> if the payload should be returned as-is.</summary>
    public string? TrySummarizeEnvelope(string redactedEnvelopeJson, long thresholdBytes)
    {
        if (thresholdBytes <= 0 || string.IsNullOrEmpty(redactedEnvelopeJson))
            return null;

        JsonObject? env;
        try { env = JsonNode.Parse(redactedEnvelopeJson) as JsonObject; }
        catch (JsonException) { return null; }
        if (env is null) return null;

        // Coordinate with --max-body: never attempt to summarize truncated bodies
        if (env["truncated"] is JsonValue trVal && trVal.TryGetValue<bool>(out bool trunc) && trunc)
            return null;

        if (env["body"] is not JsonValue bodyVal || !bodyVal.TryGetValue<string>(out string? bodyText) || string.IsNullOrWhiteSpace(bodyText))
            return null;

        long bodyBytes = Encoding.UTF8.GetByteCount(bodyText);
        if (bodyBytes <= thresholdBytes)
            return null;

        // Must be valid JSON (and fit within our 32 MiB cache ceiling)
        if (bodyBytes > MaxTotalBytes)
        {
            env["summarized"] = false;
            return env.ToJsonString();
        }

        JsonNode? parsedBody;
        try { parsedBody = JsonNode.Parse(bodyText); }
        catch (JsonException)
        {
            env["summarized"] = false;
            return env.ToJsonString();
        }
        if (parsedBody is null) return null;

        string handle = Store(bodyText, bodyBytes);
        var (schema, itemCount, sampleItems) = DistillJson(parsedBody);

        var summary = new JsonObject
        {
            ["summarized"] = true,
            ["handle"] = handle,
            ["totalBytes"] = bodyBytes,
            ["inferredSchema"] = schema,
            ["itemCount"] = itemCount,
            ["sampleItems"] = sampleItems,
            ["hint"] = $"Response body exceeded --summarize-above ({thresholdBytes} bytes). Call query_response(handle=\"{handle}\", select=..., offset=0, limit=20) to inspect slices."
        };
        if (env["status"] is { } st) summary["status"] = st.DeepClone();
        if (env["url"] is { } u) summary["url"] = u.DeepClone();
        if (env["contentType"] is { } ct) summary["contentType"] = ct.DeepClone();
        if (env["headers"] is { } hdrs) summary["headers"] = hdrs.DeepClone();
        if (env["elapsedMs"] is { } ms) summary["elapsedMs"] = ms.DeepClone();
        if (env["passed"] is { } passed) summary["passed"] = passed.DeepClone();
        if (env["notes"] is { } notes) summary["notes"] = notes.DeepClone();
        // A body that is mostly names has a schema as large as itself.
        string text = summary.ToJsonString();
        return text.Length < redactedEnvelopeJson.Length ? text : null;
    }

    public string Store(string redactedJson, long byteCount)
    {
        lock (_sync)
        {
            string handle = "resp_" + (++_nextHandle).ToString(CultureInfo.InvariantCulture);
            while ((_lru.Count >= MaxEntries || _totalBytes + byteCount > MaxTotalBytes) && _lru.Last is { } victim)
            {
                _map.Remove(victim.Value.Handle);
                _totalBytes -= victim.Value.ByteCount;
                _lru.RemoveLast();
            }
            var node = _lru.AddFirst(new CacheEntry(handle, redactedJson, byteCount));
            _map[handle] = node;
            _totalBytes += byteCount;
            return handle;
        }
    }

    public (bool Found, string JsonResult) Query(string handle, string? select, int offset, int limit)
    {
        string? raw;
        lock (_sync)
        {
            if (!_map.TryGetValue(handle, out var node))
                return (false, $"Response handle '{handle}' was not found or has been evicted from the session LRU cache.");
            _lru.Remove(node);
            _lru.AddFirst(node);
            raw = node.Value.RedactedBodyJson;
        }

        if (offset < 0) offset = 0;
        if (limit <= 0) limit = 20;
        if (limit > MaxLimit) limit = MaxLimit;

        JsonNode? root;
        try { root = JsonNode.Parse(raw); }
        catch (JsonException) { return (false, $"Cached payload for '{handle}' is not valid JSON."); }
        if (root is null) return (false, $"Cached payload for '{handle}' is null.");

        JsonNode? target = ResolveSelect(root, select, out string? selectErr);
        if (selectErr is not null)
            return (false, selectErr);

        var outObj = new JsonObject
        {
            ["handle"] = handle,
            ["select"] = string.IsNullOrWhiteSpace(select) ? "$" : select!.Trim()
        };

        if (target is JsonArray arr)
        {
            int total = arr.Count;
            var slice = new JsonArray();
            int end = Math.Min(total, offset + limit);
            for (int i = offset; i < end; i++)
                slice.Add(arr[i]?.DeepClone());
            outObj["totalItems"] = total;
            outObj["offset"] = offset;
            outObj["limit"] = limit;
            outObj["returned"] = slice.Count;
            outObj["hasMore"] = end < total;
            outObj["items"] = slice;
        }
        else if (target is JsonObject obj)
        {
            var keys = obj.Select(p => p.Key).ToList();
            int total = keys.Count;
            var slice = new JsonObject();
            int end = Math.Min(total, offset + limit);
            for (int i = offset; i < end; i++)
                slice[keys[i]] = obj[keys[i]]?.DeepClone();
            outObj["totalKeys"] = total;
            outObj["offset"] = offset;
            outObj["limit"] = limit;
            outObj["returned"] = slice.Count;
            outObj["hasMore"] = end < total;
            outObj["value"] = slice;
        }
        else
        {
            outObj["value"] = target?.DeepClone();
        }

        return (true, outObj.ToJsonString());
    }

    private static JsonNode? ResolveSelect(JsonNode root, string? select, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(select) || select.Trim() == "$")
            return root;

        string path = select.Trim();
        if (path.StartsWith("$.", StringComparison.Ordinal)) path = path[2..];
        else if (path.StartsWith('$')) path = path[1..];
        if (path.Length == 0) return root;

        JsonNode? cur = root;
        int i = 0;
        while (i < path.Length)
        {
            if (cur is null)
            {
                error = $"Path '{select}' resolved to null before reaching the end.";
                return null;
            }
            if (path[i] == '.')
            {
                i++;
                continue;
            }
            if (path[i] == '[')
            {
                int close = path.IndexOf(']', i + 1);
                if (close < 0) { error = $"Unclosed '[' in select path '{select}'."; return null; }
                string idxStr = path[(i + 1)..close].Trim().Trim('\'', '"');
                if (cur is JsonArray arr && int.TryParse(idxStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int idx))
                {
                    if (idx < 0 || idx >= arr.Count)
                    {
                        error = $"Array index [{idx}] out of range (length {arr.Count}).";
                        return null;
                    }
                    cur = arr[idx];
                }
                else if (cur is JsonObject obj)
                {
                    if (!obj.TryGetPropertyValue(idxStr, out cur))
                    {
                        error = $"Property '{idxStr}' not found.";
                        return null;
                    }
                }
                else
                {
                    error = $"Cannot index into {cur.GetValueKind()} with '[{idxStr}]'.";
                    return null;
                }
                i = close + 1;
                continue;
            }

            int next = path.IndexOfAny(['.', '['], i);
            string prop = next >= 0 ? path[i..next] : path[i..];
            i = next >= 0 ? next : path.Length;
            if (cur is JsonObject curObj)
            {
                if (!curObj.TryGetPropertyValue(prop, out cur))
                {
                    error = $"Property '{prop}' not found.";
                    return null;
                }
            }
            else
            {
                error = $"Cannot access property '{prop}' on {cur.GetValueKind()}.";
                return null;
            }
        }
        return cur;
    }

    private static (JsonNode Schema, int ItemCount, JsonArray SampleItems) DistillJson(JsonNode root)
    {
        var samples = new JsonArray();
        if (root is JsonArray arr)
        {
            AddSamples(samples, arr);
            return (InferShape(arr, depth: 0), arr.Count, samples);
        }

        if (root is JsonObject obj)
        {
            // Look for the largest top-level array property (e.g. data / items / results) to summarize
            JsonArray? primaryArr = null;
            foreach (var kv in obj)
            {
                if (kv.Value is JsonArray a && (primaryArr is null || a.Count > primaryArr.Count))
                    primaryArr = a;
            }
            if (primaryArr is not null)
            {
                AddSamples(samples, primaryArr);
                return (InferShape(obj, depth: 0), primaryArr.Count, samples);
            }
            return (InferShape(obj, depth: 0), obj.Count, samples);
        }

        return (InferShape(root, depth: 0), 1, samples);
    }

    /// <summary>The first items, each shortened, as long as they stay a sample: one with hundreds of
    /// items of its own would bring back the body the summary stands for.</summary>
    private static void AddSamples(JsonArray samples, JsonArray items)
    {
        int left = MaxSampleChars;
        foreach (var item in items.Take(DefaultSampleCount))
        {
            var sample = Shortened(item, depth: 0);
            if ((left -= sample?.ToJsonString().Length ?? 4) < 0) return;
            samples.Add(sample);
        }
    }

    private static JsonNode? Shortened(JsonNode? node, int depth)
    {
        switch (node)
        {
            case JsonObject obj when depth < 4:
                var fewer = new JsonObject();
                foreach (var kv in obj.Take(40)) fewer[kv.Key] = Shortened(kv.Value, depth + 1);
                if (obj.Count > 40) fewer["..."] = $"+{obj.Count - 40} more keys";
                return fewer;
            case JsonArray arr when depth < 4:
                var first = new JsonArray(arr.Take(DefaultSampleCount).Select(item => Shortened(item, depth + 1)).ToArray());
                if (arr.Count > DefaultSampleCount) first.Add((JsonNode)$"+{arr.Count - DefaultSampleCount} more items");
                return first;
            case JsonObject or JsonArray:
                return InferShape(node, depth);
            case JsonValue value when value.TryGetValue(out string? text) && text.Length > MaxSampleText:
                int cut = char.IsHighSurrogate(text[MaxSampleText - 1]) ? MaxSampleText - 1 : MaxSampleText;
                return JsonValue.Create(text[..cut] + $"... (+{text.Length - cut} characters)");
            default:
                return node?.DeepClone();
        }
    }

    private static JsonNode InferShape(JsonNode? node, int depth)
    {
        if (node is null) return JsonValue.Create("null")!;
        if (depth >= 4) return JsonValue.Create(node.GetValueKind().ToString().ToLowerInvariant())!;

        switch (node)
        {
            case JsonObject obj:
                var shape = new JsonObject();
                int count = 0;
                foreach (var kv in obj)
                {
                    if (++count > 40) { shape["..."] = $"+{obj.Count - 40} more keys"; break; }
                    shape[kv.Key] = InferShape(kv.Value, depth + 1);
                }
                return shape;

            case JsonArray arr:
                if (arr.Count == 0) return new JsonArray();
                return new JsonArray(InferShape(arr[0], depth + 1));

            default:
                return JsonValue.Create(node.GetValueKind() switch
                {
                    JsonValueKind.String => "string",
                    JsonValueKind.Number => "number",
                    JsonValueKind.True or JsonValueKind.False => "boolean",
                    JsonValueKind.Null => "null",
                    _ => "unknown"
                })!;
        }
    }
}
