namespace ApiTester.Core;

/// <summary>The one answer to "is this header's value a credential?", shared by every place that
/// redacts or encrypts one — HAR files, Markdown notes, wire logs, the gateway's recordings, the
/// saved workspace — so a header hidden in one of them is never left showing in another.</summary>
public static class SecretHeaders
{
    private static readonly HashSet<string> Exact = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "Set-Cookie2",
        "X-Certapi-Token", "X-Amz-Security-Token",
    };

    // A challenge says how to authenticate, not with what; hiding it would hide why a 401 happened.
    // CORS headers are policy, and a replayed or exported response must keep them working.
    private static readonly HashSet<string> NeverSecret = new(StringComparer.OrdinalIgnoreCase)
    {
        "WWW-Authenticate", "Proxy-Authenticate", "Authentication-Info", "Proxy-Authentication-Info",
        "Authentication-Results",
    };

    // Anywhere in the name: no ordinary header carries these letters.
    private static readonly string[] Substrings = { "token", "secret", "password", "passwd", "apikey", "api-key", "api_key" };

    // Whole words of the name (split on - and _): "auth" is X-Auth-User, not X-Author.
    private static readonly HashSet<string> Words = new(StringComparer.OrdinalIgnoreCase)
    {
        "auth", "authorization", "session", "sessionid", "credential", "credentials", "signature", "sig", "cookie",
        "jwt", "assertion", "bearer", "pwd", "passphrase", "passcode", "otp", "totp",
    };

    /// <summary>True for the standard credential headers and for any name that says it carries a
    /// token, key, secret, password, session or credential (X-Api-Key, X-Auth-Token, X-CSRF-Token, …).
    /// Every name <see cref="MarkdownSecrets.IsSecretField"/> knows is one here as well; only
    /// <c>code</c>, a sign-in code in an address, is a plain word in a header.</summary>
    public static bool IsSecret(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string n = name.Trim();
        if (Exact.Contains(n)) return true;
        if (NeverSecret.Contains(n) || n.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase)) return false;
        return SaysSecret(n) || (MarkdownSecrets.IsSecretField(n) && !n.Equals("code", StringComparison.OrdinalIgnoreCase));
    }

    internal static bool SaysSecret(string n)
    {
        foreach (var f in Substrings)
            if (n.Contains(f, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var w in n.Split('-', '_'))
            if (Words.Contains(w)) return true;
        return n.EndsWith("authentication", StringComparison.OrdinalIgnoreCase) || MarkdownSecrets.IsSecretKey(n, header: true);
    }

    /// <summary>A header value safe to show in a log, a dry run or a diagnostics view. An
    /// Authorization value keeps its scheme ("Bearer eyJh…f3Qk"); any other credential header is
    /// replaced whole by a fixed mask, because neither a space nor its ends say where the secret
    /// is: "sid=SECRET; theme=dark" is two cookies, and "theme=dark; pin=4321" ends in one. Other
    /// headers are returned as they are.</summary>
    public static string MaskValue(string? name, string? value)
    {
        if (string.IsNullOrEmpty(value)) return value ?? "";
        if (name?.Trim() is { } n && (n.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
                                      || n.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase)))
            return TokenService.MaskAuthorization(value);
        return IsSecret(name) ? FixedMask : value;
    }

    private const string FixedMask = "••••••••";

    /// <summary>A copy of <paramref name="headers"/> with each value passed through
    /// <see cref="MaskValue"/>, for a view or a record that shows headers.</summary>
    public static List<KeyValuePair<string, string>> MaskAll(IEnumerable<KeyValuePair<string, string>>? headers) =>
        (headers ?? Array.Empty<KeyValuePair<string, string>>())
            .Select(h => new KeyValuePair<string, string>(h.Key, MaskValue(h.Key, h.Value))).ToList();
}
