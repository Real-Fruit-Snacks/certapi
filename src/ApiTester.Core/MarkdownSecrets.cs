using System.Text;

namespace ApiTester.Core;

/// <summary>The redaction rules shared by everything this product writes into a vault.
///
/// <para>These live in one place because they must not drift apart: a catalogue note and an
/// investigation note land in the same synced folder, and a rule applied to one but not the other
/// is the same leak with extra steps.</para></summary>
public static class MarkdownSecrets
{
    public const string Redacted = "*(redacted)*";

    /// <summary>Query-string parameters whose *value* is a credential. Matching is on the whole
    /// parameter name, case-insensitively — a substring rule would redact <c>keyword</c> and
    /// <c>tokenCount</c>, and a note full of spurious redactions teaches people to pass
    /// <c>--include-secrets</c> reflexively, which is worse than the risk it addresses.</summary>
    private static readonly string[] SecretParameters =
    {
        "token", "access_token", "refresh_token", "id_token", "auth", "authorization",
        "key", "api_key", "apikey", "api-key", "secret", "client_secret", "password", "pwd",
        "sig", "signature", "code", "session", "sessionid", "session_id",
        // Presigned cloud URLs and API gateway keys: the signature, credential scope and session
        // token of an S3 or GCS link, and an Azure API Management subscription key.
        "x-amz-signature", "x-amz-credential", "x-amz-security-token",
        "x-goog-signature", "x-goog-credential", "subscription-key",
    };

    /// <summary>A URL safe to write into a note: credential-bearing query values are replaced, the
    /// rest is untouched.
    ///
    /// <para>An API key in a query string is the leak this exists for — it looks like part of the
    /// address rather than like a secret, so it survives the review a header would not. The
    /// parameter NAME is kept, as header names are, because "this endpoint is called with an
    /// api_key" is information worth having.</para>
    ///
    /// <para>Anything that does not parse as a URL with a query is returned unchanged: this must
    /// never be the reason a note is missing the address it is about.</para></summary>
    public static string RedactUrl(string url, bool includeSecrets = false)
    {
        if (includeSecrets || string.IsNullOrEmpty(url)) return url;

        url = RedactUserInfo(url);

        // An OAuth implicit or hybrid redirect carries its tokens in the fragment
        // (#access_token=...&id_token=...), so the fragment's pairs get the same rule as the query's.
        int hash = url.IndexOf('#');
        string fragment = hash >= 0 ? url[(hash + 1)..] : "";
        string beforeFragment = hash >= 0 ? url[..hash] : url;

        int mark = beforeFragment.IndexOf('?');
        var rebuilt = new StringBuilder();
        if (mark < 0) rebuilt.Append(beforeFragment);
        else rebuilt.Append(beforeFragment, 0, mark + 1).Append(RedactPairs(beforeFragment[(mark + 1)..]));
        if (hash >= 0)
        {
            // A single-page app routes in the fragment and carries its query there too
            // (#/callback?access_token=...), and a token's pairs can come before a '?' that is
            // only part of a later value (#access_token=...&next=/home?tab=1): both sides get the rule.
            int fragmentQuery = fragment.IndexOf('?');
            string head = fragmentQuery >= 0 ? fragment[..fragmentQuery] : fragment;
            rebuilt.Append('#').Append(head.Contains('=') ? RedactPairs(head) : head);
            if (fragmentQuery >= 0)
                rebuilt.Append('?').Append(RedactPairs(fragment[(fragmentQuery + 1)..]));
        }
        return rebuilt.ToString();
    }

    private static string RedactPairs(string query)
    {
        if (query.Length == 0) return query;
        var rebuilt = new StringBuilder();
        var pairs = query.Split('&');
        for (int i = 0; i < pairs.Length; i++)
        {
            if (i > 0) rebuilt.Append('&');
            string pair = pairs[i];
            int equals = pair.IndexOf('=');
            if (equals <= 0) { rebuilt.Append(pair); continue; }

            string name = pair[..equals];
            string value = pair[(equals + 1)..];
            // api_key={{my_key}} names a variable, not the secret, exactly as in a body.
            rebuilt.Append(name).Append('=')
                   .Append(IsSecretParameter(name) && !IsVariableReference(value) ? "REDACTED" : value);
        }
        return rebuilt.ToString();
    }

    public static bool IsSecretParameter(string name) =>
        SecretParameters.Contains(name.Trim(), StringComparer.OrdinalIgnoreCase);

    /// <summary>A body field whose value is a credential: a secret parameter name, or any name
    /// that says password or secret (newPassword, client_secret, x_secret_key).</summary>
    public static bool IsSecretField(string name) =>
        IsSecretParameter(name) ||
        name.Contains("password", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("secret", StringComparison.OrdinalIgnoreCase);

    private static readonly System.Text.Json.JsonSerializerOptions RedactedJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>A request body safe to write into a note or a spec: in a JSON body or a form
    /// (application/x-www-form-urlencoded) body, every credential field's value is replaced. A
    /// value that is only a <c>{{variable}}</c> is a reference, not a secret, and stays. JSON-looking
    /// text that does not parse has its credential string values replaced in place. Any other body
    /// is returned unchanged.</summary>
    public static string RedactBody(string body, string? contentType, bool includeSecrets = false)
    {
        if (includeSecrets || string.IsNullOrWhiteSpace(body)) return body;
        string trimmed = body.TrimStart();
        bool form = contentType?.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) == true;
        if (!form && trimmed.Length > 0 && trimmed[0] is '{' or '[')
        {
            try
            {
                var node = System.Text.Json.Nodes.JsonNode.Parse(body);
                if (node is not null && RedactJson(node))
                    return node.ToJsonString(RedactedJsonOptions);
                return body;
            }
            // Not valid JSON as written: an unquoted {{variable}}, a comment, a trailing comma, or
            // a repeated key (which JsonNode reports as an ArgumentException when it is first read).
            // The text is scanned instead, so the body is neither kept with its password nor the
            // reason an export fails.
            catch (Exception ex) when (ex is System.Text.Json.JsonException or ArgumentException or InvalidOperationException)
            {
                return RedactJsonText(body);
            }
        }
        // A form body saved under no content type, or under the JSON default a new request starts
        // with, is still a form body when it is one line of name=value pairs: each pair has a name
        // with no space in it ("username=bob smith" is still a pair), and a line break or space
        // after the last pair does not make it something else.
        string whole = body.Trim();
        bool looksLikePairs = whole.Length > 0 && whole[0] is not ('{' or '[' or '<' or '"' or '\'')
                              && whole.IndexOfAny(new[] { '\r', '\n' }) < 0
                              && whole.Contains('=')
                              && whole.Split('&').All(p => !(p.IndexOf('=') is var eq && eq >= 0 ? p[..eq] : p).Any(char.IsWhiteSpace));
        bool untyped = string.IsNullOrEmpty(contentType) || contentType == "(none)"
                       || contentType.Contains("json", StringComparison.OrdinalIgnoreCase);
        if (form || (untyped && looksLikePairs))
        {
            var pairs = body.Split('&');
            bool changed = false;
            for (int i = 0; i < pairs.Length; i++)
            {
                int eq = pairs[i].IndexOf('=');
                if (eq <= 0) continue;
                string name = Uri.UnescapeDataString(pairs[i][..eq].Replace('+', ' '));
                string value = pairs[i][(eq + 1)..];
                // "https://host/secret-docs?page" is an address, not a field name.
                if (name.IndexOfAny(new[] { '/', ':', '?' }) >= 0) continue;
                string kept = value[value.TrimEnd().Length..];   // a trailing line break stays
                if (IsSecretField(name) && value.Trim().Length > 0 && !IsVariableReference(value))
                {
                    pairs[i] = pairs[i][..eq] + "=REDACTED" + kept;
                    changed = true;
                }
            }
            return changed ? string.Join("&", pairs) : body;
        }
        return body;
    }

    /// <summary>The content type a request body is sent with: an enabled Content-Type header row
    /// wins over the content type field, and "(none)" means no content type.</summary>
    public static string? BodyContentType(string? contentType, IEnumerable<HeaderRow>? headers)
    {
        var row = headers?.LastOrDefault(h => h.Enabled && h.Name.Trim().Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                                               && !string.IsNullOrWhiteSpace(h.Value));
        if (row is not null) return row.Value.Trim();
        return contentType == "(none)" ? null : contentType;
    }

    /// <summary>JSON-looking text that does not parse, with the string value of every credential
    /// field replaced: each <c>"name": "value"</c> pair is found by reading string literals (with
    /// their escapes) and the character after them, so the rest of the text is kept exactly.</summary>
    internal static string RedactJsonText(string text)
    {
        var rebuilt = new StringBuilder(text.Length);
        int i = 0;
        bool changed = false;
        while (i < text.Length)
        {
            // A comment is copied as it is: a quote inside one ("a 12\" pipe") is not a string.
            if (text[i] == '/' && i + 1 < text.Length && text[i + 1] is '/' or '*')
            {
                int end = text[i + 1] == '/' ? text.IndexOf('\n', i) : text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                end = end < 0 ? text.Length : (text[i + 1] == '/' ? end : end + 2);
                rebuilt.Append(text, i, end - i);
                i = end;
                continue;
            }
            if (text[i] != '"') { rebuilt.Append(text[i++]); continue; }
            int keyEnd = StringLiteralEnd(text, i);
            if (keyEnd < 0) { rebuilt.Append(text[i++]); continue; }   // a stray quote, not a string
            rebuilt.Append(text, i, keyEnd - i + 1);
            string key = Unescape(text[(i + 1)..keyEnd]);
            i = keyEnd + 1;

            int j = i;
            while (j < text.Length && char.IsWhiteSpace(text[j])) j++;
            if (j >= text.Length || text[j] != ':') continue;   // a value, not a key
            j++;
            while (j < text.Length && char.IsWhiteSpace(text[j])) j++;
            if (j < text.Length && (char.IsDigit(text[j]) || text[j] == '-') && IsSecretField(key))
            {
                // A number (a PIN) is replaced, as the parsed path replaces it.
                int numberEnd = j + 1;
                while (numberEnd < text.Length && (char.IsDigit(text[numberEnd]) || text[numberEnd] is '.' or 'e' or 'E' or '+' or '-')) numberEnd++;
                rebuilt.Append(text, i, j - i).Append("\"REDACTED\"");
                i = numberEnd;
                changed = true;
                continue;
            }
            if (j >= text.Length || text[j] != '"') continue;   // an object, a variable, true, ...
            int valueEnd = StringLiteralEnd(text, j);
            if (valueEnd < 0) continue;
            string value = text[(j + 1)..valueEnd];
            if (!IsSecretField(key) || value.Length == 0 || IsVariableReference(value)) continue;

            rebuilt.Append(text, i, j - i).Append("\"REDACTED\"");
            i = valueEnd + 1;
            changed = true;
        }
        return changed ? rebuilt.ToString() : text;

        // A JSON string cannot hold a raw line break, so one ends the search: a quote with no
        // partner on its line is not the start of a string.
        static int StringLiteralEnd(string s, int open)
        {
            for (int k = open + 1; k < s.Length; k++)
            {
                if (s[k] == '\\') { k++; continue; }
                if (s[k] == '"') return k;
                if (s[k] is '\n' or '\r') return -1;
            }
            return -1;
        }

        // "password" is the key password.
        static string Unescape(string raw)
        {
            if (!raw.Contains('\\')) return raw;
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse("\"" + raw + "\"");
                return doc.RootElement.GetString() ?? raw;
            }
            catch (System.Text.Json.JsonException) { return raw; }
        }
    }

    private static bool IsVariableReference(string value)
    {
        string v = Uri.UnescapeDataString(value).Trim();
        return v.StartsWith("{{", StringComparison.Ordinal) && v.EndsWith("}}", StringComparison.Ordinal) && v.IndexOf("}}", StringComparison.Ordinal) == v.Length - 2;
    }

    private static bool RedactJson(System.Text.Json.Nodes.JsonNode node)
    {
        bool changed = false;
        switch (node)
        {
            case System.Text.Json.Nodes.JsonObject obj:
                foreach (var key in obj.Select(p => p.Key).ToList())
                {
                    var child = obj[key];
                    // A flag such as "require_password": true says nothing secret; a string or a
                    // number (a PIN) may be the secret itself.
                    if (IsSecretField(key) && child is System.Text.Json.Nodes.JsonValue v &&
                        v.GetValueKind() is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False or System.Text.Json.JsonValueKind.Null) &&
                        !(v.TryGetValue<string>(out var s) && (s.Length == 0 || IsVariableReference(s))))
                    {
                        obj[key] = "REDACTED";
                        changed = true;
                    }
                    else if (child is not null) changed |= RedactJson(child);
                }
                break;
            case System.Text.Json.Nodes.JsonArray arr:
                foreach (var item in arr)
                    if (item is not null) changed |= RedactJson(item);
                break;
        }
        return changed;
    }

    /// <summary>Mask the password in a URL's <c>user:password@host</c> prefix.
    ///
    /// <para>This is the oldest way to put a credential in a URL and the easiest to forget, because
    /// it does not look like a parameter — <c>https://svc:hunter2@api.internal/orders</c> and
    /// <c>--proxy http://svc:hunter2@proxy.corp:8080</c> both carry one, and both get printed back
    /// in reports. The username is kept for the same reason a header name is: knowing the request
    /// authenticates as <c>svc</c> is useful, and only the secret half has to go.</para>
    ///
    /// <para>Deliberately string surgery rather than <see cref="Uri"/> parsing: this runs over
    /// values a user typed, including ones that will not parse, and a URL that cannot be parsed must
    /// still be redacted rather than passed through whole.</para></summary>
    private static string RedactUserInfo(string url)
    {
        int schemeEnd = url.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0) return url;

        int authorityStart = schemeEnd + 3;
        // The userinfo, if any, ends at the first '@' before the authority does.
        int authorityEnd = url.IndexOfAny(new[] { '/', '?', '#' }, authorityStart);
        if (authorityEnd < 0) authorityEnd = url.Length;

        int at = url.LastIndexOf('@', authorityEnd - 1, authorityEnd - authorityStart);
        if (at < 0) return url;

        int colon = url.IndexOf(':', authorityStart, at - authorityStart);
        // No colon means a username with no password — nothing secret to hide.
        return colon < 0 ? url : string.Concat(url.AsSpan(0, colon + 1), "REDACTED", url.AsSpan(at));
    }

    /// <summary>Whether a header's value is a credential. The name always survives — that a request
    /// sends an <c>Authorization</c> header is exactly what a catalogue should record.</summary>
    public static bool IsSecretHeader(string name) => SecretHeaders.IsSecret(name);
}
