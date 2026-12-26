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

    /// <summary>Names whose value is a credential, as a whole name. A rule for parts of a name would
    /// redact <c>keyword</c> and <c>tokenCount</c>, and a note full of spurious redactions teaches people
    /// to pass <c>--include-secrets</c> reflexively, which is worse than the risk it addresses.</summary>
    private static readonly HashSet<string> SecretNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "token", "auth", "authorization", "bearer", "key", "apikey", "pwd", "pass", "passwd", "passphrase",
        "privatekey", "credential", "credentials", "cookie", "set-cookie", "sig", "signature", "code",
        "session", "sessionid", "pin", "otp", "totp", "passcode", "jwt", "assertion",
        // Presigned cloud URLs and API gateway keys: the signature and credential scope of an S3 or
        // GCS link. (Their session token, and an API key in any spelling, end in one of the words below.)
        "x-amz-signature", "x-amz-credential", "x-goog-signature", "x-goog-credential",
    };

    /// <summary>Words that make a name a credential's when it ends in one: <c>refresh_token</c>,
    /// <c>accessToken</c>, <c>client_assertion</c>. The word has to begin there, so <c>max_tokens</c>,
    /// <c>tokenCount</c> and <c>compass</c> stay as they are.</summary>
    private static readonly string[] SecretEndings =
    [
        "token", "pwd", "pass", "passwd", "passphrase", "passcode", "pin", "otp", "jwt", "assertion",
        "credential", "credentials", "cookie", "sessionid", "session_id", "session-id",
    ];

    /// <summary>What a key opens when it is a credential: <c>api_key</c>, <c>accessKey</c>,
    /// <c>Ocp-Apim-Subscription-Key</c>. Other fields named like a key (<c>sort_key</c>,
    /// <c>primaryKey</c>) say which record is meant.</summary>
    private static readonly string[] SecretKeys =
    [
        "api", "access", "account", "app", "application", "auth", "client", "consumer", "encryption", "function", "functions",
        "license", "master", "private", "session", "shared", "signing", "subscription",
    ];

    /// <summary>Keys in names written as headers are, that identify something and open nothing. Any other
    /// such name with <c>key</c> as its last word is an API's own name for its key: <c>X-Key</c>.</summary>
    private static readonly string[] PlainKeys =
    [
        "idempotency", "idempotent", "dedup", "deduplication", "websocket", "surrogate", "cache", "partition", "routing",
        "shard", "sharding", "sort", "ordering", "object", "message", "correlation", "trace", "public", "publishable",
    ];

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
    public static string RedactUrl(string url, bool includeSecrets = false) =>
        includeSecrets || string.IsNullOrEmpty(url) ? url : ReplaceInUrl(url, null);

    /// <summary>What stands in place of a credential in a URL or a body.</summary>
    internal const string StandIn = "REDACTED";

    /// <summary>Whether a value found by <see cref="ReplaceInUrl"/> or <see cref="ReplaceInBody"/> is
    /// only the stand-in for a credential.</summary>
    internal static bool IsStandIn(string value) => value is StandIn or "\"" + StandIn + "\"";

    /// <summary>The URL with every credential replaced by what <paramref name="with"/> returns for its
    /// name and its text, or by the stand-in. What hides credentials and what puts them back use the
    /// same reader, so they always agree on where one is.</summary>
    internal static string ReplaceInUrl(string url, Func<string, string, string>? with)
    {
        url = ReplaceUserInfo(url, with);

        // An OAuth implicit or hybrid redirect carries its tokens in the fragment
        // (#access_token=...&id_token=...), so the fragment's pairs get the same rule as the query's.
        int hash = url.IndexOf('#');
        string fragment = hash >= 0 ? url[(hash + 1)..] : "";
        string beforeFragment = hash >= 0 ? url[..hash] : url;

        int mark = beforeFragment.IndexOf('?');
        var rebuilt = new StringBuilder();
        if (mark < 0) rebuilt.Append(beforeFragment);
        else rebuilt.Append(beforeFragment, 0, mark + 1).Append(ReplacePairs(beforeFragment[(mark + 1)..], with));
        if (hash >= 0)
        {
            // A single-page app routes in the fragment and carries its query there too
            // (#/callback?access_token=...), and a token's pairs can come before a '?' that is
            // only part of a later value (#access_token=...&next=/home?tab=1): both sides get the rule.
            int fragmentQuery = fragment.IndexOf('?');
            string head = fragmentQuery >= 0 ? fragment[..fragmentQuery] : fragment;
            rebuilt.Append('#').Append(head.Contains('=') ? ReplacePairs(head, with) : head);
            if (fragmentQuery >= 0)
                rebuilt.Append('?').Append(ReplacePairs(fragment[(fragmentQuery + 1)..], with));
        }
        return rebuilt.ToString();
    }

    private static string ReplacePairs(string query, Func<string, string, string>? with)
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
            // api_key={{my_key}} names a variable, not the secret, exactly as in a body. A name can be
            // written with escapes (user%5Btoken%5D), and a server reads it without them.
            rebuilt.Append(name).Append('=')
                   .Append(IsSecretField(Uri.UnescapeDataString(name.Replace('+', ' '))) && !IsVariableReference(value) ? with?.Invoke(name.Trim().ToLowerInvariant(), value) ?? StandIn : value);
        }
        return rebuilt.ToString();
    }

    /// <summary>Tokens that say where a list goes on, not who is asking: <c>nextPageToken</c>,
    /// <c>continuation-token</c>.</summary>
    private static bool IsPagingToken(string name)
    {
        string n = name.Replace("_", "").Replace("-", "");
        return n.EndsWith("pageToken", StringComparison.OrdinalIgnoreCase) || n.EndsWith("continuationToken", StringComparison.OrdinalIgnoreCase) ||
               n.EndsWith("nextToken", StringComparison.OrdinalIgnoreCase) || n.EndsWith("syncToken", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsSecretKey(string name, bool header)
    {
        if (!name.EndsWith("key", StringComparison.OrdinalIgnoreCase)) return false;
        string before = name[..^3];
        string whose = before.TrimEnd('_', '-', '.', ' ');
        if (EndsInOneOf(whose, SecretKeys)) return true;
        return (before.EndsWith('-') || (header && before.EndsWith('_'))) && !EndsInOneOf(whose, PlainKeys);
    }

    private static bool EndsInOneOf(string text, string[] words)
    {
        foreach (string word in words)
            if (text.EndsWith(word, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>The one answer to "is the value of this query parameter or body field a credential?",
    /// for every export, report, recording and log, and for what a folder workspace keeps out of its
    /// tracked files. <see cref="SecretHeaders.IsSecret"/> asks here too: a name that hides a value in an
    /// address or a body hides it in a header.</summary>
    public static bool IsSecretField(string name)
    {
        string n = name.Trim();
        if (SecretNames.Contains(n) || n.Contains("password", StringComparison.OrdinalIgnoreCase) ||
            n.Contains("secret", StringComparison.OrdinalIgnoreCase) || IsSecretKey(n, header: false)) return true;
        // user[token], token[current] and token[] are how a form writes what JSON has as an object or a list.
        // An empty or numeric name only says which.
        if (n.EndsWith(']') && n.IndexOf('[') is >= 0 and int open)
        {
            var hidden = default(HiddenValues).In(n[..open]);
            foreach (string step in n[(open + 1)..].Split('[', ']'))
                if (step.Trim().Trim('\'', '"') is { Length: > 0 } inner && !inner.All(char.IsAsciiDigit)) hidden = hidden.In(inner);
            return hidden.Here;
        }
        foreach (string word in SecretEndings)
        {
            if (!n.EndsWith(word, StringComparison.OrdinalIgnoreCase)) continue;
            if (word == "token" && IsPagingToken(n)) return false;
            int start = n.Length - word.Length;
            if (start == 0 || n[start - 1] is '_' or '-' or '.' or ' ' ||
                (char.IsUpper(n[start]) && (char.IsLower(n[start - 1]) || char.IsDigit(n[start - 1])))) return true;
        }
        // A server that reads X-Auth from a header may take it from the address as well.
        return n.StartsWith("x-", StringComparison.OrdinalIgnoreCase) && SecretHeaders.SaysSecret(n);
    }

    /// <summary>Fields that say what a credential is, for whom and for how long. Below a field that is named
    /// like a credential these stay readable; any other string or number there may be the credential itself,
    /// whatever it is called: <c>{"client_secret":{"current":"..."}}</c>.</summary>
    private static readonly HashSet<string> AboutCredentials = new(StringComparer.OrdinalIgnoreCase)
    {
        "type", "tokentype", "kind", "format", "name", "title", "description", "username", "scope", "scopes", "alg", "algorithm",
        "created", "createdat", "updated", "updatedat", "issuedat", "expires", "expiresin", "expiresat", "expiry",
        "minlength", "maxlength",
    };

    internal static bool IsAboutCredentials(string name) =>
        AboutCredentials.Contains(name.Replace("_", "").Replace("-", ""));

    private static readonly System.Text.Json.JsonSerializerOptions RedactedJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>A request body safe to write into a note or a spec: in a JSON body or a form
    /// (application/x-www-form-urlencoded or multipart) body, every credential field's value is replaced. A
    /// value that is only a <c>{{variable}}</c> is a reference, not a secret, and stays. JSON-looking
    /// text that does not parse has its credential string values replaced in place. Any other body
    /// is returned unchanged.</summary>
    public static string RedactBody(string body, string? contentType, bool includeSecrets = false) =>
        includeSecrets ? body : ReplaceInBody(body, contentType, null);

    /// <summary>The same for text that may have been cut to show or keep only its start: what is there of
    /// a credential at its end is replaced too.</summary>
    internal static string RedactCutBody(string body, string? contentType, bool includeSecrets = false) =>
        includeSecrets ? body : ReplaceInBody(body, contentType, null, cut: true);

    /// <summary>The body with every credential replaced by what <paramref name="with"/> returns for its
    /// name and its text (a JSON value with its quotes), or by the stand-in. With a function, JSON keeps
    /// the text it is written in; without one, it is written out indented unless
    /// <paramref name="asWritten"/> says that every other character has to stay. An XML element or
    /// attribute without its end is left alone, unless the text was <paramref name="cut"/> there.</summary>
    internal static string ReplaceInBody(string body, string? contentType, Func<string, string, string>? with, int depth = 0, bool asWritten = false, bool cut = false)
    {
        if (string.IsNullOrWhiteSpace(body)) return body;
        // An event stream is lines of "data: {...}", so each line is searched for credential fields.
        if (contentType?.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase) == true && body.TrimStart()[0] is not ('{' or '[' or '<'))
            return string.Join('\n', body.Split('\n').Select(line => RedactJsonText(line, with)));
        // Byte order marks, and the line that some servers put before JSON so that no page can run it as a script.
        int start = AfterMarks(body, asWritten);
        if (string.CompareOrdinal(body, start, ")]}'", 0, 4) == 0) start = body.IndexOfAny(['{', '['], start + 4) is > 0 and int first ? first : body.Length;
        if (start > 0) return body[..start] + ReplaceInBody(body[start..], contentType, with, depth, asWritten, cut);
        string trimmed = body.TrimStart();
        if (contentType?.TrimStart().StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true)
        {
            // Nobody nests parts this deep but to exhaust the stack.
            if (depth > 16) return with?.Invoke("part", body) ?? StandIn;
            if (trimmed[0] is not ('{' or '[' or '<') && ReplaceInParts(body, with, depth, asWritten, cut) is { } parts) return parts;
            contentType = null;   // JSON, XML or a form under the wrong type
        }
        bool form = contentType?.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) == true;
        if (trimmed[0] == '<') return ReplaceInXml(body, with, cut);
        // curl -d sends JSON as a form unless a header says otherwise, so the text decides.
        bool json = trimmed[0] is '{' or '[';
        if (json && (!form || IsJson(body)))
        {
            if (with is not null || asWritten) return RedactJsonText(body, with);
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
        // An event stream is lines of "data: {...}".
        json |= contentType?.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase) == true;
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
                    pairs[i] = pairs[i][..eq] + "=" + (with?.Invoke(Step(name), value[..^kept.Length]) ?? StandIn) + kept;
                    changed = true;
                }
            }
            if (changed) return string.Join("&", pairs);
        }
        return json ? RedactJsonText(body, with) : body;
    }

    /// <summary>Where a text starts after its byte order marks.</summary>
    /// <param name="bytes">Whether a letter of the text may stand for a byte.</param>
    internal static int AfterMarks(string text, bool bytes)
    {
        int start = 0;
        while (true)
        {
            if (start < text.Length && text[start] == '\uFEFF') start++;
            else if (bytes && string.CompareOrdinal(text, start, "\u4EEF\u4EBB\u4EBF", 0, 3) == 0) start += 3;   // the mark of UTF-8, read byte by byte
            else return start;
        }
    }

    /// <summary>A multipart body with the text of every part that is named like a credential replaced, and
    /// the text of every other part treated as a body of its own; null when the text has no boundary.</summary>
    private static string? ReplaceInParts(string text, Func<string, string, string>? with, int depth, bool asWritten, bool cut)
    {
        return ReplaceParts(text, (name, type, headers, value) =>
            name is null || !IsSecretField(name) ? Part(value, type ?? "text/plain", Step(headers))
            : value.Trim().Length == 0 || IsVariableReference(value) ? value : with?.Invoke(Step(name), value) ?? StandIn);

        // A file in UTF-16, as Windows PowerShell writes one, is still its bytes here, one to a character.
        string Part(string value, string type, string place) =>
            with is null && BodyBytes.IsWide(value)
                ? BodyBytes.ToLetters(HarWriter.RedactBytes(BodyBytes.FromLetters(value), type, depth + 1))
                : ReplaceInBody(value, type, with is null ? null : (name, secret) => with(IsInRef(name) ? RefMark + place + name : name, secret), depth + 1, asWritten, cut);
    }

    /// <summary>A multipart body with every part replaced by what <paramref name="part"/> makes of its name,
    /// its type, its other headers and its content; null when the text has no boundary. A file has no name.</summary>
    /// <param name="between">The same for the text between two contents: the boundary and the headers of a part.</param>
    internal static string? ReplaceParts(string text, Func<string?, string?, string, string, string> part, Func<string, string>? between = null)
    {
        // Its first line that starts with "--" is the boundary, whatever became of the Content-Type.
        int at = text.StartsWith("--", StringComparison.Ordinal) ? 0 : text.IndexOf("\n--", StringComparison.Ordinal) + 1;
        if (at == 0 && !text.StartsWith("--", StringComparison.Ordinal)) return null;
        string boundary = text[at..LineEnd(text, at)].TrimEnd();
        if (boundary.Length < 3) return null;

        var rebuilt = new StringBuilder(text.Length);
        int copied = 0;
        while (true)
        {
            string? name = null, type = null;
            string headers = "";
            bool file = false;
            int line = NextLine(text, at);
            for (; line < text.Length; line = NextLine(text, line))
            {
                string header = text[line..LineEnd(text, line)].Trim();
                if (header.Length == 0) break;
                if (header.StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase)) type = header[13..].Trim();
                else headers += header + "\n";
                if (!header.StartsWith("Content-Disposition:", StringComparison.OrdinalIgnoreCase)) continue;
                name = Parameter(header, "name");
                file = Parameter(header, "filename") is not null;
            }
            int content = NextLine(text, line);
            if (content >= text.Length) break;
            int next = text.IndexOf("\n" + boundary, content - 1, StringComparison.Ordinal);
            int end = next < 0 ? text.Length : Math.Max(next, content);
            if (end > content && text[end - 1] == '\r') end--;
            string value = text[content..end];
            rebuilt.Append(Between(text[copied..content])).Append(part(file ? null : name, type, headers, value));
            copied = end;
            if (next < 0) break;
            at = next + 1;
        }
        return rebuilt.Append(Between(text[copied..])).ToString();

        string Between(string s) => between is null ? s : between(s);

        static int LineEnd(string s, int from) => s.IndexOf('\n', from) is >= 0 and int end ? end : s.Length;
        static int NextLine(string s, int from) => from >= s.Length ? s.Length : Math.Min(LineEnd(s, from) + 1, s.Length);

        // name="x" or name=x, and not the end of another word, as "filename" is.
        static string? Parameter(string header, string name)
        {
            foreach (string part in header.Split(';'))
            {
                string p = part.Trim();
                if (p.StartsWith(name, StringComparison.OrdinalIgnoreCase) && p[name.Length..].TrimStart() is ['=', .. var value]) return value.Trim().Trim('"');
            }
            return null;
        }
    }

    private static bool IsJson(string text)
    {
        try { using var doc = System.Text.Json.JsonDocument.Parse(text); return true; }
        catch (System.Text.Json.JsonException) { return false; }
    }

    /// <summary>XML text (a SOAP request) with the text of every element and the value of every attribute
    /// that is named like a credential replaced. Everything else keeps its exact text.</summary>
    private static string ReplaceInXml(string text, Func<string, string, string>? with, bool cut)
    {
        var rebuilt = new StringBuilder(text.Length);
        int i = 0;
        while (i < text.Length)
        {
            int open = text.IndexOf('<', i);
            if (open < 0) break;
            rebuilt.Append(text, i, open - i);
            i = open;
            string? skip = At("<!--") ? "-->" : At("<![CDATA[") ? "]]>" : At("<?") ? "?>" : At("<!") || At("</") ? ">" : null;
            if (skip is not null)
            {
                int end = text.IndexOf(skip, i, StringComparison.Ordinal);
                end = end < 0 ? text.Length : end + skip.Length;
                rebuilt.Append(text, i, end - i);
                i = end;
                continue;
            }

            int j = i + 1;
            string element = Name(ref j);
            while (j < text.Length && text[j] is not ('>' or '<'))
            {
                if (char.IsWhiteSpace(text[j]) || text[j] is '/' or '=') { j++; continue; }
                if (text[j] is not ('"' or '\''))
                {
                    int before = j;
                    string attribute = Name(ref j);
                    if (j == before) { j++; continue; }
                    int value = j;
                    while (value < text.Length && (char.IsWhiteSpace(text[value]) || text[value] == '=')) value++;
                    if (value < text.Length && text[value] is '"' or '\'' && IsSecretField(attribute) &&
                        EndOf(text.IndexOf(text[value], value + 1)) is > 0 and int close)
                    {
                        rebuilt.Append(text, i, value + 1 - i).Append(Replaced(attribute, text[(value + 1)..close]));
                        i = close;
                        j = close + 1;   // the closing quote is copied, and does not open another value
                    }
                    continue;
                }
                int quote = text.IndexOf(text[j], j + 1);
                j = quote < 0 ? text.Length : quote + 1;
            }
            j = Math.Min(j + 1, text.Length);
            rebuilt.Append(text, i, j - i);
            i = j;
            if (j < 2 || text[j - 1] != '>' || text[j - 2] == '/' || !IsSecretField(element)) continue;

            int contentEnd = text.IndexOf('<', j);
            if (contentEnd == j && At("<![CDATA["))
            {
                int start = j + 9, stop = EndOf(text.IndexOf("]]>", start, StringComparison.Ordinal));
                if (stop < 0) continue;
                rebuilt.Append(text, j, 9).Append(Replaced(element, text[start..stop]));
                i = stop;
            }
            else if (EndOf(contentEnd) is var stop && stop > j && (stop + 1 < text.Length ? text[stop + 1] == '/' : cut))
            {
                contentEnd = stop;
                string content = text[j..contentEnd], value = content.Trim();
                int lead = content.IndexOf(value, StringComparison.Ordinal);
                rebuilt.Append(content, 0, lead).Append(Replaced(element, value)).Append(content, lead + value.Length, content.Length - lead - value.Length);
                i = contentEnd;
            }
        }
        return rebuilt.Append(text, i, text.Length - i).ToString();

        bool At(string s) => string.CompareOrdinal(text, i, s, 0, s.Length) == 0;

        // Where a value stops: at the end of text that was cut inside it.
        int EndOf(int found) => found < 0 && cut ? text.Length : found;

        // The name at j without its prefix: wsse:Password is a Password.
        string Name(ref int j)
        {
            int start = j;
            while (j < text.Length && (char.IsLetterOrDigit(text[j]) || text[j] is ':' or '-' or '_' or '.')) j++;
            string name = text[start..j];
            return name[(name.LastIndexOf(':') + 1)..];
        }

        string Replaced(string name, string value) =>
            value.Length == 0 || IsVariableReference(value) ? value : with?.Invoke("<" + name, value) ?? StandIn;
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
    internal static string RedactJsonText(string text, Func<string, string, string>? with = null)
    {
        var rebuilt = new StringBuilder(text.Length);
        // The objects and arrays around this point, by name, with what that name makes of their values.
        var inside = new Stack<(string Path, bool Array, HiddenValues Hidden)>();
        string? next = null;                // the name of the value that comes next
        HiddenValues named = default;       // and what it makes of that value: looked up once, however many follow
        int i = 0, unclosed = 0;            // no string that starts before here has an end on its line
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
            if (text[i] != '"')
            {
                // Not a digit in the middle of a word.
                if ((char.IsDigit(text[i]) || text[i] == '-') && !(i > 0 && (char.IsLetterOrDigit(text[i - 1]) || text[i - 1] is '_' or '.')) && Hide(-1)) continue;
                switch (text[i])
                {
                    case '{': case '[':
                        inside.TryPeek(out var around);
                        // The path is for whoever asked for the names only: in a body of brackets it would fill the memory.
                        inside.Push((with is null ? "" : around.Path + Step(next) + (text[i] == '{' ? "." : "[]"),
                            text[i] == '[', next is null ? around.Hidden : named));
                        next = null;
                        break;
                    case '}': case ']': inside.TryPop(out _); next = null; break;
                    case ',': next = null; break;
                }
                rebuilt.Append(text[i++]);
                continue;
            }
            int stringEnd = i < unclosed ? -1 : StringLiteralEnd(text, i);
            if (stringEnd < 0 && i >= unclosed) unclosed = text.AsSpan(i).IndexOfAny('\r', '\n') is >= 0 and int rest ? i + rest : text.Length;
            int after = stringEnd < 0 ? text.Length : stringEnd + 1;
            while (after < text.Length && char.IsWhiteSpace(text[after])) after++;
            bool isKey = after < text.Length && text[after] == ':';
            if (isKey)
            {
                next = Unescape(text[(i + 1)..stringEnd]);
                named = (inside.TryPeek(out var holder) ? holder.Hidden : default).In(next);
            }
            else if (Hide(stringEnd) || (next == "$ref" && HideInRef(stringEnd))) continue;
            // A quote that ends nowhere is a stray one, not a string.
            int copied = isKey ? after + 1 : stringEnd < 0 ? i + 1 : stringEnd + 1;
            rebuilt.Append(text, i, copied - i);
            i = copied;
        }
        return changed ? rebuilt.ToString() : text;

        // Replaces the string or number that starts here when the field it is in is a credential.
        bool Hide(int close)
        {
            inside.TryPeek(out var around);
            if (!(next is null ? around.Array && around.Hidden.Here : named.Here)) return false;
            int end = i + 1;
            if (text[i] == '"')
            {
                // Cut off, or without its closing quote: the credential is what is left of the line.
                end = close >= 0 ? close + 1 : text.IndexOfAny(['\r', '\n'], i) is >= 0 and int line ? line : text.Length;
                string value = text[(i + 1)..(close >= 0 ? close : end)];
                if (value.Length == 0 || IsVariableReference(value)) return false;
            }
            // A number (a PIN) is replaced, as the parsed path replaces it.
            else while (end < text.Length && (char.IsDigit(text[end]) || text[end] is '.' or 'e' or 'E' or '+' or '-')) end++;
            // An address in a credential is hidden with all it says, but it stays an address: what goes for others goes for it.
            string name = around.Path + Step(next);
            rebuilt.Append(with?.Invoke(next == "$ref" ? RefMark + name + RefMark : name, text[i..end]) ?? "\"" + StandIn + "\"");
            i = end;
            changed = true;
            return true;
        }

        // The same for the credentials in the address of a schema.
        bool HideInRef(int close)
        {
            int end = close < 0 ? unclosed : close;
            string raw = text[(i + 1)..end], path = inside.TryPeek(out var around) ? around.Path + Step(next) : "";
            string? place = Read(raw);
            // One that can't be read, for it was cut inside an escape or has half an emoji, is hidden whole when it can
            // hold a credential.
            if (place is null ? raw.AsSpan().ContainsAny('@', '=') || raw.Contains("\\u00", StringComparison.Ordinal) : place == StandIn)
                rebuilt.Append(with?.Invoke(RefMark + path + RefMark, text[i..(close < 0 ? end : end + 1)]) ?? "\"" + StandIn + "\"");
            else
            {
                if (place is null) return false;
                string safe = ReplaceInRef(place, path, with);
                if (safe == place) return false;
                rebuilt.Append('"').Append(System.Text.Json.JsonEncodedText.Encode(safe, RedactedJsonOptions.Encoder));
                if (close >= 0) rebuilt.Append('"');
            }
            i = close < 0 ? end : end + 1;
            return changed = true;
        }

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
        static string Unescape(string raw) => Read(raw) ?? raw;

        static string? Read(string raw)
        {
            if (!raw.Contains('\\')) return raw;
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse("\"" + raw + "\"");
                return doc.RootElement.GetString();
            }
            // The second one is for half of a surrogate pair.
            catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException) { return null; }
        }
    }

    private static bool IsVariableReference(string value)
    {
        string v = Uri.UnescapeDataString(value).Trim();
        return v.StartsWith("{{", StringComparison.Ordinal) && v.EndsWith("}}", StringComparison.Ordinal) && v.IndexOf("}}", StringComparison.Ordinal) == v.Length - 2;
    }

    /// <summary>The address of a schema (<c>$ref</c>) with its credentials replaced, for both ways to read JSON:
    /// what one hides, the other has to find again. <paramref name="with"/> gets a name made of the path, the credential
    /// and the address without it, with <see cref="RefMark"/> in front. A list can hold many addresses, and the
    /// password of one site must not go to another.</summary>
    private static string ReplaceInRef(string place, string path, Func<string, string, string>? with)
    {
        string shown = Each((_, _) => StandIn);
        return with is null ? shown : Each((name, value) => with(RefMark + path + RefMark + Step(name) + shown, value));

        string Each(Func<string, string, string> to)
        {
            string In(string name, string value) => IsVariableReference(value) ? value : to(name, value);
            return place.StartsWith("//", StringComparison.Ordinal) ? ReplaceInUrl("https:" + place, In)["https:".Length..] : ReplaceInUrl(place, In);
        }
    }

    /// <summary>A name as a part of a path. With its length, or the field "a.b" would be the field b in a.</summary>
    private static string Step(string? name) => name is null ? "" : $"{name.Length}:{name}";

    /// <summary>Starts the name of a credential in the address of a schema.</summary>
    private const string RefMark = "\0";

    /// <summary>Whether the name is one of a credential in the address of a schema: it holds all that tells two of them apart.</summary>
    internal static bool IsInRef(string name) => name.StartsWith(RefMark, StringComparison.Ordinal);

    private static bool RedactJson(System.Text.Json.Nodes.JsonNode node, HiddenValues hidden = default)
    {
        bool changed = false;
        switch (node)
        {
            case System.Text.Json.Nodes.JsonObject obj:
                foreach (var key in obj.Select(p => p.Key).ToList())
                {
                    if (obj[key] is not { } child) continue;
                    var inField = hidden.In(key, child);
                    if (inField.Here && MayBeSecret(child))
                    {
                        obj[key] = StandIn;
                        changed = true;
                    }
                    else if (key == "$ref" && child is System.Text.Json.Nodes.JsonValue at && at.TryGetValue<string>(out var place) && ReplaceInRef(place, "", null) is var safe && safe != place)
                        (obj[key], changed) = (safe, true);
                    else changed |= RedactJson(child, inField);
                }
                break;
            case System.Text.Json.Nodes.JsonArray arr:
                for (int i = 0; i < arr.Count; i++)
                {
                    if (arr[i] is not { } item) continue;
                    if (hidden.Here && MayBeSecret(item))
                    {
                        arr[i] = StandIn;
                        changed = true;
                    }
                    else changed |= RedactJson(item, hidden);
                }
                break;
        }
        return changed;

        // A flag such as "require_password": true says nothing secret; a string or a number (a PIN) may
        // be the secret itself.
        static bool MayBeSecret(System.Text.Json.Nodes.JsonNode node) =>
            node is System.Text.Json.Nodes.JsonValue v &&
            v.GetValueKind() is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False or System.Text.Json.JsonValueKind.Null) &&
            !(v.TryGetValue<string>(out var s) && (s.Length == 0 || s == StandIn || IsVariableReference(s)));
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
    internal static string ReplaceUserInfo(string url, Func<string, string, string>? with)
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
        if (colon < 0) return url;
        string password = with?.Invoke("://", url[(colon + 1)..at]) ?? StandIn;
        return string.Concat(url.AsSpan(0, colon + 1), password, url.AsSpan(at));
    }

    /// <summary>A proxy's address safe to show. It has no path, so whatever stands before the last
    /// <c>@</c> is a user and a password, also in one typed without its scheme
    /// (<c>svc:hunter2@proxy.corp:8080</c>), which is where an error message repeats it.</summary>
    public static string RedactProxy(string proxy)
    {
        int schemeEnd = proxy.IndexOf("://", StringComparison.Ordinal);
        int start = schemeEnd < 0 ? 0 : schemeEnd + 3;
        int at = proxy.LastIndexOf('@');
        int colon = at < start ? -1 : proxy.IndexOf(':', start, at - start);
        return colon < 0 ? proxy : string.Concat(proxy.AsSpan(0, colon + 1), StandIn, proxy.AsSpan(at));
    }

    /// <summary>Whether a header's value is a credential. The name always survives — that a request
    /// sends an <c>Authorization</c> header is exactly what a catalogue should record.</summary>
    public static bool IsSecretHeader(string name) => SecretHeaders.IsSecret(name);
}

/// <summary>Which strings and numbers of a JSON text are credentials by the fields they are in.</summary>
/// <param name="Here">Those of the field itself, in a list or not.</param>
/// <param name="Below">Those of the fields of an object in it, unless their name says otherwise.</param>
/// <param name="Place">What the field holds in an OpenAPI document or a JSON schema, where a field that is
/// named like a credential describes one.</param>
internal readonly record struct HiddenValues(bool Here, bool Below, HiddenValues.Spec Place = HiddenValues.Spec.None)
{
    /// <summary>Nothing of a specification; descriptions by a name that says what is described; or such a
    /// description.</summary>
    internal enum Spec : byte { None, ByName, Description }

    private static readonly HashSet<string> Names =
        ["properties", "patternProperties", "schemas", "definitions", "$defs", "parameters", "responses", "requestBodies", "headers", "content", "securitySchemes", "securityDefinitions"];

    private static readonly HashSet<string> Numbers =
        ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"];

    private static readonly HashSet<string> Words =
        ["query", "header", "path", "cookie", "body", "formData", "basic", "bearer", "digest", "form", "simple", "deepObject", "spaceDelimited", "pipeDelimited", "matrix", "label"];

    private static readonly HashSet<string> Others =
    [
        "$ref", "type", "format", "pattern", "title", "description", "summary", "name", "in", "scheme", "style", "bearerFormat", "required", "nullable", "deprecated",
        "readOnly", "writeOnly", "explode", "uniqueItems", "allowEmptyValue", "allowReserved", "additionalProperties", "items", "allOf", "anyOf", "oneOf", "not", "schema",
        "example", "examples", "default", "const", "enum", "flows", "openIdConnectUrl", "xml", "externalDocs", "discriminator", "encoding", "links", "contentEncoding", "contentMediaType", "$comment"
    ];

    /// <summary>The same for a field whose value is known. In a specification, what a credential is made of
    /// stays readable: where its schema is, its length, its pattern. An example of one, a default or a list of
    /// the values it can have is hidden, and so is all that only looks like a specification.</summary>
    public HiddenValues In(string field, System.Text.Json.Nodes.JsonNode value)
    {
        if (Place == Spec.ByName && Describes(value)) return new(false, Below || MarkdownSecrets.IsSecretField(field), Spec.Description);
        var inField = In(field);
        bool described = Place == Spec.Description;
        if (Names.Contains(field) && value is System.Text.Json.Nodes.JsonObject && (described || !Below)) return inField with { Place = Spec.ByName };
        if (!described) return inField;
        bool stays = value switch
        {
            System.Text.Json.Nodes.JsonObject => field is "items" or "not" or "schema" or "additionalProperties" && Describes(value),
            System.Text.Json.Nodes.JsonArray list => field is "allOf" or "anyOf" or "oneOf" ? list.All(Describes) : field == "required",
            _ => Numbers.Contains(field) ? value.GetValueKind() == System.Text.Json.JsonValueKind.Number
                : value.GetValueKind() == System.Text.Json.JsonValueKind.String && value.GetValue<string>() is var text &&
                  (field switch
                  {
                      "$ref" => text.StartsWith("#/", StringComparison.Ordinal) || (!text.Contains('?') && CassetteArchive.RedactUrlOrRelative(text) == text && (text.Contains(".json", StringComparison.Ordinal) || text.Contains(".yaml", StringComparison.Ordinal) || text.Contains(".yml", StringComparison.Ordinal))),
                      "pattern" => true,
                      "in" or "scheme" or "style" => Words.Contains(text),
                      _ => false
                  })
        };
        return stays ? new(false, Below, field == "required" ? Spec.None : Spec.Description) : inField;
    }

    /// <summary>Whether an object has only what describes a value in a specification.</summary>
    private static bool Describes(System.Text.Json.Nodes.JsonNode? node) =>
        node is System.Text.Json.Nodes.JsonObject { Count: > 0 } o &&
        o.All(p => Others.Contains(p.Key) || Numbers.Contains(p.Key) || Names.Contains(p.Key) || p.Key.StartsWith("x-", StringComparison.Ordinal));

    public HiddenValues In(string field)
    {
        bool secret = MarkdownSecrets.IsSecretField(field);
        return new(secret || (Below && !MarkdownSecrets.IsAboutCredentials(field)), secret || Below);
    }
}
