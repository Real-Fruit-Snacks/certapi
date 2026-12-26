using System.Text;

namespace ApiTester.Core;

/// <summary>Imports VS Code REST Client / JetBrains HTTP Client (<c>.http</c> / <c>.rest</c>) files
/// into a <see cref="ParsedCollection"/>. Supports <c>### [name]</c> request separators, file-scoped
/// <c>@var = value</c> definitions, multi-line query continuation lines, headers, and bodies, also ones
/// read from a file (<c>&lt; ./body.json</c>). Scripts, saved responses and per-request directives have
/// no place in a saved request; each is named in <see cref="ParsedCollection.Warnings"/>.</summary>
public static class HttpFileImporter
{
    internal static readonly HashSet<string> HttpMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT", "QUERY",
        "PROPFIND", "PROPPATCH", "MKCOL", "MKCALENDAR", "COPY", "MOVE", "LOCK", "UNLOCK", "ACL", "SEARCH", "REPORT"
    };

    public static bool LooksLikeHttpFile(string? path, string content)
    {
        if (path is not null &&
            (path.EndsWith(".http", StringComparison.OrdinalIgnoreCase) ||
             path.EndsWith(".rest", StringComparison.OrdinalIgnoreCase)))
            return true;
        if (string.IsNullOrWhiteSpace(content)) return false;
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith("//") || line.StartsWith('@')) continue;
            return TryParseRequestLine(line, out _, out _);
        }
        return false;
    }

    /// <param name="readFile">Reads a file a body names, by its path as written; null when it cannot be
    /// read. Without it, every body that names a file is reported as missing.</param>
    public static ParsedCollection Parse(string content, string? collectionName = null, Func<string, byte[]?>? readFile = null)
    {
        var collection = new ParsedCollection { Name = string.IsNullOrWhiteSpace(collectionName) ? "HTTP Requests" : collectionName };
        var fileVars = new Dictionary<string, string>(StringComparer.Ordinal);

        // First pass: collect file-level @var = value definitions (kept as literal substitution
        // when referenced in the same file, leaving unknown {{vars}} intact for environments).
        var lines = content.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
        var blocks = new List<(string? Name, List<string> Lines)>();
        string? currentName = null;
        var currentLines = new List<string>();

        foreach (var line in lines)
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith("###", StringComparison.Ordinal))
            {
                if (currentLines.Count > 0)
                    blocks.Add((currentName, currentLines));
                currentName = trimmed[3..].Trim();
                if (currentName.Length == 0) currentName = null;
                currentLines = new List<string>();
                continue;
            }
            if (currentLines.Count == 0 && IsDefinition(trimmed, out string key, out string value))
            {
                fileVars[key] = value;
                continue;
            }
            currentLines.Add(line);
        }
        if (currentLines.Count > 0)
            blocks.Add((currentName, currentLines));

        // A variable holds for the whole file, so a request can use one that is defined further down.
        var furtherDown = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (_, blockLines) in blocks)
            foreach (var line in blockLines)
            {
                var trimmed = line.Trim();
                if (IsDefinition(trimmed, out string key, out string value)) furtherDown[key] = value;
                else if (TryParseRequestLine(trimmed, out _, out _)) break;
            }

        foreach (var (blockName, blockLines) in blocks)
        {
            if (ParseBlock(blockName, blockLines, fileVars, furtherDown, readFile ?? (static _ => null), collection.Warnings) is { } req)
                collection.Requests.Add(req);
        }

        if (collection.Requests.Count == 0)
            throw new FormatException("No HTTP requests found in the .http file." +
                (collection.Warnings.Count > 0 ? " " + collection.Warnings[0] : ""));

        return collection;
    }

    /// <summary><c>@name = value</c>.</summary>
    private static bool IsDefinition(string line, out string key, out string value)
    {
        int eq = line.StartsWith('@') ? line.IndexOf('=') : -1;
        key = eq > 1 ? line[1..eq].Trim() : "";
        value = eq > 1 ? line[(eq + 1)..].Trim() : "";
        return key.Length > 0;
    }

    private static ParsedRequest? ParseBlock(string? blockName, List<string> lines, Dictionary<string, string> fileVars,
        Dictionary<string, string> furtherDown, Func<string, byte[]?> readFile, List<string> warnings)
    {
        int i = 0;
        string? name = blockName;
        bool followRedirects = true;
        var notes = new List<string>();   // what this block holds and its request does not
        while (i < lines.Count)
        {
            var t = lines[i].Trim();
            if (t.Length == 0) { i++; continue; }
            if (t.StartsWith('#') || t.StartsWith("//"))
            {
                // "# @name x", "// @no-redirect": what the comment says is meant for the client.
                string said = t.TrimStart('#', '/').TrimStart();
                if (said.StartsWith('@'))
                {
                    int end = said.IndexOfAny([' ', '\t', '=']);
                    string directive = end < 0 ? said : said[..end];
                    string rest = end < 0 ? "" : said[end..].TrimStart(' ', '\t', '=').Trim();
                    if (directive.Equals("@name", StringComparison.OrdinalIgnoreCase)) { if (rest.Length > 0) name = rest; }
                    else if (directive.Equals("@no-redirect", StringComparison.OrdinalIgnoreCase)) followRedirects = false;
                    else if (directive.ToLowerInvariant() is "@prompt")
                        notes.Add($"it asks for the value of {{{{{rest.Split(' ')[0]}}}}} each time. Give it with --var, or set a variable of that name");
                    else if (directive.ToLowerInvariant() is "@note" or "@no-cookie-jar" or "@no-log" or "@no-auto-encoding" or "@use-os-credentials"
                             or "@timeout" or "@connection-timeout")
                        notes.Add($"'{said}' was not imported");
                }
                i++;
                continue;
            }
            if (IsDefinition(t, out string key, out string value)) { fileVars[key] = value; i++; continue; }
            if (t.StartsWith("< {%", StringComparison.Ordinal))
            {
                i = AfterScript(lines, i);
                notes.Add("its pre-request script is JavaScript and was not imported");
                continue;
            }
            if (NamedFile(t) is not null || t.StartsWith("import ", StringComparison.Ordinal) || t.StartsWith("run ", StringComparison.Ordinal))
            {
                notes.Add($"'{t}' was not imported");
                i++;
                continue;
            }
            break;
        }
        void Report(string of)
        {
            foreach (string note in notes) warnings.Add($"'{of}': {note}.");
        }
        if (i >= lines.Count)
        {
            Report(name ?? "(no request)");
            return null;
        }

        if (!TryParseRequestLine(lines[i].Trim(), out string method, out string url))
        {
            warnings.Add($"{(name is null ? "" : $"'{name}': ")}'{Shortened(lines[i].Trim())}' is not a request line this import reads, so the block it starts was not imported.");
            return null;
        }
        i++;

        // Multi-line query continuations (lines starting with ? or & right after the request line), and
        // an indented rest of the path.
        var urlSb = new StringBuilder(url);
        while (i < lines.Count)
        {
            var t = lines[i].Trim();
            if (t.StartsWith('?') || t.StartsWith('&') || t.StartsWith('/') && !t.StartsWith("//") && char.IsWhiteSpace(lines[i][0]))
            {
                urlSb.Append(t);
                i++;
                continue;
            }
            break;
        }
        var vars = Resolved(fileVars, furtherDown);
        url = ImportText.Fill(WithoutVersion(urlSb.ToString()), vars);

        if (CurlParser.LooksLikeHost(url)) url = CurlParser.WithScheme(url);
        var (baseUrl, path) = SplitBaseAndPath(url);
        string shown = QueryString.Split(path).Path;
        var req = new ParsedRequest
        {
            Method = method,
            BaseUrl = baseUrl,
            Url = path,
            // Without a query: one can hold a key, and a name is shown everywhere.
            Name = string.IsNullOrWhiteSpace(name) ? $"{method} {(shown.Length > 0 ? shown : "/")}" : name,
            FollowRedirects = followRedirects
        };

        // Headers until the first blank line.
        while (i < lines.Count)
        {
            var raw = lines[i];
            if (string.IsNullOrWhiteSpace(raw)) { i++; break; }
            var t = raw.Trim();
            if (t.StartsWith('#') || t.StartsWith("//")) { i++; continue; }
            if (IsAfterTheRequest(lines, i)) break;
            int colon = raw.IndexOf(':');
            if (colon <= 0) break;
            string hName = raw[..colon].Trim();
            string hVal = ImportText.Fill(raw[(colon + 1)..].Trim(), vars);
            if (hName.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) && !hVal.Contains("{{", StringComparison.Ordinal))
                req.ContentType = hVal;
            else if (hName.Equals("Authorization", StringComparison.OrdinalIgnoreCase) &&
                     hVal.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                req.BearerToken = hVal["Bearer ".Length..].Trim();
            else if (!(hName.Equals("Authorization", StringComparison.OrdinalIgnoreCase) && SetAuth(req, hVal)))
            {
                // A type with a variable in it is filled in when the request is sent, which a header row is.
                if (hName.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) req.ContentType = "(none)";
                if (hName.Equals("X-Request-Type", StringComparison.OrdinalIgnoreCase) && hVal.Equals("GraphQL", StringComparison.OrdinalIgnoreCase))
                    notes.Add("its body is GraphQL as text, which is sent as it stands. Write it as JSON: {\"query\": \"…\"}");
                req.Headers.Add(new(hName, hVal));
            }
            i++;
        }

        // A path goes to the server that the Host header names, over http unless the port is one of https.
        if (req.BaseUrl is null && req.Url.StartsWith('/'))
        {
            string host = req.Headers.LastOrDefault(h => h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)).Value ?? "";
            if (host.Length > 0)
                req.BaseUrl = (host.EndsWith(":443", StringComparison.Ordinal) || host.EndsWith(":8443", StringComparison.Ordinal) ? "https://" : "http://") + host;
            else notes.Add("it names no server, neither in its address nor in a Host header, so it cannot be sent as it is");
        }

        // The body goes up to what belongs to the response.
        int bodyEnd = i;
        while (bodyEnd < lines.Count && !IsAfterTheRequest(lines, bodyEnd)) bodyEnd++;
        for (int after = bodyEnd; after < lines.Count; after++)
        {
            string t = lines[after].Trim();
            if (t.StartsWith("> {%", StringComparison.Ordinal))
            {
                after = AfterScript(lines, after) - 1;
                notes.Add("its response handler is JavaScript and was not imported");
            }
            else if (t.StartsWith("<>", StringComparison.Ordinal)) { if (!notes.Contains(SavedResponse)) notes.Add(SavedResponse); }
            else if (t.Length > 0 && !t.StartsWith('#') && !t.StartsWith("//")) notes.Add($"'{Shortened(t)}', after the request, was not imported");
        }
        // Trim trailing blank lines only.
        while (bodyEnd > i && string.IsNullOrWhiteSpace(lines[bodyEnd - 1])) bodyEnd--;
        if (bodyEnd > i) req.Body = ReadBody(req, lines.GetRange(i, bodyEnd - i), vars, readFile, notes);

        Report(req.Name);
        ImportText.WarnOfMadeUpValues(req.Name, req.Headers.Select(h => h.Value)
            .Concat([req.BaseUrl, req.Url, req.Body, req.BearerToken, req.BasicUser, req.BasicPassword]), warnings);
        return req;
    }

    private const string SavedResponse = "the saved responses it names were not imported";

    /// <summary>The body's text, with each <c>&lt; path</c> line replaced by the file it names.</summary>
    private static string? ReadBody(ParsedRequest req, List<string> lines, Dictionary<string, string> vars, Func<string, byte[]?> readFile, List<string> notes)
    {
        string type = req.ContentType is { } named && named != "(none)" ? named
            : req.Headers.LastOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value ?? "";
        bool multipart = type.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase);
        bool form = type.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);
        var body = new StringBuilder();
        bool any = false;
        foreach (string line in lines)
        {
            string text;
            if (NamedFile(line.Trim()) is { } file)
            {
                string path = ImportText.Fill(file.Path, vars);
                string? read = null;
                string? problem = null;
                if (readFile(path) is not { } bytes)
                {
                    // Text that only looks like it, "< 5 items", stays what it is.
                    if (lines.Count > 1 && !Path.HasExtension(path)) read = ImportText.Fill(line, vars);
                    else problem = "could not be read, or is outside the folder of the .http file";
                }
                else
                {
                    try { read = (file.Latin1 ? Encoding.Latin1 : new UTF8Encoding(false, throwOnInvalidBytes: true)).GetString(bytes); }
                    catch (DecoderFallbackException) { problem = "is not text, and a saved request keeps its body as text"; }
                    if (read is not null && file.Fill) read = ImportText.Fill(read, vars);
                }
                if (problem is not null)
                {
                    notes.Add($"the file '{path}' is not in its body: it {problem}");
                    if (!multipart) continue;
                }
                text = read ?? "";
            }
            else text = ImportText.Fill(line, vars);
            // The lines of a multipart body end in CR LF by its own format; a form's fields go on one line.
            if (any && !(form && text.StartsWith('&'))) body.Append(multipart ? "\r\n" : "\n");
            body.Append(text);
            any = true;
        }
        return any ? body.ToString() : null;
    }

    private sealed class BodyFile(string path, bool fill, bool latin1)
    {
        public string Path => path;
        public bool Fill => fill;
        public bool Latin1 => latin1;
    }

    /// <summary><c>&lt; path</c>, <c>&lt;@ path</c> (variables in the file are filled in) or
    /// <c>&lt;@latin1 path</c>; null for any other line.</summary>
    private static BodyFile? NamedFile(string line)
    {
        if (line.Length < 3 || line[0] != '<') return null;
        int space = line.IndexOfAny([' ', '\t']);
        if (space < 0 || space > 1 && line[1] != '@') return null;
        string path = line[space..].Trim();
        if (path.Length == 0 || path.StartsWith("{%", StringComparison.Ordinal)) return null;
        string encoding = space > 1 ? line[2..space].ToLowerInvariant() : "";
        return new BodyFile(path, space > 1, encoding is "latin1" or "binary" or "iso-8859-1" or "iso88591");
    }

    /// <summary>Whether a line belongs to the response: a handler script (<c>&gt; {% … %}</c>,
    /// <c>&gt; handler.js</c>), a file the response is written to (<c>&gt;&gt; out.json</c>) or an earlier
    /// response (<c>&lt;&gt; 2024.json</c>). Everything but the script block can also be text, a quote in
    /// Markdown for one, so those count only when nothing else follows.</summary>
    private static bool IsAfterTheRequest(List<string> lines, int at)
    {
        string line = lines[at].Trim();
        if (line.StartsWith("> {%", StringComparison.Ordinal)) return true;
        if (!NamesAFile(line)) return false;
        for (int i = at + 1; i < lines.Count; i++)
        {
            string t = lines[i].Trim();
            if (t.StartsWith("> {%", StringComparison.Ordinal)) return true;
            if (t.Length > 0 && !NamesAFile(t)) return false;
        }
        return true;

        static bool NamesAFile(string t)
        {
            string? path = t.StartsWith("<> ", StringComparison.Ordinal) || t.StartsWith(">> ", StringComparison.Ordinal) ? t[3..]
                : t.StartsWith(">>! ", StringComparison.Ordinal) ? t[4..] : null;
            if (path is not null) return Path.HasExtension(path.Trim());
            return t.StartsWith("> ", StringComparison.Ordinal) && (t.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ||
                t.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase) || t.EndsWith(".ts", StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>The line after the <c>{% … %}</c> block that starts at <paramref name="at"/>.</summary>
    private static int AfterScript(List<string> lines, int at)
    {
        while (at < lines.Count && !lines[at].Contains("%}", StringComparison.Ordinal)) at++;
        return at + 1;
    }

    /// <summary><c>Basic user password</c>, <c>Basic user:password</c>, the same with <c>Digest</c>, and
    /// <c>AWS key secret</c>: the clients these files are for make the header out of the parts. False when
    /// the value is a finished header.</summary>
    private static bool SetAuth(ParsedRequest req, string value)
    {
        var words = SplitOutsideTokens(value, char.IsWhiteSpace);
        if (words.Count < 2 || words[1].Contains("=\"", StringComparison.Ordinal)) return false;
        string scheme = words[0].ToLowerInvariant();
        if (scheme is "basic" or "digest")
        {
            if (words.Count == 2) words = [words[0], .. SplitOutsideTokens(words[1], static c => c == ':', most: 2)];
            if (words.Count < 3) return false;
            (req.BasicUser, req.BasicPassword) = (words[1], string.Join(" ", words.Skip(2)));
            if (scheme == "digest") req.AuthType = "Digest";
            return true;
        }
        if (scheme != "aws" || words.Count < 3) return false;
        string? Named(string name) => words.Skip(3).FirstOrDefault(w => w.StartsWith(name, StringComparison.OrdinalIgnoreCase))?[name.Length..];
        (req.AuthType, req.BasicUser, req.BasicPassword) = ("AwsSigV4", words[1], words[2]);
        string region = Named("region:") ?? "", service = Named("service:") ?? "";
        req.AuthScope = region.Length == 0 && service.Length == 0 ? null : region + "/" + service;
        if (Named("token:") is { Length: > 0 } token) req.Headers.Add(new("X-Amz-Security-Token", token));
        return true;
    }

    /// <summary>The non-empty pieces between separators, of which one inside <c>{{…}}</c> is none.</summary>
    private static List<string> SplitOutsideTokens(string text, Func<char, bool> separates, int most = int.MaxValue)
    {
        var pieces = new List<string>();
        int start = 0, depth = 0;
        for (int i = 0; i < text.Length && pieces.Count < most - 1; i++)
        {
            if (text[i] == '{') depth++;
            else if (text[i] == '}') depth = Math.Max(0, depth - 1);
            else if (depth == 0 && separates(text[i]))
            {
                if (i > start) pieces.Add(text[start..i]);
                start = i + 1;
            }
        }
        if (start < text.Length) pieces.Add(text[start..]);
        return pieces;
    }

    private static string Shortened(string line) => line.Length <= 80 ? line : line[..77] + "...";

    private static bool TryParseRequestLine(string line, out string method, out string url)
    {
        method = "GET";
        url = "";
        // An address that starts with a variable is a GET too.
        if (line.StartsWith("{{", StringComparison.Ordinal) && line.Contains("}}", StringComparison.Ordinal))
        {
            url = WithoutVersion(line);
            return true;
        }
        int sp = line.IndexOf(' ');
        if (sp <= 0)
        {
            // Bare URL line (shorthand GET in VS Code REST Client).
            if (line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                url = line;
                return true;
            }
            return false;
        }

        string first = line[..sp];
        if (!HttpMethods.Contains(first)) return false;
        method = first.ToUpperInvariant();
        string rest = WithoutVersion(line[(sp + 1)..].Trim());
        if (rest.Length == 0) return false;
        url = rest;
        return true;
    }

    /// <summary>Strips an optional trailing "HTTP/1.1" / "HTTP/2" version token.</summary>
    private static string WithoutVersion(string address)
    {
        int lastSp = address.LastIndexOf(' ');
        return lastSp > 0 && address[(lastSp + 1)..].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)
            ? address[..lastSp].TrimEnd() : address;
    }

    /// <summary>The file's variables, those a value refers to filled in. A name defined only further down
    /// the file counts as well.</summary>
    private static Dictionary<string, string> Resolved(Dictionary<string, string> soFar, Dictionary<string, string> furtherDown)
    {
        var all = new Dictionary<string, string>(furtherDown, StringComparer.Ordinal);
        foreach (var (key, value) in soFar) all[key] = value;
        var variables = all.Select(v => new Variable { Key = v.Key, Value = v.Value }).ToList();
        ImportText.Expand(variables);
        foreach (var v in variables) all[v.Key] = v.Value;
        return all;
    }

    private static (string? BaseUrl, string Path) SplitBaseAndPath(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme is "http" or "https"))
        {
            // Cut where the text says the path starts: a Uri leaves out a port that is its scheme's own.
            int start = url.IndexOf("://", StringComparison.Ordinal) + 3;
            int end = start < 3 ? -1 : url.IndexOfAny(['/', '?', '#'], start);
            string path = end < 0 ? "/" : url[end..];
            return (uri.GetLeftPart(UriPartial.Authority), path);
        }
        return (null, url);
    }
}
