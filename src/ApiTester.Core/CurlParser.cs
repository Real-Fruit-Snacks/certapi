using System.Globalization;
using System.Text;

namespace ApiTester.Core;

/// <summary>Parses a <c>curl</c> command line into a <see cref="ParsedRequest"/>: method, URL,
/// headers, body (<c>-d</c> and friends, <c>--json</c>, <c>-F</c>, <c>-G</c>), user, insecure. Quoting
/// follows bash (what "Copy as cURL (bash)" writes, <c>$'…'</c> included); a command copied as
/// "Copy as cURL (cmd)" — <c>^</c>-escaped for Windows' cmd.exe — is read with cmd's rules. Options
/// that take a value this importer does not use (<c>--cert</c>, <c>-o</c>, <c>-m</c>, …) have that
/// value skipped, so it is never mistaken for the URL. One that would change what the server receives
/// is named in <see cref="ParsedRequest.Warnings"/>, and so is what a shell would do around the command:
/// a pipe, a redirection, a second command.</summary>
public static class CurlParser
{
    /// <summary>The long name of a short option; null for one that says nothing about the request.</summary>
    private static string? LongName(char option) => option switch
    {
        'X' => "--request", 'H' => "--header", 'A' => "--user-agent", 'e' => "--referer", 'b' => "--cookie",
        'd' => "--data", 'u' => "--user", 'F' => "--form", 'E' => "--cert", 'K' => "--config", 'r' => "--range",
        'T' => "--upload-file", 'x' => "--proxy", 'U' => "--proxy-user", 'z' => "--time-cond", 'C' => "--continue-at",
        'k' => "--insecure", 'I' => "--head", 'G' => "--get", 'n' => "--netrc", '0' => "--http1.0", ':' => "--next",
        _ => null
    };

    // Short options that take a value; every other short option is a flag.
    private const string ShortWithValue = "XHAebduFmoEKrTwxUYyzcQCtDP";

    // Long options that take a value this parser does not use, so it is skipped.
    private static readonly HashSet<string> LongWithValue = new(StringComparer.Ordinal)
    {
        "--cert", "--key", "--cacert", "--capath", "--cert-type", "--key-type", "--pass", "--ciphers",
        "--tls13-ciphers", "--curves", "--crlfile", "--pinnedpubkey", "--tls-max", "--engine",
        "--proxy-cert", "--proxy-key", "--proxy-cacert", "--proxy-capath", "--proxy-pass", "--proxy-cert-type",
        "--proxy-key-type", "--proxy-ciphers", "--proxy-pinnedpubkey", "--proxy-crlfile", "--proxy-header",
        "--output", "--output-dir", "--max-time", "--connect-timeout", "--write-out", "--config",
        "--retry", "--retry-delay", "--retry-max-time", "--proxy", "--proxy-user", "--preproxy", "--noproxy",
        "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "--resolve", "--connect-to", "--interface",
        "--dns-servers", "--dns-interface", "--unix-socket", "--abstract-unix-socket", "--cookie-jar",
        "--time-cond", "--limit-rate", "--max-redirs", "--max-filesize",
        "--speed-limit", "--speed-time", "--keepalive-time", "--expect100-timeout", "--happy-eyeballs-timeout-ms",
        "--local-port", "--trace", "--trace-ascii", "--stderr", "--dump-header", "--etag-save", "--etag-compare",
        "--quote", "--telnet-option", "--hostpubmd5", "--hostpubsha256", "--pubkey", "--krb", "--delegation",
        "--service-name", "--sasl-authzid", "--login-options", "--mail-from", "--mail-rcpt", "--mail-auth",
        "--ftp-port", "--ftp-account", "--ftp-method", "--ftp-ssl-ccc-mode", "--ftp-alternative-to-user",
        "--rate", "--parallel-max", "--variable", "--ech",
        "--ip-tos", "--vlan-priority", "--proto", "--proto-redir", "--proto-default",
        "--random-file", "--egd-file", "--netrc-file", "--create-file-mode", "--alt-svc", "--hsts",
        "--doh-url", "--json-file", "--request-target", "--proxy-service-name", "--proxy-tls13-ciphers",
        "--socks5-gssapi-service", "--tlsuser", "--tlspassword", "--tlsauthtype", "--proxy-tlsuser",
        "--proxy-tlspassword", "--proxy-tlsauthtype", "--continue-at", "--haproxy-clientip",
    };

    /// <summary>What an option adds to the exchange that the saved request goes without, or null for one
    /// that changes nothing the server sees (<c>-s</c>, <c>-o</c>, <c>--max-time</c>).</summary>
    private static string? LeftOut(string option) => option switch
    {
        "--cert" or "--key" or "--pass" => "the client certificate is not saved with the request. Give it when you run the request: certapi run --cert or --cert-file",
        "--cacert" or "--capath" or "--pinnedpubkey" or "--crlfile" => "how the server's certificate is checked is not saved with the request",
        "--config" => "the options in that file are not read",
        "--netrc" or "--netrc-file" or "--netrc-optional" => "the user and password in a .netrc file are not read",
        "--time-cond" or "--etag-compare" => "the header that asks for changes only is not added",
        "--continue-at" => "the Range header that resumes a download is not added",
        "--request-target" => "the request is sent for the address's own path",
        "--variable" => "curl's variables are not expanded",
        "--anyauth" => "the user and password are saved as Basic auth, whatever the server would choose",
        "--resolve" or "--connect-to" or "--interface" or "--local-port" or "--unix-socket" or "--abstract-unix-socket" or
            "--dns-servers" or "--dns-interface" or "--doh-url" or "--haproxy-protocol" or "--haproxy-clientip" =>
            "how the server is reached is not saved with the request",
        "--http1.0" or "--http1.1" or "--http2" or "--http2-prior-knowledge" or "--http3" or "--http3-only" =>
            "the HTTP version is not saved with the request",
        "--path-as-is" => "/../ and /./ in the address are resolved before it is sent",
        _ when option.StartsWith("--proxy", StringComparison.Ordinal) || option.StartsWith("--socks", StringComparison.Ordinal) ||
               option is "--preproxy" or "--noproxy" => "the proxy is not saved with the request",
        _ when option.StartsWith("--expand-", StringComparison.Ordinal) => "curl's variables are not expanded",
        _ => null
    };

    /// <param name="readFile">Reads a file the command names (<c>-d @file</c>, <c>-T file</c>), or gives null
    /// when it cannot be read. A file with the body in it is part of the request, so without its contents
    /// there is nothing to import.</param>
    /// <exception cref="FormatException">The command cannot be read as the request curl makes.</exception>
    public static ParsedRequest Parse(string curl, Func<string, byte[]?>? readFile = null)
    {
        var req = new ParsedRequest();
        var tokens = Tokenize(curl ?? "", out var leftOutByShell, out bool broken);
        int i = 0;
        bool named = tokens.Count > 0 && IsCurlProgram(tokens[0]);
        if (named) i = 1;
        foreach (string part in leftOutByShell) req.Warnings.Add($"{part} is left out: only the curl command itself is imported.");
        if (broken) req.Warnings.Add(BrokenCharacter);

        string? explicitMethod = null, user = null, scheme = null, upload = null, cookie = null;
        bool head = false, get = false, hasBody = false, json = false, noContentType = false, noAccept = false, next = false;
        var data = new List<string>();
        var urlQueries = new List<string>();
        var leftOut = new HashSet<string>();
        bool endOfOptions = false;

        string ReadText(string option, string path, bool dropLineBreaks = false)
        {
            byte[] bytes = ReadBytes(option, path);
            if (dropLineBreaks) bytes = Array.FindAll(bytes, b => b is not ((byte)'\r' or (byte)'\n' or 0));
            // Text that would not come back as the same bytes is not something a saved request can hold.
            try
            {
                if (Array.IndexOf(bytes, (byte)0) < 0)
                    return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
            }
            catch (DecoderFallbackException) { }
            throw new FormatException($"{option}{path}: the file is not UTF-8 text, and a saved request keeps its body as text. certapi curl sends such a command as it is.");
        }

        byte[] ReadBytes(string option, string path) =>
            path == "-" ? throw new FormatException($"{option}- reads standard input, which an import does not have. Write the body to a file.")
            : readFile?.Invoke(path)
              ?? throw new FormatException($"{option}{path}: the file could not be read, and the request's body is in it. Run the import where the file is.");

        // curl's -d @file and the like; a caller that reads no files keeps the value as it is written.
        string Data(string option, string value, bool dropLineBreaks = false) =>
            readFile is not null && value.Length > 1 && value[0] == '@' ? ReadText(option + " @", value[1..], dropLineBreaks) : value;

        void Header(string raw)
        {
            int colon = raw.IndexOf(':');
            string name = (colon < 0 ? raw.TrimEnd().TrimEnd(';') : raw[..colon]).Trim(), value = colon < 0 ? "" : raw[(colon + 1)..].Trim();
            if (name.Length == 0) return;
            if (colon > 0 && value.Length == 0)
            {
                // "Name:" takes out a header curl sends by itself; "Name;" is how an empty one is written.
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) noContentType = true;
                if (name.Equals("Accept", StringComparison.OrdinalIgnoreCase)) noAccept = true;
                return;
            }
            req.Headers.Add(new(name, value));
        }

        void SetOne(string name, string value)
        {
            req.Headers.RemoveAll(h => h.Key == name);
            if (value.Length > 0) req.Headers.Add(new(name, value));
        }

        // One option by its long name; "value" reads the token after it, once, for an option that has one.
        void Option(string opt, Func<string> value)
        {
            switch (opt)
            {
                case "--request": explicitMethod = value().ToUpperInvariant(); break;
                case "--header":
                {
                    string header = value();
                    if (readFile is null || header.Length < 2 || header[0] != '@') { Header(header); break; }
                    foreach (string line in ReadText("-H @", header[1..]).Split('\n')) Header(line.TrimEnd('\r'));
                    break;
                }
                case "--user-agent": SetOne("User-Agent", value()); break;
                case "--referer": SetOne("Referer", value()); break;
                case "--cookie":
                {
                    string cookies = value();
                    if (cookies.Contains('=')) cookie = cookie is null ? cookies : cookie + "; " + cookies;
                    else if (cookies.Length > 0) req.Warnings.Add($"-b {cookies} names a cookie file: its cookies are not saved with the request. certapi curl sends them.");
                    break;
                }
                case "--data": case "--data-ascii": data.Add(Data("-d", value(), dropLineBreaks: true)); hasBody = true; break;
                case "--data-binary": data.Add(Data(opt, value())); hasBody = true; break;
                case "--data-raw": data.Add(value()); hasBody = true; break;
                case "--data-urlencode": data.Add(UrlEncodeData(opt, value(), readFile is null ? null : ReadBytes)); hasBody = true; break;
                case "--json": data.Add(Data(opt, value())); hasBody = true; json = true; break;
                case "--url-query":
                {
                    string query = value();
                    urlQueries.Add(query.StartsWith('+') ? query[1..] : UrlEncodeData(opt, query, readFile is null ? null : ReadBytes));
                    break;
                }
                case "--upload-file": upload = value(); break;
                case "--form": case "--form-string":
                {
                    var form = CurlForm.Parse(value(), literal: opt == "--form-string");
                    req.FormParts.Add(new ParsedFormPart(form.Name, form.Value, form.IsFile, form.ContentType, form.FileName));
                    if (form.Skipped is { } skipped)
                        req.Warnings.Add($"-F {form.Name}: '{skipped}' after the ; is left out, as curl does. Quote the value to keep it.");
                    break;
                }
                case "--range":
                {
                    string range = value();
                    req.Headers.Add(new("Range", range.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase) ? range : "bytes=" + range));
                    break;
                }
                case "--user": user = value(); break;
                case "--digest": scheme = "Digest"; break;
                case "--ntlm": case "--negotiate": scheme = "Windows"; break;
                case "--basic": scheme = null; break;
                case "--aws-sigv4": scheme = "AwsSigV4"; req.AuthScope = value(); break;
                case "--oauth2-bearer": req.BearerToken = value(); break;
                case "--url": Address(value()); break;
                case "--insecure": req.InsecureSkipVerify = true; break;
                case "--head": head = true; break;
                case "--get": get = true; break;
                case "--next": next = true; break;
                default:
                    if (LongWithValue.Contains(opt) || opt.StartsWith("--expand-", StringComparison.Ordinal)) value();
                    // other long flags (--compressed, --location, --silent, …) carry no value
                    if (LeftOut(opt) is { } reason && leftOut.Add(reason)) req.Warnings.Add($"{opt} is left out: {reason}.");
                    break;
            }
        }

        void Address(string url)
        {
            if (req.Url.Length > 0) req.Warnings.Add($"{MarkdownSecrets.RedactUrl(req.Url)} is left out: the command names several addresses, and one request is imported, for {MarkdownSecrets.RedactUrl(url)}.");
            req.Url = url;
        }

        for (; i < tokens.Count && !next; i++)
        {
            var token = tokens[i];
            string NextToken() => ++i < tokens.Count ? tokens[i] : "";

            if (token == "-") continue; // stdin: nothing to import
            if (endOfOptions || token.Length < 2 || token[0] != '-')
            {
                if (token.Length > 0) Address(token); // a bare argument is the URL
                continue;
            }
            if (token == "--") { endOfOptions = true; continue; }

            if (token.StartsWith("--", StringComparison.Ordinal))
            {
                int eq = token.IndexOf('=');
                if (eq > 2) Option(token[..eq], () => token[(eq + 1)..]);
                else Option(token, NextToken);
                continue;
            }

            // A cluster of short options: -sSL, -kv, -XPUT, -HAccept:x, -uuser:pw.
            for (int k = 1; k < token.Length; k++)
            {
                char o = token[k];
                bool valued = ShortWithValue.IndexOf(o) >= 0;
                string rest = token[(k + 1)..];
                if (LongName(o) is { } name) Option(name, rest.Length > 0 ? () => rest : NextToken);
                else if (valued && rest.Length == 0) NextToken();
                if (valued) break; // the rest of the cluster was the value
            }
        }
        if (next && i < tokens.Count)
            req.Warnings.Add("--next is left out with everything after it: one request is imported, the first of the command.");

        string url = req.Url;
        if (named ? !LooksLikePath(url) : LooksLikeHost(url)) url = WithScheme(url);
        if (TakeUserInfo(ref url) is { } inAddress && !req.Headers.Any(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)))
            user ??= inAddress;
        if (get && data.Count > 0)
        {
            // -G: the data goes on the query string, and the request is a GET.
            url = WithQuery(url, string.Join("&", data));
            hasBody = false;
        }
        else if (data.Count > 0)
        {
            req.Body = string.Join(json ? "" : "&", data);
        }
        foreach (string query in urlQueries) url = WithQuery(url, query);
        if (upload is not null && !hasBody)
        {
            req.Body = readFile is null ? null : ReadText("-T ", upload);
            url = WithFileName(url, upload);
            noContentType |= !req.Headers.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
        }
        req.Url = url;
        if (cookie is not null) req.Headers.Add(new("Cookie", cookie));

        bool hasForm = req.FormParts.Count > 0;
        req.Method = explicitMethod ?? (head ? "HEAD" : get ? "GET" : hasBody || hasForm ? "POST" : upload is not null ? "PUT" : "GET");
        SetAuth(req, scheme, user);
        ExtractContentTypeAndAuth(req);
        if (json && !noAccept && !req.Headers.Any(h => h.Key.Equals("Accept", StringComparison.OrdinalIgnoreCase)))
            req.Headers.Add(new("Accept", "application/json"));
        if (noContentType && req.ContentType is null)
            req.ContentType = "(none)"; // what the command says, or curl's own way with -T
        else if (json)
            req.ContentType ??= "application/json";
        else if (hasBody && !get && req.ContentType is null)
            req.ContentType = "application/x-www-form-urlencoded"; // what curl sends for -d
        return req;
    }

    /// <summary>The address as curl reads one without a scheme: over http. One that starts with a
    /// variable is left alone, because the variable may hold the scheme.</summary>
    internal static string WithScheme(string url)
    {
        // A "://" further on is part of an address in the query: localhost/login?to=https://...
        int scheme = url.IndexOf("://", StringComparison.Ordinal);
        bool has = scheme > 0 && url.IndexOfAny(['/', '?', '#']) == scheme + 1;
        return url.Length == 0 || has || url.StartsWith("{{", StringComparison.Ordinal) ? url : "http://" + url;
    }

    /// <summary>Takes the user and password out of an address (<c>https://user:pw@host/</c>) and returns
    /// them as curl uses them, percent-decoded, in the form of <c>-u</c>; null when there are none.</summary>
    internal static string? TakeUserInfo(ref string url)
    {
        int start = url.IndexOf("://", StringComparison.Ordinal);
        if (start < 0) return null;
        start += "://".Length;
        int end = url.IndexOfAny(['/', '?', '#'], start);
        if (end < 0) end = url.Length;
        int at = end > start ? url.LastIndexOf('@', end - 1, end - start) : -1;
        if (at < 0) return null;
        string info = VariableResolver.EscapeOutsideTokens(url[start..at], Uri.UnescapeDataString);
        url = url[..start] + url[(at + 1)..];
        return info.Length == 0 ? null : info.Contains(':') ? info : info + ":";
    }

    /// <summary>The address an upload of <paramref name="path"/> goes to: curl adds the file's name to one
    /// that ends in a folder, unless it has a query.</summary>
    internal static string WithFileName(string url, string path)
    {
        int hash = url.IndexOf('#');
        string fragment = hash < 0 ? "" : url[hash..], address = hash < 0 ? url : url[..hash];
        int start = address.IndexOf("://", StringComparison.Ordinal);
        start = start < 0 ? 0 : start + "://".Length;
        if (address.Contains('?') || (address.IndexOf('/', start) >= 0 && !address.EndsWith('/'))) return url;
        string name = path[(path.LastIndexOfAny(['/', '\\']) + 1)..];
        return address + (address.EndsWith('/') ? "" : "/") + Uri.EscapeDataString(name) + fragment;
    }

    /// <summary>The address with an already encoded query behind the one it has.</summary>
    internal static string WithQuery(string url, string query)
    {
        if (query.Length == 0) return url;
        int hash = url.IndexOf('#');
        string fragment = hash < 0 ? "" : url[hash..], address = hash < 0 ? url : url[..hash];
        return address + (!address.Contains('?') ? "?" : address.EndsWith('?') || address.EndsWith('&') ? "" : "&") + query + fragment;
    }

    private static void SetAuth(ParsedRequest req, string? scheme, string? user)
    {
        string? scope = req.AuthScope;
        req.AuthScope = null;
        if (scheme == "AwsSigV4")
        {
            // aws:amz[:region[:service]]. Another provider's signature is one certapi does not make, and the
            // key must not go out as Basic auth in its place.
            var parts = (scope ?? "").Split(':');
            if (!parts[0].Equals("aws", StringComparison.OrdinalIgnoreCase) || (parts.Length > 1 && !parts[1].Equals("amz", StringComparison.OrdinalIgnoreCase)))
            {
                req.Warnings.Add($"--aws-sigv4 {scope} is left out, and so is its key: certapi signs for aws:amz only.");
                return;
            }
            req.AuthScope = (parts.Length > 2 ? parts[2] : "") + "/" + (parts.Length > 3 ? parts[3] : "");
        }
        if (user is null && scheme != "Windows")
        {
            if (scheme is not null) req.Warnings.Add($"The command has no user and password (-u) for {(scheme == "Digest" ? "--digest" : "--aws-sigv4")}: add them to the saved request.");
            if (scheme is null or "Digest") return;
        }
        req.AuthType = scheme;
        int c = user?.IndexOf(':') ?? -1;
        if (c >= 0) { req.BasicUser = user![..c]; req.BasicPassword = user[(c + 1)..]; }
        else if (user is not null)
        {
            req.BasicUser = user;
            req.Warnings.Add($"-u {user} has no password, which curl would ask for: add it to the saved request.");
        }
    }

    /// <summary>Whether <paramref name="parsed"/>, read from <paramref name="curl"/>, is a request at all.
    /// The word "curl" may be left out, and any text then parses with its last word as the address, so
    /// without it the address has to look like one.</summary>
    public static bool IsRequest(string curl, ParsedRequest parsed)
    {
        string url = parsed.Url.Trim();
        if (url.Length == 0) return false;
        if (Tokenize(curl) is [var first, ..] && IsCurlProgram(first)) return true;
        return !LooksLikePath(url) &&
               (url.Contains("://", StringComparison.Ordinal) || url.StartsWith("{{", StringComparison.Ordinal) || LooksLikeHost(url));
    }

    /// <summary>The path of a file, which the other importers take: C:\curl.txt, .\curl.txt, /tmp/curl.txt.</summary>
    private static bool LooksLikePath(string url) =>
        url.Length > 0 && (url[0] is '.' or '/' or '\\' || (url.Length > 2 && char.IsAsciiLetter(url[0]) && url[1] == ':' && url[2] is '/' or '\\'));

    /// <summary>An address without a scheme: api.example.com/x, localhost:8080.</summary>
    internal static bool LooksLikeHost(string url)
    {
        string host = url.Split('/', '?', '#')[0];
        return !LooksLikePath(url) && (host.Contains('.') || host.Contains(':') || host.Equals("localhost", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsCurlProgram(string t)
    {
        string name = t.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        return name.Equals("curl", StringComparison.OrdinalIgnoreCase) || name.Equals("curl.exe", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>curl's <c>--data-urlencode</c> forms: <c>content</c>, <c>=content</c>,
    /// <c>name=content</c> (content encoded); <c>@file</c> / <c>name@file</c> with the file's bytes encoded,
    /// or kept as written when the caller reads no files.</summary>
    private static string UrlEncodeData(string option, string v, Func<string, string, byte[]>? readFile)
    {
        int eq = v.IndexOf('=');
        int at = v.IndexOf('@');
        if (at >= 0 && (eq < 0 || at < eq))
            return readFile is null ? v : v[..at] + (at == 0 ? "" : "=") + EscapeBytes(readFile(option + " @", v[(at + 1)..]));
        if (eq < 0) return VariableResolver.EscapeWithVariables(v);
        return v[..eq] + (eq == 0 ? "" : "=") + VariableResolver.EscapeWithVariables(v[(eq + 1)..]);
    }

    /// <summary>Percent-encodes bytes that need not be text.</summary>
    internal static string EscapeBytes(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length + 16);
        foreach (byte b in bytes)
        {
            if (char.IsAsciiLetterOrDigit((char)b) || b is (byte)'-' or (byte)'.' or (byte)'_' or (byte)'~') sb.Append((char)b);
            else sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    private static void ExtractContentTypeAndAuth(ParsedRequest req)
    {
        for (int i = req.Headers.Count - 1; i >= 0; i--)
        {
            var (name, value) = (req.Headers[i].Key, req.Headers[i].Value);
            if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                req.ContentType ??= value; // the last -H wins, as in curl
                req.Headers.RemoveAt(i);
            }
            else if (name.Equals("Authorization", StringComparison.OrdinalIgnoreCase) &&
                     value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                req.BearerToken ??= value["Bearer ".Length..].Trim();
                req.Headers.RemoveAt(i);
            }
        }
    }

    /// <summary>Split a command line into arguments: bash rules, or cmd.exe's when the text is a
    /// "Copy as cURL (cmd)" command (its quotes are written <c>^"</c>).</summary>
    public static List<string> Tokenize(string input) => Tokenize(input, out _);

    /// <param name="leftOut">What the text holds besides the arguments of one command, each in the words of
    /// a message: a redirection, or what comes after a pipe or at the start of the next command. None of it
    /// is among the arguments.</param>
    public static List<string> Tokenize(string input, out List<string> leftOut) => Tokenize(input, out leftOut, out _);

    /// <param name="input">The command line.</param>
    /// <param name="leftOut">As above.</param>
    /// <param name="broken">Whether an escape in a <c>$'…'</c> string names half a character or none, so that
    /// U+FFFD stands in its place: see <see cref="BrokenCharacter"/>.</param>
    public static List<string> Tokenize(string input, out List<string> leftOut, out bool broken)
    {
        leftOut = new List<string>();
        broken = false;
        if (LooksLikeCmd(input)) return TokenizeCmd(input, leftOut);
        var tokens = TokenizeBash(input, leftOut, ref broken);
        for (int t = 0; broken && t < tokens.Count; t++) tokens[t] = WholeCharacters(tokens[t]);
        return tokens;
    }

    /// <summary>The warning for a command whose <c>$'…'</c> strings hold such an escape.</summary>
    public const string BrokenCharacter = "An escape in a $'…' string is not a whole character; U+FFFD is sent in its place.";

    /// <summary>The text with U+FFFD for each half of a surrogate pair that stands alone.</summary>
    private static string WholeCharacters(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes()) sb.Append(rune.ToString());
        return sb.ToString();
    }

    private static bool IsShellOperator(char c) => c is '|' or '&' or ';' or '<' or '>' or '#';

    /// <summary>Reads the shell's own part of the text, when it starts at <paramref name="i"/>: false when it
    /// does not. A redirection is stepped over, with the file it names, and <paramref name="i"/> is left on
    /// its last character. Anything else ends the command, and <paramref name="i"/> goes to the end.
    /// An &amp; or a ; inside a word belongs to it: an address with a query is often typed without quotes.</summary>
    private static bool ReadShellPart(string s, ref int i, string word, List<string> leftOut)
    {
        char c = s[i], next = i + 1 < s.Length ? s[i + 1] : ' ', third = i + 2 < s.Length ? s[i + 2] : ' ';
        if (word.LastIndexOf("{{", StringComparison.Ordinal) > word.LastIndexOf("}}", StringComparison.Ordinal))
            return false;
        bool atStart = word.Length == 0;
        if ((c is '<' or '>' && (atStart || word.All(char.IsAsciiDigit) || (c == '>' && !word.Contains('<')))) || (c == '&' && atStart && next == '>'))
        {
            int start = i;
            while (i < s.Length && s[i] is '<' or '>' or '&' or '|') i++;
            while (i < s.Length && s[i] is ' ' or '\t') i++;
            for (char quote = '\0'; i < s.Length && (quote != '\0' || !(char.IsWhiteSpace(s[i]) || s[i] is ';' or '|' or '&' or '<' or '>')); i++)
                if (quote == '\0' ? s[i] is '\'' or '"' : s[i] == quote) quote = quote == '\0' ? s[i] : '\0';
            leftOut.Add($"'{(word.All(char.IsAsciiDigit) ? word : "")}{s[start..i]}'");
            i--;
            return true;
        }
        bool ends = c switch
        {
            '|' => true,
            '#' => atStart,
            '&' => atStart || char.IsWhiteSpace(next) || (next == '&' && char.IsWhiteSpace(third)),
            ';' => atStart || char.IsWhiteSpace(next),
            _ => false
        };
        if (!ends) return false;
        if (s[(i + 1)..].Any(rest => !char.IsWhiteSpace(rest) && rest != c)) leftOut.Add($"Everything after the '{(next == c && c is '|' or '&' ? new string(c, 2) : c)}'");
        i = s.Length;
        return true;
    }

    /// <summary>Whether another curl command starts on the line after the break at <paramref name="i"/>.</summary>
    private static bool NextLineIsCurl(string s, int i)
    {
        while (i < s.Length && char.IsWhiteSpace(s[i])) i++;
        int start = i;
        while (i < s.Length && !char.IsWhiteSpace(s[i])) i++;
        return IsCurlProgram(s[start..i]);
    }

    /// <summary>"Copy as cURL (cmd)" quotes every argument as <c>^"…^"</c>, the URL first, and
    /// continues lines with a trailing <c>^</c>. A bash command that merely contains <c>^"</c>
    /// inside a quoted body is not that.</summary>
    private static bool LooksLikeCmd(string input) =>
        System.Text.RegularExpressions.Regex.IsMatch(input, @"^\s*(\S*curl(\.exe)?\s+)?\^""", System.Text.RegularExpressions.RegexOptions.IgnoreCase) ||
        (input.Contains("^\"", StringComparison.Ordinal) && System.Text.RegularExpressions.Regex.IsMatch(input, @"\^\r?\n"));

    private static List<string> TokenizeBash(string input, List<string> leftOut, ref bool broken)
    {
        var tokens = new List<string>();
        var sb = new StringBuilder();
        bool has = false;

        for (int i = 0; i < input.Length; i++)
        {
            char ch = input[i];
            if (ch == '\\' && i + 1 < input.Length)
            {
                char n = input[i + 1];
                if (n == '\n') { i++; continue; }                                         // line continuation
                if (n == '\r' && i + 2 < input.Length && input[i + 2] == '\n') { i += 2; continue; }
                // bash would drop any backslash here, but on Windows one before an ordinary
                // character is a path separator (-E C:\certs\me.pfx, --cacert certs\ca.cer): it is
                // kept. Before a character a shell gives meaning to — a space, a quote, $, another
                // backslash — it escapes it, as in bash, so a real bash command reads the same.
                if (IsShellSpecial(n)) { sb.Append(n); i++; }
                else sb.Append('\\');
                has = true;
            }
            else if (ch is ' ' or '\t' or '\r' or '\n')
            {
                if (has) { tokens.Add(sb.ToString()); sb.Clear(); has = false; }
                if (ch == '\n' && tokens.Count > 0 && NextLineIsCurl(input, i)) { leftOut.Add("The next curl command"); break; }
            }
            else if (IsShellOperator(ch) && ReadShellPart(input, ref i, has && sb.Length == 0 ? "''" : sb.ToString(), leftOut))
            {
                // "2>" is a redirection too; any other word before the operator is an argument.
                if (has && !(sb.Length > 0 && ch is '<' or '>' && sb.ToString().All(char.IsAsciiDigit))) tokens.Add(sb.ToString());
                sb.Clear(); has = false;
            }
            else if (ch == '\'')
            {
                has = true;
                int end = input.IndexOf('\'', i + 1);
                if (end < 0) end = input.Length;
                sb.Append(input, i + 1, end - i - 1);
                i = end;
            }
            else if (ch == '$' && i + 1 < input.Length && input[i + 1] == '\'')
            {
                has = true;
                int start = sb.Length;
                i = ReadAnsiC(input, i + 2, sb, ref broken);
                broken |= HasLoneSurrogate(sb.ToString(start, sb.Length - start));
            }
            else if (ch == '"')
            {
                has = true;
                for (i++; i < input.Length && input[i] != '"'; i++)
                {
                    char q = input[i];
                    if (q == '\\' && i + 1 < input.Length)
                    {
                        char n = input[i + 1];
                        if (n is '$' or '`' or '"' or '\\') { sb.Append(n); i++; continue; }
                        if (n == '\n') { i++; continue; }
                    }
                    sb.Append(q);
                }
            }
            else if (ch == '^' && i + 1 < input.Length && input[i + 1] is '\n' or '\r')
            {
                // a cmd.exe-style continuation on an otherwise bash-looking line
                if (has) { tokens.Add(sb.ToString()); sb.Clear(); has = false; }
            }
            else { sb.Append(ch); has = true; }
        }
        if (has) tokens.Add(sb.ToString());
        return tokens;
    }

    private static bool IsShellSpecial(char c) =>
        char.IsWhiteSpace(c) || c is '\'' or '"' or '\\' or '$' or '`' or '|' or '&' or ';' or '(' or ')'
            or '<' or '>' or '*' or '?' or '[' or ']' or '#' or '~' or '!' or '{' or '}' or '^' or '=';

    /// <summary>Reads a bash <c>$'…'</c> string from <paramref name="i"/> (just past the opening
    /// quote); returns the index of the closing quote.</summary>
    private static int ReadAnsiC(string s, int i, StringBuilder sb, ref bool broken)
    {
        var bytes = new List<byte>(); // \xHH and octal escapes are bytes: UTF-8 sequences decode together
        bool unreadable = false;
        void FlushBytes()
        {
            if (bytes.Count == 0) return;
            var raw = bytes.ToArray();
            unreadable |= !System.Text.Unicode.Utf8.IsValid(raw);
            sb.Append(Encoding.UTF8.GetString(raw));
            bytes.Clear();
        }
        for (; i < s.Length; i++)
        {
            char ch = s[i];
            if (ch == '\'') { FlushBytes(); broken |= unreadable; return i; }
            if (ch != '\\' || i + 1 >= s.Length) { FlushBytes(); sb.Append(ch); continue; }
            char e = s[++i];
            switch (e)
            {
                case 'n': FlushBytes(); sb.Append('\n'); break;
                case 't': FlushBytes(); sb.Append('\t'); break;
                case 'r': FlushBytes(); sb.Append('\r'); break;
                case 'a': FlushBytes(); sb.Append('\a'); break;
                case 'b': FlushBytes(); sb.Append('\b'); break;
                case 'f': FlushBytes(); sb.Append('\f'); break;
                case 'v': FlushBytes(); sb.Append('\v'); break;
                case 'e': case 'E': FlushBytes(); sb.Append('\u001b'); break;
                case '\\': FlushBytes(); sb.Append('\\'); break;
                case '\'': FlushBytes(); sb.Append('\''); break;
                case '"': FlushBytes(); sb.Append('"'); break;
                case '?': FlushBytes(); sb.Append('?'); break;
                case 'x':
                {
                    int n = 0, len = 0;
                    while (len < 2 && i + 1 < s.Length && Uri.IsHexDigit(s[i + 1])) { n = n * 16 + Convert.ToInt32(s[++i].ToString(), 16); len++; }
                    if (len == 0) { FlushBytes(); sb.Append("\\x"); } else bytes.Add((byte)n);
                    break;
                }
                case 'u': case 'U':
                {
                    int max = e == 'u' ? 4 : 8, n = 0, len = 0;
                    while (len < max && i + 1 < s.Length && Uri.IsHexDigit(s[i + 1])) { n = n * 16 + Convert.ToInt32(s[++i].ToString(), 16); len++; }
                    FlushBytes();
                    if (len == 0) sb.Append('\\').Append(e);
                    // Browsers write a character beyond U+FFFF as the two halves of its surrogate pair,
                    // \ud83d\ude00: appended one after the other they are that character again.
                    else if (n is >= 0 and <= 0xFFFF) sb.Append((char)n);
                    else if (n is > 0xFFFF and <= 0x10FFFF) sb.Append(char.ConvertFromUtf32(n));
                    else { sb.Append('\uFFFD'); unreadable = true; }
                    break;
                }
                default:
                    if (e is >= '0' and <= '7')
                    {
                        int n = e - '0', len = 1;
                        while (len < 3 && i + 1 < s.Length && s[i + 1] is >= '0' and <= '7') { n = n * 8 + (s[++i] - '0'); len++; }
                        bytes.Add((byte)(n & 0xFF));
                    }
                    else { FlushBytes(); sb.Append('\\').Append(e); }
                    break;
            }
        }
        FlushBytes();
        broken |= unreadable;
        return s.Length;
    }

    private static bool HasLoneSurrogate(string text)
    {
        for (int i = 0; i < text.Length; i++)
            if (char.IsSurrogate(text[i]))
            {
                if (i + 1 >= text.Length || !char.IsSurrogatePair(text[i], text[i + 1])) return true;
                i++;
            }
        return false;
    }

    /// <summary>cmd.exe: <c>^</c> escapes the next character (a <c>^</c> at a line end continues the
    /// line); then curl.exe splits its command line the Microsoft C runtime's way — <c>"</c> quotes,
    /// <c>\"</c> is a literal quote, other backslashes are literal.</summary>
    private static List<string> TokenizeCmd(string input, List<string> leftOut)
    {
        var unescaped = new StringBuilder(input.Length);
        bool inQuotes = false; // cmd's own: an escaped quote does not open them
        bool inArgument = false; // curl.exe's, which it does open
        int backslashes = 0;
        void Put(char c)
        {
            if (c == '"' && backslashes % 2 == 0) inArgument = !inArgument;
            backslashes = c == '\\' ? backslashes + 1 : 0;
            unescaped.Append(c);
        }
        for (int i = 0; i < input.Length; i++)
        {
            char ch = input[i];
            if (ch != '^' || i + 1 >= input.Length)
            {
                if (ch == '"') inQuotes = !inQuotes;
                if (!inQuotes && ch is not (';' or '#') && IsShellOperator(ch))
                {
                    string before = unescaped.ToString();
                    string word = before[(before.LastIndexOfAny([' ', '\t', '\r', '\n']) + 1)..];
                    if (ReadShellPart(input, ref i, word, leftOut))
                    {
                        if (word.All(char.IsAsciiDigit) && ch is '<' or '>') unescaped.Length -= word.Length;
                        Put(' ');
                        continue;
                    }
                }
                if (ch == '\n' && !inQuotes && unescaped.Length > 0 && NextLineIsCurl(input, i)) { leftOut.Add("The next curl command"); break; }
                Put(ch);
                continue;
            }
            char n = input[++i];
            if (n == '\r' && i + 1 < input.Length && input[i + 1] == '\n') n = input[++i];
            if (n != '\n') Put(n);
            else if (!inArgument) Put(' ');
            // Within an argument cmd drops the line end and takes the next character as it stands:
            // a line break in a body is written as ^ and two line ends.
            else if (i + 1 < input.Length)
            {
                Put(input[++i]);
                if (input[i] == '\r' && i + 1 < input.Length && input[i + 1] == '\n') Put(input[++i]);
            }
        }
        string s = unescaped.ToString();

        var tokens = new List<string>();
        var sb = new StringBuilder();
        bool has = false, quoted = false;
        for (int i = 0; i < s.Length; i++)
        {
            char ch = s[i];
            if (ch == '\\')
            {
                int run = 0;
                while (i < s.Length && s[i] == '\\') { run++; i++; }
                if (i < s.Length && s[i] == '"')
                {
                    sb.Append('\\', run / 2);
                    if (run % 2 == 1) sb.Append('"'); else { quoted = !quoted; }
                }
                else { sb.Append('\\', run); i--; }
                has = true;
            }
            else if (ch == '"') { quoted = !quoted; has = true; }
            else if (!quoted && ch is ' ' or '\t' or '\r' or '\n')
            {
                if (has) { tokens.Add(sb.ToString()); sb.Clear(); has = false; }
            }
            else { sb.Append(ch); has = true; }
        }
        if (has) tokens.Add(sb.ToString());
        return tokens;
    }
}
