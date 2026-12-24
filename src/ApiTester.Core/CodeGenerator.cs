using System.Globalization;
using System.Text;

namespace ApiTester.Core;

/// <summary>A request reduced to what a code snippet needs.</summary>
public sealed record CodeRequest(
    string Method,
    string Url,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    string? Body,
    bool Insecure = false,
    string? CertThumbprint = null,
    string? ContentType = null)
{
    /// <summary>The parts of a multipart/form-data body. When there are any, <see cref="Body"/> is not sent.</summary>
    public IReadOnlyList<MultipartPart>? Parts { get; init; }
    /// <summary>Windows or Digest sign-in: an answer to the server's challenge rather than a header.</summary>
    public WindowsAuthOptions? SignIn { get; init; }
    public AwsSigV4Options? Aws { get; init; }
    /// <summary>The request's own proxy, redirect and HTTP version settings; null for the defaults.</summary>
    public TransportOptions? Transport { get; init; }
    public int TimeoutSeconds { get; init; } = 100;
    /// <summary>What the caller already knows no snippet can do, each as the rest of a sentence that
    /// starts with "This snippet": "does not carry the HMAC signature".</summary>
    public IReadOnlyList<string> Limits { get; init; } = Array.Empty<string>();
}

/// <summary>A generated snippet, and what its reader has to know before running it. Every limit is
/// also a comment in the text, because the snippet is what gets passed on.</summary>
public sealed class CodeSnippet(string text, IReadOnlyList<string> limits)
{
    public string Text => text;
    public IReadOnlyList<string> Limits => limits;
}

/// <summary>Generates a copy-pasteable request snippet in several languages, so a request built
/// here can be handed to a script or a teammate. Every value is quoted for its language the way
/// that language reads it — a body with a quote, a backslash, a <c>$</c> or a line break arrives
/// exactly as it was written — and the body's type travels with it. A comment always has a line of
/// its own: at the end of one it would swallow a curl line continuation or a closing bracket.</summary>
public static class CodeGenerator
{
    public static string Generate(string language, CodeRequest r) => Snippet(language, r).Text;

    public static CodeSnippet Snippet(string language, CodeRequest r) => language.ToLowerInvariant() switch
    {
        "curl" => CurlSnippet(r),
        "powershell" or "ps" => PowerShellSnippet(r),
        "python" or "py" => PythonSnippet(r),
        "csharp" or "c#" or "cs" => CSharpSnippet(r),
        _ => throw new ArgumentException($"Unknown language '{language}'. Use curl, powershell, python, or csharp.")
    };

    public static string Curl(CodeRequest r) => CurlSnippet(r).Text;
    public static string PowerShell(CodeRequest r) => PowerShellSnippet(r).Text;
    public static string Python(CodeRequest r) => PythonSnippet(r).Text;
    public static string CSharp(CodeRequest r) => CSharpSnippet(r).Text;

    // ---------------------------------------------------------------- shared

    private static bool IsContentType(string name) => name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase);

    private static bool HasParts(CodeRequest r) => r.Parts is { Count: > 0 };

    private static bool HasBody(CodeRequest r) => !HasParts(r) && !string.IsNullOrEmpty(r.Body);

    /// <summary>The body's type: a Content-Type header row wins (it is what the user typed), then
    /// the request's own content type, then the one a body without a type is sent with here. Named
    /// even then, because curl and PowerShell would call it a form. "" for a body that is sent without
    /// a type. Null without a text body: a multipart body's type carries a boundary only the sending
    /// client knows.</summary>
    private static string? BodyType(CodeRequest r) =>
        !HasBody(r) ? null
        : r.Headers.LastOrDefault(h => IsContentType(h.Key)).Value is { Length: > 0 } typed ? typed
        : r.ContentType ?? "text/plain; charset=utf-8";

    /// <summary>The headers a snippet writes as headers. Content-Length is left to the client, which
    /// counts the bytes it sends; the headers that describe a body go only where there is one.</summary>
    private static IEnumerable<KeyValuePair<string, string>> OtherHeaders(CodeRequest r) =>
        r.Headers.Where(h => !IsContentType(h.Key) &&
                             !h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                             (HasBody(r) || HasParts(r) || !DescribesBody(h.Key)));

    private static bool DescribesBody(string name) =>
        name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Expires", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Last-Modified", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Allow", StringComparison.OrdinalIgnoreCase);

    /// <summary>The same headers with each name once, for a language that keeps them in a table: a
    /// repeated name is an error in a PowerShell hashtable and loses all but its last value in a
    /// Python one.</summary>
    private static List<KeyValuePair<string, string>> HeaderTable(CodeRequest r)
    {
        var table = new List<KeyValuePair<string, string>>();
        foreach (var h in OtherHeaders(r))
        {
            int at = table.FindIndex(x => x.Key.Equals(h.Key, StringComparison.OrdinalIgnoreCase));
            if (at < 0) table.Add(h);
            else table[at] = new(table[at].Key,
                table[at].Value + (h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ? "; " : ", ") + h.Value);
        }
        return table;
    }

    private static bool IsFile(MultipartPart p) => p.FilePath is { Length: > 0 };

    private static string UserName(WindowsAuthOptions auth) =>
        auth.Domain is { Length: > 0 } ? auth.Domain + "\\" + auth.Username : auth.Username ?? "";

    private static bool IsHttps(CodeRequest r) => r.Url.StartsWith("https:", StringComparison.OrdinalIgnoreCase);

    /// <summary>The limits the languages share, on top of the caller's own. Two are not curl's: it can
    /// sign for AWS and has an option for the redirect limit.</summary>
    private static List<string> SharedLimits(CodeRequest r, bool curl = false)
    {
        var limits = new List<string>(r.Limits);
        if (r.Aws is not null && !curl)
            limits.Add("does not carry the AWS Signature v4 signature, so the server will refuse it (the curl snippet can sign)");
        if (r.Transport is { } t)
        {
            var settings = new List<string>();
            if (t.Retries > 0) settings.Add("retries");
            if (t.NoProxy.Count > 0) settings.Add("proxy bypass list");
            if (!curl && t.FollowRedirects && t.MaxRedirects != new TransportOptions().MaxRedirects) settings.Add("redirect limit");
            if (t.Revocation != RevocationMode.None) settings.Add("certificate revocation check");
            if (settings.Count > 0)
                limits.Add("does not carry these settings of the saved request: " + string.Join(", ", settings));
        }
        return limits;
    }

    private static CodeSnippet Finish(StringBuilder code, string comment, IEnumerable<string> notes, List<string> limits)
    {
        var sb = new StringBuilder();
        foreach (var limit in limits) sb.Append(comment).Append("This snippet ").Append(OneLine(limit)).Append(".\n");
        foreach (var note in notes) sb.Append(comment).Append(note).Append('\n');
        return new CodeSnippet(sb.Append(code).ToString(), limits);
    }

    /// <summary>A comment ends with its line, so a line break in one would start code.</summary>
    private static string OneLine(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s) sb.Append(char.IsControl(c) || c is '\u2028' or '\u2029' ? ' ' : c);
        return sb.ToString();
    }

    private static string Number(int n) => n.ToString(CultureInfo.InvariantCulture);

    // ---------------------------------------------------------------- curl (bash)

    /// <summary>Single quotes: bash interprets nothing inside them, so the only character to deal
    /// with is the single quote itself. A carriage return is written as an escape, in bash's other
    /// kind of quotes, because one that stands in a script is lost when bash reads it on Windows.</summary>
    private static string Sh(string s) => s.Contains('\r')
        ? "$'" + s.Replace("\\", "\\\\").Replace("'", "\\'").Replace("\r", "\\r").Replace("\n", "\\n") + "'"
        : "'" + s.Replace("'", "'\\''") + "'";

    /// <summary>curl sends an address as it is typed, so a space or a letter outside ASCII is
    /// percent-encoded here. The host is left alone: it is encoded another way, which curl knows.</summary>
    private static string CurlUrl(string url)
    {
        int host = url.IndexOf("://", StringComparison.Ordinal);
        int path = host < 0 ? 0 : url.IndexOfAny(['/', '?', '#'], host + 3);
        if (path < 0) return url;
        var sb = new StringBuilder(url.Length).Append(url, 0, path);
        foreach (byte b in Encoding.UTF8.GetBytes(url[path..]))
            if (b is <= 0x20 or >= 0x7F) sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            else sb.Append((char)b);
        return sb.ToString();
    }

    private static bool IsPlainMethod(string method) => method.Length > 0 && method.All(char.IsAsciiLetter);

    private static CodeSnippet CurlSnippet(CodeRequest r)
    {
        var limits = SharedLimits(r, curl: true);
        var notes = new List<string>();
        var sb = new StringBuilder();
        void Option(string text) => sb.Append(" \\\n  ").Append(text);

        // -X HEAD leaves curl waiting for the body that a HEAD answer announces and never sends.
        bool head = r.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        bool follows = r.Transport?.FollowRedirects != false;
        // -X POST -L would repeat the POST where a redirect turns it into a GET. The body says POST by itself.
        bool plainPost = follows && r.Method.Equals("POST", StringComparison.OrdinalIgnoreCase);
        sb.Append(head ? "curl --head " : plainPost ? "curl " : "curl -X " + (IsPlainMethod(r.Method) ? r.Method : Sh(r.Method)) + " ").Append(Sh(CurlUrl(r.Url)));
        if (follows) Option("-L");
        if (follows && r.Transport is { } own && own.MaxRedirects != new TransportOptions().MaxRedirects) Option("--max-redirs " + Number(own.MaxRedirects));
        // Without -g curl reads [ ] { } in an address as a pattern to expand.
        if (r.Url.AsSpan().IndexOfAny("[]{}") >= 0) Option("-g");
        if (head && (HasBody(r) || HasParts(r)))
            limits.Add("does not carry the body: curl sends none with a HEAD request");
        foreach (var h in OtherHeaders(r))
            // "Name:" tells curl to drop a header; "Name;" is how it is told to send an empty one.
            Option("-H " + Sh(h.Value.Trim().Length == 0 ? h.Key + ";" : $"{h.Key}: {h.Value}"));
        if (!head && BodyType(r) is { } type) Option("-H " + Sh(type.Length == 0 ? "Content-Type:" : $"Content-Type: {type}"));

        if (r.SignIn is { Digest: true } digest)
            Option("--digest -u " + Sh($"{digest.Username}:{digest.Password}"));
        else if (r.SignIn is { } windows)
            // Both are offered, as a send does; curl takes the one the server asks for.
            Option("--negotiate --ntlm -u " + (windows.UseDefaultCredentials ? ":" : Sh($"{UserName(windows)}:{windows.Password}")));
        if (r.Aws is { } aws)
            Option("--aws-sigv4 " + Sh($"aws:amz:{aws.Region}:{aws.Service}") + " -u " + Sh($"{aws.AccessKeyId}:{aws.SecretAccessKey}"));

        if (r.CertThumbprint is not null)
        {
            notes.Add("The client certificate comes from the Windows store, which needs a curl built with Schannel (the curl.exe in Windows is).");
            Option("--cert " + Sh($@"CurrentUser\MY\{r.CertThumbprint}"));
        }
        if (r.Insecure) Option("-k");
        if (r.Transport is { } t)
        {
            if (t.Proxy == ProxyMode.None) Option("--noproxy '*'");
            if (t.Proxy == ProxyMode.Explicit && t.ProxyUrl is { Length: > 0 })
                Option("--proxy " + Sh(t.ProxyUrl) + (t.ProxyUser is { Length: > 0 } ? " --proxy-user " + Sh($"{t.ProxyUser}:{t.ProxyPassword}") : ""));
            if (t.Version == HttpVersionMode.Http11) Option("--http1.1");
            if (t.Version == HttpVersionMode.Http2) Option(IsHttps(r) ? "--http2" : "--http2-prior-knowledge");
            if (t.Version == HttpVersionMode.Http3) Option("--http3-only");
        }
        if (r.TimeoutSeconds != 100) Option("--max-time " + Number(r.TimeoutSeconds));

        if (!head && HasParts(r))
            foreach (var p in r.Parts!)
            {
                if (p.Name.Contains('='))
                {
                    limits.Add($"does not carry the form field '{p.Name}': curl ends a field's name at the first =");
                    continue;
                }
                // Inside curl's double quotes a backslash escapes, so a Windows path doubles its own.
                static string Quoted(string s) => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
                string options = (p.ContentType is { Length: > 0 } ct ? ";type=" + ct : "") +
                                 (p.FileName is { Length: > 0 } sentAs ? ";filename=" + Quoted(sentAs) : "");
                // --form-string takes a value as it is; -F would read a leading @ or < as a file name,
                // unless the value stands in quotes.
                Option(IsFile(p) ? "-F " + Sh($"{p.Name}={(p.FileName is "" ? '<' : '@')}{Quoted(p.FilePath!)}{options}")
                    : options.Length > 0 ? "-F " + Sh($"{p.Name}={Quoted(p.Value ?? "")}{options}")
                    : "--form-string " + Sh($"{p.Name}={p.Value}"));
            }
        // Some builds of curl for Windows, Git's among them, read their arguments in the machine's
        // own code page, so a body with text outside ASCII is piped in as the UTF-8 it stands in here.
        bool piped = !head && HasBody(r) && !r.Body!.All(char.IsAscii);
        if (piped) Option("--data-binary @-");
        // --data-raw: --data would read a body that starts with @ as a file name.
        else if (!head && HasBody(r)) Option("--data-raw " + Sh(r.Body!));
        else if (plainPost && r.Parts?.Any(p => !p.Name.Contains('=')) != true) Option("-H 'Content-Type:' --data-raw ''");
        var command = sb.ToString();
        if (!command.All(char.IsAscii))
            limits.Add("needs a curl that reads its options as UTF-8, for the text outside ASCII in them: the curl.exe in Windows does, the one in Git for Windows does not");
        if (piped) sb.Insert(0, "printf '%s' " + Sh(r.Body!) + " | ");
        return Finish(sb, "# ", notes, limits);
    }

    // ---------------------------------------------------------------- PowerShell

    /// <summary>Single quotes: PowerShell expands nothing inside them; a quote is doubled. It takes
    /// the typographic single quotes for the plain one, so they are doubled too.</summary>
    private static string Ps(string s)
    {
        var sb = new StringBuilder(s.Length + 2).Append('\'');
        foreach (char c in s)
        {
            if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B') sb.Append(c);
            sb.Append(c);
        }
        return sb.Append('\'').ToString();
    }

    private static string PsCredential(string user, string? password) =>
        "New-Object System.Management.Automation.PSCredential(" + Ps(user) + ", " +
        (string.IsNullOrEmpty(password)   // ConvertTo-SecureString refuses an empty string
            ? "(New-Object System.Security.SecureString)"
            : "(ConvertTo-SecureString " + Ps(password) + " -AsPlainText -Force)") + ")";

    private static bool IsNamed(KeyValuePair<string, string> header, string name) => name.Equals(header.Key, StringComparison.OrdinalIgnoreCase);

    /// <summary>The cookies of a Cookie header, one by one; none when one of them is not something
    /// System.Net.Cookie takes, so the header has to stay as it is.</summary>
    private static List<KeyValuePair<string, string>> SessionCookies(string? header)
    {
        var cookies = new List<KeyValuePair<string, string>>();
        foreach (string pair in (header ?? "").Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string name = eq < 0 ? "" : pair[..eq];
            if (name.Length == 0 || name[0] == '$' || name.AsSpan().ContainsAny(" \t,") || pair.Contains(',') || cookies.Any(c => c.Key.Equals(name, StringComparison.OrdinalIgnoreCase))) return [];
            cookies.Add(new(name, pair[(eq + 1)..]));
        }
        return cookies;
    }

    private static CodeSnippet PowerShellSnippet(CodeRequest r)
    {
        var limits = SharedLimits(r);
        var newer = new List<string>();   // what Windows PowerShell 5.1 does not have
        var sb = new StringBuilder();
        var call = new StringBuilder();

        var headers = HeaderTable(r);
        // Windows PowerShell 5.1 leaves a Cookie header out without a word, and refuses a few others that
        // .NET Framework has properties for.
        var cookies = SessionCookies(headers.FirstOrDefault(h => IsNamed(h, "Cookie")).Value);
        if (cookies.Count > 0) headers.RemoveAll(h => IsNamed(h, "Cookie"));
        string? connection = headers.FirstOrDefault(h => IsNamed(h, "Connection")).Value;
        if (connection?.Trim().ToLowerInvariant() is "keep-alive" or "close") headers.RemoveAll(h => IsNamed(h, "Connection"));
        bool ascii = true;
        foreach (var h in headers)
        {
            ascii &= h.Value.All(char.IsAscii);
            if (h.Key.ToLowerInvariant() is "cookie" or "range" or "expect" or "connection" or "proxy-connection" or "transfer-encoding") newer.Add($"way to send this {h.Key} header");
        }
        if (!ascii) limits.Add("cannot send the text outside ASCII in the headers: Windows PowerShell 5.1 changes it, PowerShell 7 refuses it");
        if (headers.Count > 0)
        {
            sb.Append("$headers = @{\n");
            foreach (var h in headers)
                sb.Append("  ").Append(Ps(h.Key)).Append(" = ").Append(Ps(h.Value)).Append('\n');
            sb.Append("}\n");
        }

        if (r.Method.ToUpperInvariant() is "GET" or "HEAD" or "POST" or "PUT" or "DELETE" or "TRACE" or "OPTIONS" or "MERGE" or "PATCH")
            call.Append("Invoke-RestMethod -Method ").Append(r.Method);
        else
        {
            call.Append("Invoke-RestMethod -CustomMethod ").Append(Ps(r.Method));
            newer.Add("-CustomMethod");
        }
        call.Append(" -Uri ").Append(Ps(r.Url));
        if (headers.Count > 0) call.Append(" -Headers $headers");
        if (cookies.Count > 0)
        {
            sb.Append("$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession\n");
            foreach (var cookie in cookies)
                sb.Append("$session.Cookies.Add([Uri]").Append(Ps(r.Url)).Append(", (New-Object System.Net.Cookie(")
                  .Append(Ps(cookie.Key)).Append(", ").Append(Ps(cookie.Value)).Append(", '/')))\n");
            call.Append(" -WebSession $session");
        }
        if (connection?.Trim().Equals("close", StringComparison.OrdinalIgnoreCase) == true) call.Append(" -DisableKeepAlive");
        if (HasBody(r))
        {
            // A string is sent in Latin-1 unless its type names a charset, so text beyond ASCII goes as bytes.
            if (r.Body!.All(char.IsAscii)) call.Append(" -Body ").Append(Ps(r.Body!));
            else call.Append(" -Body ([Text.Encoding]::UTF8.GetBytes(").Append(Ps(r.Body!)).Append("))");
            if (r.Method.ToUpperInvariant() is "GET" or "HEAD") newer.Add("body with " + r.Method);
        }
        if (BodyType(r) is { Length: > 0 } type) call.Append(" -ContentType ").Append(Ps(type));
        else if (HasBody(r)) limits.Add("sends the Content-Type that PowerShell gives a body: the saved request has none");
        if (HasParts(r))
        {
            // A name used more than once takes a list of values: a hashtable holds each key once.
            sb.Append("$form = [ordered]@{\n");
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var first in r.Parts!)
            {
                if (!names.Add(first.Name)) continue;
                var values = new List<string>();
                foreach (var p in r.Parts!)
                    if (p.Name.Equals(first.Name, StringComparison.OrdinalIgnoreCase))
                        values.Add(IsFile(p) ? "(Get-Item -LiteralPath " + Ps(p.FilePath!) + ")" : Ps(p.Value ?? ""));
                sb.Append("  ").Append(Ps(first.Name)).Append(" = ").Append(string.Join(", ", values)).Append('\n');
            }
            sb.Append("}\n");
            if (r.Parts!.Any(p => p.ContentType is { Length: > 0 } || p.FileName is not null))
                limits.Add("does not carry the types and file names of the form parts: -Form has no place for them");
            call.Append(" -Form $form");
            newer.Add("-Form");
        }
        if (r.SignIn is { } auth)
        {
            if (auth.UseDefaultCredentials) call.Append(" -UseDefaultCredentials");
            else
            {
                sb.Append("$credential = ").Append(PsCredential(UserName(auth), auth.Password)).Append('\n');
                call.Append(" -Credential $credential");
            }
            if (!IsHttps(r))
            {
                sb.Append("$options = @{}\n")
                  .Append("# PowerShell 7 signs in over plain http only when told to; Windows PowerShell 5.1 does not have the option.\n")
                  .Append("if ($PSVersionTable.PSVersion.Major -ge 6) { $options.AllowUnencryptedAuthentication = $true }\n");
                call.Append(" @options");
            }
        }
        if (r.Insecure) { call.Append(" -SkipCertificateCheck"); newer.Add("-SkipCertificateCheck"); }
        if (r.Transport is { } t)
        {
            if (t.Proxy == ProxyMode.None) { call.Append(" -NoProxy"); newer.Add("-NoProxy"); }
            if (t.Proxy == ProxyMode.Explicit && t.ProxyUrl is { Length: > 0 })
            {
                call.Append(" -Proxy ").Append(Ps(t.ProxyUrl));
                if (t.ProxyUser is { Length: > 0 })
                {
                    sb.Append("$proxyCredential = ").Append(PsCredential(t.ProxyUser, t.ProxyPassword)).Append('\n');
                    call.Append(" -ProxyCredential $proxyCredential");
                }
            }
            if (!t.FollowRedirects) call.Append(" -MaximumRedirection 0");
            if (t.Version != HttpVersionMode.Auto)
            {
                call.Append(" -HttpVersion ").Append(t.Version switch { HttpVersionMode.Http11 => "1.1", HttpVersionMode.Http2 => "2.0", _ => "3.0" });
                newer.Add("-HttpVersion");
            }
        }
        if (r.TimeoutSeconds != 100) call.Append(" -TimeoutSec ").Append(Number(r.TimeoutSeconds));
        if (r.CertThumbprint is not null)
            call.Append(" `\n  -Certificate (Get-Item ").Append(Ps($@"Cert:\CurrentUser\My\{r.CertThumbprint}")).Append(')');
        if (newer.Count > 0)
            limits.Add("needs PowerShell 7 or later: Windows PowerShell 5.1 has no " + string.Join(", ", newer));
        return Finish(sb.Append(call), "# ", [], limits);
    }

    // ---------------------------------------------------------------- Python

    private static CodeSnippet PythonSnippet(CodeRequest r)
    {
        var limits = SharedLimits(r);
        var imports = new StringBuilder("import requests\n");
        var sb = new StringBuilder();
        var args = new StringBuilder();

        var headers = HeaderTable(r);
        if (BodyType(r) is { Length: > 0 } type) headers.Add(new("Content-Type", type));
        if (headers.Count > 0)
        {
            sb.Append("headers = {\n");
            foreach (var h in headers)
                // requests writes a string in Latin-1, and fails for what is not in it.
                sb.Append("    ").Append(PyStr(h.Key)).Append(": ").Append(PyStr(h.Value)).Append(h.Value.All(char.IsAscii) ? ",\n" : ".encode(\"utf-8\"),\n");
            sb.Append("}\n");
            args.Append(", headers=headers");
        }
        if (HasBody(r))
            args.Append(", data=").Append(PyStr(r.Body!)).Append(".encode(\"utf-8\")");
        if (HasParts(r))
        {
            sb.Append("files = [\n");
            foreach (var p in r.Parts!)
            {
                string partType = p.ContentType is { Length: > 0 } ct ? ", " + PyStr(ct) : "";
                string sentAs = (p.FileName ?? (IsFile(p) ? Path.GetFileName(p.FilePath!) : "")) is { Length: > 0 } fileName ? PyStr(fileName) : "None";
                sb.Append("    (").Append(PyStr(p.Name)).Append(", (").Append(sentAs).Append(", ").Append(IsFile(p)
                    ? "open(" + PyStr(p.FilePath!) + ", \"rb\")" + partType
                    : PyStr(p.Value ?? "") + partType).Append(")),\n");
            }
            sb.Append("]\n");
            args.Append(", files=files");
        }
        if (r.SignIn is { Digest: true } digest)
        {
            imports.Append("from requests.auth import HTTPDigestAuth\n");
            args.Append(", auth=HTTPDigestAuth(").Append(PyStr(digest.Username ?? "")).Append(", ").Append(PyStr(digest.Password ?? "")).Append(')');
        }
        else if (r.SignIn is { } windows)
        {
            imports.Append("from requests_negotiate_sspi import HttpNegotiateAuth\n");
            limits.Add("signs in with the package requests-negotiate-sspi: pip install requests-negotiate-sspi");
            args.Append(", auth=HttpNegotiateAuth(");
            if (!windows.UseDefaultCredentials)
                args.Append("username=").Append(PyStr(windows.Username ?? "")).Append(", password=").Append(PyStr(windows.Password ?? ""))
                    .Append(windows.Domain is { Length: > 0 } domain ? ", domain=" + PyStr(domain) : "");
            args.Append(')');
        }
        if (r.Insecure) args.Append(", verify=False");
        if (r.CertThumbprint is not null)
        {
            limits.Add($"reads the client certificate from client.pem and its key from client.key: export certificate {r.CertThumbprint} from the Windows store to those files");
            args.Append(", cert=(\"client.pem\", \"client.key\")");
        }
        if (r.Transport is { } t)
        {
            // An empty address is no proxy; leaving the argument out would take one from the environment.
            if (t.Proxy == ProxyMode.None) args.Append(", proxies={\"http\": \"\", \"https\": \"\"}");
            if (t.Proxy == ProxyMode.Explicit && t.ProxyUrl is { Length: > 0 })
            {
                string proxy = PyStr(WithUserInfo(t.ProxyUrl, t.ProxyUser, t.ProxyPassword));
                args.Append(", proxies={\"http\": ").Append(proxy).Append(", \"https\": ").Append(proxy).Append('}');
            }
            if (!t.FollowRedirects) args.Append(", allow_redirects=False");
            if (t.Version is HttpVersionMode.Http2 or HttpVersionMode.Http3)
                limits.Add("uses HTTP/1.1, not the HTTP version the saved request asks for: requests has no other");
        }
        if (r.TimeoutSeconds != 100) args.Append(", timeout=").Append(Number(r.TimeoutSeconds));

        var code = new StringBuilder().Append(imports).Append('\n').Append(sb)
            .Append("resp = requests.request(").Append(PyStr(r.Method)).Append(", ").Append(PyStr(r.Url)).Append(args)
            .Append(")\nprint(resp.status_code)\nprint(resp.text)");
        return Finish(code, "# ", [], limits);
    }

    private static string WithUserInfo(string url, string? user, string? password)
    {
        int host = url.IndexOf("://", StringComparison.Ordinal);
        return string.IsNullOrEmpty(user) || host < 0 ? url
            : url[..(host + 3)] + Uri.EscapeDataString(user) + ":" + Uri.EscapeDataString(password ?? "") + "@" + url[(host + 3)..];
    }

    // ---------------------------------------------------------------- C#

    private static CodeSnippet CSharpSnippet(CodeRequest r)
    {
        var limits = SharedLimits(r);
        var handler = new StringBuilder();
        void Handler(string line) => handler.Append("handler.").Append(line).Append(";\n");

        if (r.CertThumbprint is not null)
        {
            handler.Append("using var store = new System.Security.Cryptography.X509Certificates.X509Store(\"My\", System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser);\n")
                   .Append("store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);\n");
            Handler("ClientCertificates.Add(store.Certificates.Find(System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint, " +
                    CsStr(r.CertThumbprint) + ", validOnly: false)[0])");
        }
        if (r.Insecure) Handler("ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator");
        if (r.SignIn is { UseDefaultCredentials: true }) Handler("UseDefaultCredentials = true");
        else if (r.SignIn is { } auth)
        {
            // Bound to the address and the scheme, so no other host and no Basic challenge gets the password.
            string site = Uri.TryCreate(r.Url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) : r.Url;
            string credential = "new System.Net.NetworkCredential(" + CsStr(auth.Username ?? "") + ", " + CsStr(auth.Password ?? "") +
                                (auth.Domain is { Length: > 0 } d ? ", " + CsStr(d) : "") + ")";
            Handler("Credentials = new System.Net.CredentialCache { " + string.Join(", ",
                (auth.Digest ? new[] { "Digest" } : ["Negotiate", "NTLM"]).Select(scheme =>
                    "{ new Uri(" + CsStr(site) + "), " + CsStr(scheme) + ", " + credential + " }")) + " }");
        }
        if (r.Transport is { } t)
        {
            if (t.Proxy == ProxyMode.None) Handler("UseProxy = false");
            if (t.Proxy == ProxyMode.Explicit && t.ProxyUrl is { Length: > 0 })
                Handler("Proxy = new System.Net.WebProxy(" + CsStr(t.ProxyUrl) + ")" + (t.ProxyUser is { Length: > 0 }
                    ? " { Credentials = new System.Net.NetworkCredential(" + CsStr(t.ProxyUser) + ", " + CsStr(t.ProxyPassword ?? "") + ") }" : ""));
            if (!t.FollowRedirects) Handler("AllowAutoRedirect = false");
        }

        var sb = new StringBuilder();
        if (handler.Length > 0)
            sb.Append("using var handler = new HttpClientHandler();\n").Append(handler).Append("using var client = new HttpClient(handler);\n");
        else
            sb.Append("using var client = new HttpClient();\n");
        if (r.TimeoutSeconds != 100)
            sb.Append("client.Timeout = TimeSpan.FromSeconds(").Append(Number(r.TimeoutSeconds)).Append(");\n");
        sb.Append("var request = new HttpRequestMessage(new HttpMethod(").Append(CsStr(r.Method)).Append("), ").Append(CsStr(r.Url)).Append(");\n");
        if (r.Transport is { Version: not HttpVersionMode.Auto } pinned)
            sb.Append("request.Version = System.Net.HttpVersion.Version")
              .Append(pinned.Version switch { HttpVersionMode.Http11 => "11", HttpVersionMode.Http2 => "20", _ => "30" })
              .Append(";\nrequest.VersionPolicy = HttpVersionPolicy.RequestVersionExact;\n");
        // The headers that describe the body belong to it; request.Headers refuses them.
        var contentHeaders = new List<KeyValuePair<string, string>>();
        bool ascii = true;
        foreach (var h in OtherHeaders(r))
        {
            ascii &= h.Value.All(char.IsAscii);
            if (DescribesBody(h.Key)) { contentHeaders.Add(h); continue; }
            sb.Append("request.Headers.TryAddWithoutValidation(").Append(CsStr(h.Key)).Append(", ").Append(CsStr(h.Value)).Append(");\n");
        }
        if (!ascii)
            limits.Add("needs a SocketsHttpHandler whose RequestHeaderEncodingSelector returns UTF-8: HttpClient refuses the text outside ASCII in the headers");
        if (HasBody(r))
        {
            sb.Append("request.Content = new StringContent(").Append(CsStr(r.Body!)).Append(", System.Text.Encoding.UTF8);\n");
            if (BodyType(r) is { } type)
                sb.Append("request.Content.Headers.ContentType = ").Append(type.Length == 0 ? "null" : "System.Net.Http.Headers.MediaTypeHeaderValue.Parse(" + CsStr(type) + ")").Append(";\n");
        }
        if (HasParts(r))
        {
            sb.Append("var form = new MultipartFormDataContent();\n");
            int n = 0;
            foreach (var p in r.Parts!)
            {
                string content = IsFile(p) ? "new StreamContent(File.OpenRead(" + CsStr(p.FilePath!) + "))" : "new StringContent(" + CsStr(p.Value ?? "") + ")";
                if (p.ContentType is { Length: > 0 } partType)
                {
                    string name = "part" + Number(++n);
                    sb.Append("var ").Append(name).Append(" = ").Append(content).Append(";\n").Append(name)
                      .Append(".Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(").Append(CsStr(partType)).Append(");\n");
                    content = name;
                }
                sb.Append("form.Add(").Append(content).Append(", ").Append(CsStr(p.Name));
                if ((p.FileName ?? (IsFile(p) ? Path.GetFileName(p.FilePath!) : "")) is { Length: > 0 } sentAs) sb.Append(", ").Append(CsStr(sentAs));
                sb.Append(");\n");
            }
            sb.Append("request.Content = form;\n");
        }
        foreach (var h in contentHeaders)
            sb.Append("request.Content.Headers.TryAddWithoutValidation(").Append(CsStr(h.Key)).Append(", ").Append(CsStr(h.Value)).Append(");\n");
        sb.Append("var response = await client.SendAsync(request);\n");
        sb.Append("Console.WriteLine((int)response.StatusCode);\n");
        sb.Append("Console.WriteLine(await response.Content.ReadAsStringAsync());");
        return Finish(sb, "// ", [], limits);
    }

    /// <summary>A double-quoted string literal with the escapes Python and C# share; a carriage
    /// return is kept as <c>\r</c> (a CRLF body — multipart, SOAP — must stay CRLF). The other line
    /// breaks of Unicode are escaped too: C# ends a line at them, and a string cannot span lines.</summary>
    private static string Escaped(string s)
    {
        var sb = new StringBuilder(s.Length + 2).Append('"');
        foreach (char c in s)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (char.IsControl(c) || c is '\u2028' or '\u2029')
                        sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    private static string PyStr(string s) => Escaped(s);

    private static string CsStr(string s) => Escaped(s);
}
