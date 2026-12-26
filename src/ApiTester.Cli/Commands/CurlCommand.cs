using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary>What a curl command says that send has no option for: a body as exact bytes, form fields
/// with curl's own endings (<c>;type=</c>, <c>;filename=</c>, <c>&lt;file</c>), and a body sent without
/// a Content-Type.</summary>
internal sealed class CurlBody
{
    public byte[]? Bytes { get; set; }
    public List<MultipartPart>? Parts { get; set; }
    public bool NoContentType { get; set; }

    /// <summary>curl's -f: the body of a response that says it failed is left out.</summary>
    public bool NoErrorBody { get; set; }

    /// <summary>The method is curl's -X, which keeps it after a redirect that turns another into GET.</summary>
    public bool MethodGiven { get; set; }

    /// <summary>The body is curl's -T.</summary>
    public bool IsUpload { get; set; }
    public bool HasBody => Bytes is not null || Parts is not null;

    /// <summary>What curl leaves out of the request with a warning of its own.</summary>
    public List<string> Warnings { get; } = new();
}

/// <summary>`certapi curl`: a curl command line, run with curl's meaning. The arguments are read
/// the way curl reads them and handed to <see cref="SendCommand"/>, so everything send does —
/// the Windows certificate store, pinning, timing, the debug log — applies to a pasted command.
/// Where curl and send differ, curl's meaning wins here: redirects are not followed without -L,
/// -d is a form body, several -d values are joined with &amp;, --json takes data, and --cert
/// names a file (or, as curl's Windows build reads it, a store certificate).</summary>
public static class CurlCommand
{
    public static string Help => HelpText.For("curl");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services)
    {
        var tokens = args.Original.ToList();
        // A first argument holding a whole command line: split it the way a shell would. Options
        // typed after it (certapi curl "curl …" --timing) stay as they are.
        if (tokens.Count > 0 && tokens[0].Any(char.IsWhiteSpace))
        {
            tokens = [.. CurlParser.Tokenize(tokens[0], out var leftOut, out bool broken), .. tokens.Skip(1)];
            if (leftOut.Count > 0)
                throw new CliUsageException($"The text holds more than one curl command: {char.ToLowerInvariant(leftOut[0][0])}{leftOut[0][1..]} belongs to the shell. certapi curl runs the command alone; leave the rest outside the quotes.");
            if (broken) stderr.WriteLine("warning: " + CurlParser.BrokenCharacter);
        }
        if (tokens.Count > 0 && IsCurlProgram(tokens[0])) tokens.RemoveAt(0);
        if (tokens.Count == 0) throw new CliUsageException(Help);

        var sendArgs = Translate(tokens, out var body);
        foreach (string warning in body.Warnings) stderr.WriteLine("warning: " + warning);
        // curl's -v is certapi's --debug, which is a global option: it turns the log on here
        // rather than reaching send as an option send does not read.
        bool verbose = sendArgs.Remove("--debug");
        var log = services.Log;
        CliLog? own = null;
        if (verbose && !log.DebugEnabled) services.Log = own = CliLog.Create(true, null, stderr);
        try
        {
            services.Log.Debug("curl as send: " + string.Join(" ", sendArgs.Select((arg, i) => Shown(arg, i > 0 ? sendArgs[i - 1] : ""))) +
                (body.Bytes is { } bytes ? $" (with a body of {bytes.Length} bytes)" : "") +
                (body.Parts is { } parts ? $" (with {parts.Count} form field(s))" : "") +
                (body.NoContentType ? " (without a Content-Type)" : ""));
            return SendCommand.Run(new Args(sendArgs, "send") { SwitchesRepeat = true }, stdout, stderr, bodyOut, services, responseChecks: null, body);
        }
        finally
        {
            if (own is not null) { services.Log = log; own.Dispose(); }
        }
    }

    private static bool IsCurlProgram(string token)
    {
        string name = token.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        return name.Equals("curl", StringComparison.OrdinalIgnoreCase) || name.Equals("curl.exe", StringComparison.OrdinalIgnoreCase);
    }

    private enum DataKind { Text, Binary, Raw, Json, Encoded }

    /// <summary>One -d option. A class: a list of tuples costs the released exe 25 KB of its own code.</summary>
    private sealed class DataPart(DataKind kind, string value)
    {
        public DataKind Kind => kind;
        public string Value => value;
    }

    /// <summary>A bare argument of the command: where it is in the output, and the option it follows, which
    /// may take it as its value. A class, for the same reason.</summary>
    private sealed class Address(int at, string? after)
    {
        public int At => at;
        public string? After => after;
    }

    /// <summary>curl's arguments as send's. Exposed for the tests, which check the translation
    /// itself as well as what it sends.</summary>
    internal static List<string> Translate(IReadOnlyList<string> curlTokens) => Translate(curlTokens, out _);

    /// <param name="body">What the arguments alone do not say, for <see cref="SendCommand"/>.</param>
    internal static List<string> Translate(IReadOnlyList<string> curlTokens, out CurlBody body)
    {
        // Bundles (-sSL, -XPOST) first, by the same rule send's own reader uses.
        var args = new Args(curlTokens, "curl");
        var expanded = args.ExpandedTokens;

        body = new CurlBody();
        var output = new List<string>();
        var data = new List<DataPart>();
        var forms = new List<CurlForm>();
        var urlQueries = new List<string>();
        bool follow = false, get = false, json = false, contentTypeGiven = false, noContentType = false, acceptGiven = false,
             authorizationGiven = false, methodGiven = false, windowsAuth = false, verbose = false, urlencode = false,
             noEncodingHeader = false, compressed = false;
        string? user = null, upload = null;
        bool retries = false, retryStatusesGiven = false;
        bool ended = false;
        // The option just passed on as it is: the next token may be its value. Where the address is
        // depends on that, and it is looked up only for a command that changes the address.
        string? passedOn = null;
        var addresses = new List<Address>();

        void AddHeader(string header)
        {
            int colon = header.IndexOf(':');
            // "Name;" is curl's way to write a header without a value.
            bool empty = colon < 0 && header.EndsWith(';') && header.Trim().Length > 1;
            string headerName = (empty ? header.TrimEnd()[..^1] : colon < 0 ? header : header[..colon]).Trim();
            // "Name:" takes out a header curl sends by itself. certapi sends none of them unasked, except
            // the type of a body and the compressions it can read.
            bool removed = colon > 0 && string.IsNullOrWhiteSpace(header[(colon + 1)..]);
            if (headerName.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) { contentTypeGiven = true; noContentType = removed; }
            if (headerName.Equals("Accept", StringComparison.OrdinalIgnoreCase)) acceptGiven = true;
            if (removed && headerName.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase)) noEncodingHeader = true;
            if (headerName.Equals("Authorization", StringComparison.OrdinalIgnoreCase)) authorizationGiven = true;
            if (removed) return;
            output.Add("-H"); output.Add(empty ? headerName + ":" : header);
        }

        void AddForm(string value, bool literal)
        {
            try { forms.Add(CurlForm.Parse(value, literal)); }
            catch (FormatException ex) { throw new CliUsageException(ex.Message); }
        }

        for (int i = 0; i < expanded.Count; i++)
        {
            string t = expanded[i];
            string Next(string option) => i + 1 < expanded.Count ? expanded[++i]
                : throw new CliUsageException($"Option {option} needs a value.");
            if (ended || t == "-" || t.Length < 2 || t[0] != '-')
            {
                addresses.Add(new(output.Count, ended ? null : passedOn));
                passedOn = null;
                output.Add(t);
                continue;
            }
            passedOn = null;
            if (t == "--") { ended = true; output.Add(t); continue; }

            string name = t, inline = "";
            bool hasInline = false;
            int eq = t.IndexOf('=');
            if (t.StartsWith("--", StringComparison.Ordinal) && eq > 2) { name = t[..eq]; inline = t[(eq + 1)..]; hasInline = true; }
            string Value() => hasInline ? inline : Next(name);
            switch (name.StartsWith("--", StringComparison.Ordinal) ? name.ToLowerInvariant() : name)
            {
                case "-L": case "--location": follow = true; break;
                case "-G": case "--get": get = true; output.Add(t); break;
                case "-X": case "--request": case "--method": methodGiven = body.MethodGiven = true; output.Add("--method=" + Value()); break;
                case "-I": case "--head": methodGiven = true; output.Add(t); break;
                case "--content-type": contentTypeGiven = true; output.Add("--content-type=" + Value()); break;
                case "-d": case "--data": case "--data-ascii": data.Add(new(DataKind.Text, Value())); break;
                case "--data-binary": data.Add(new(DataKind.Binary, Value())); break;
                case "--data-raw": data.Add(new(DataKind.Raw, Value())); break;
                case "--json": data.Add(new(DataKind.Json, Value())); json = true; break;
                case "--data-urlencode":
                {
                    string spec = Value();
                    urlencode = true;
                    int at = spec.IndexOf('@'), equals = spec.IndexOf('=');
                    // A file is encoded here, byte by byte; send reads it as text.
                    data.Add(at >= 0 && (equals < 0 || at < equals)
                        ? new(DataKind.Raw, SendCommand.UrlEncodedPart(spec, exactBytes: true))
                        : new(DataKind.Encoded, spec));
                    break;
                }
                case "--url-query":
                {
                    string spec = Value();
                    urlQueries.Add(spec.StartsWith('+') ? spec[1..] : SendCommand.UrlEncodedPart(spec, exactBytes: true, name));
                    break;
                }
                case "-F": case "--form": AddForm(Value(), literal: false); break;
                case "--form-string": AddForm(Value(), literal: true); break;
                case "-T": case "--upload-file": upload = Value(); break;
                case "-u": case "--user": user = Value(); break;
                case "--basic":
                    // A switch in curl, beside -u; send's own option of that name takes the user and password.
                    if (hasInline) user = inline;
                    else if (i + 1 < expanded.Count && !expanded[i + 1].StartsWith('-') && expanded[i + 1].Contains(':') &&
                             !expanded[i + 1].Contains("://", StringComparison.Ordinal)) user = Value();
                    break;
                case "--ntlm": case "--negotiate": windowsAuth = true; break;
                case "--oauth2-bearer": case "--bearer": authorizationGiven = true; output.Add("--bearer=" + Value()); break;
                case "--url": addresses.Add(new(output.Count, null)); output.Add(Value()); break;
                case "-H": case "--header":
                {
                    string header = Value();
                    if (header.Length < 2 || header[0] != '@') { AddHeader(header); break; }
                    string lines = InputText.Utf8.GetString(ReadFile(header)).TrimStart('\uFEFF');
                    if (InputText.Problem(lines, header[1..]) is { } problem) throw new CliDataException(problem + " Save it as UTF-8.");
                    foreach (string line in lines.Split('\n'))
                        if (line.TrimEnd('\r') is { Length: > 0 } fromFile) AddHeader(fromFile);
                    break;
                }
                case "-E": case "--cert":
                {
                    var (query, file, password, store) = CliCert.FromCurlCert(Value());
                    if (file is not null && !File.Exists(file) && password is null && LooksLikeStoreQuery(file))
                    {
                        // Not a file: a thumbprint or a subject, looked up in the Windows store.
                        output.Add("--cert=" + file);
                    }
                    else if (file is not null)
                    {
                        output.Add("--cert-file=" + file);
                        if (password is not null) output.Add("--cert-password=" + password);
                    }
                    else
                    {
                        output.Add("--cert=" + query);
                        if (store is not null) output.Add("--store=" + store);
                    }
                    break;
                }
                case "--pass": output.Add("--cert-password=" + Value()); break;
                case "--cert-type": case "--key-type": Value(); break;   // certapi reads the format from the file
                case "-c": case "--cookie-jar": output.Add("--cookie-jar=" + Value()); break;
                case "-v": case "--verbose": verbose = true; break;
                case "--compressed": compressed = true; break;
                case "--retry": retries = true; output.Add("--retry=" + Value()); break;
                case "--retry-on": retryStatusesGiven = true; output.Add("--retry-on=" + Value()); break;
                case "--retry-delay":
                {
                    // Seconds here, milliseconds in send. 0 asks for the usual delays.
                    string seconds = Value();
                    if (seconds.Trim() == "0") break;
                    output.Add("--retry-delay=" + ((long)TransportFlags.Seconds(seconds, name).TotalMilliseconds).ToString(System.Globalization.CultureInfo.InvariantCulture));
                    break;
                }
                case "-f": case "--fail": body.NoErrorBody = true; output.Add(t); break;
                case "--fail-with-body": body.NoErrorBody = false; output.Add(t); break;
                default:
                    output.Add(t);
                    passedOn = t;
                    break;
            }
        }

        // What is known only at the end goes in front of the rest: behind a bare "--" it would be read as
        // arguments.
        var added = new List<string>();
        ReadAddress();
        AddAuthentication();
        if (upload is not null) AddUpload(body);
        if (forms.Count > 0) AddForms(body);
        if (!follow) added.Add("--no-redirect");
        if (noEncodingHeader) added.Add("--no-decompress");
        else if (compressed) added.Add("--compressed");
        if (verbose) added.Add("--debug");
        // The answers curl takes for a passing trouble; send's own list has no 408 and no 500.
        if (retries && !retryStatusesGiven) added.Add("--retry-on=408,429,500,502,503,504");

        // curl joins every -d and --data-urlencode part with & in the order they were given. On
        // their own the encoded parts go to send as they are (it encodes them); mixed with -d data
        // they are encoded here, in place, so the order is curl's. Beside --data-binary they are left
        // to send too, which refuses to join them to binary data.
        if (data.All(d => d.Kind == DataKind.Encoded) || json || data.Any(d => d.Kind == DataKind.Binary))
        {
            foreach (var part in data.Where(d => d.Kind == DataKind.Encoded)) added.Add("--data-urlencode=" + part.Value);
            data.RemoveAll(d => d.Kind == DataKind.Encoded);
        }
        if (data.Count > 0)
        {
            if (!get && data.Count == 1 && data[0].Kind == DataKind.Binary && data[0].Value is ['@', .. var binaryPath] && binaryPath != "-" &&
                !StartsWithByteOrderMark(binaryPath))
            {
                added.Add("--data-file=" + binaryPath);
            }
            else
            {
                byte[] bytes = Join(data, json ? "" : "&");
                // Text stays an option of send's, so a {{variable}} in it is filled in; anything else
                // goes out byte for byte.
                if (TextOrNull(bytes) is { } text) added.Add("--data-raw=" + text);
                else if (get) throw new CliUsageException("-G puts the data into the address, and this data is not text.");
                else body.Bytes = bytes;
            }
            if (!contentTypeGiven && !get)
            {
                added.Add("--content-type=" + (json ? "application/json" : "application/x-www-form-urlencoded"));
            }
            if (json && !acceptGiven && !get) { added.Add("-H"); added.Add("Accept: application/json"); }
        }
        else if (urlencode && !contentTypeGiven && !get)
        {
            added.Add("--content-type=application/x-www-form-urlencoded");
        }
        body.NoContentType = noContentType;
        output.InsertRange(0, added);
        return output;

        // What curl does with the address: its user and password become credentials, --url-query goes
        // behind its query, and an upload to a folder gets the file's name.
        void ReadAddress()
        {
            bool uploadsFile = upload is not null and not ("-" or ".");
            if (!uploadsFile && urlQueries.Count == 0 && !addresses.Any(a => output[a.At].Contains('@') || !output[a.At].Contains("://", StringComparison.Ordinal))) return;
            foreach (var bare in addresses)
            {
                if (bare.After is { } after && args.TakesValue(after)) continue;
                string address = CurlParser.WithScheme(output[bare.At]);
                if (CurlParser.TakeUserInfo(ref address) is { } inAddress && !authorizationGiven) user ??= inAddress;
                if (uploadsFile) address = CurlParser.WithFileName(address, upload!);
                foreach (string query in urlQueries) address = CurlParser.WithQuery(address, query);
                output[bare.At] = address;
                return;
            }
        }

        void AddAuthentication()
        {
            if (windowsAuth)
            {
                // "-u :" is curl's way to say the signed-in account.
                int colon = user?.IndexOf(':') ?? -1;
                string? account = colon < 0 ? user : user![..colon];
                if (string.IsNullOrEmpty(account)) added.Add("--windows-auth");
                else
                {
                    added.Add("--windows-user=" + account);
                    if (colon >= 0) added.Add("--windows-password=" + user![(colon + 1)..]);
                }
            }
            else if (user is not null) added.Add("--basic=" + user);
        }

        void AddUpload(CurlBody curl)
        {
            curl.IsUpload = true;
            if (!contentTypeGiven) noContentType = true;   // curl gives an uploaded body no type
            if (data.Count > 0 || forms.Count > 0 || !StartsWithByteOrderMark(upload!)) { added.Add("--upload-file=" + upload); return; }
            curl.Bytes = ReadFile("@" + upload);
            if (!methodGiven) added.Add("--method=PUT");
        }

        void AddForms(CurlBody curl)
        {
            foreach (var form in forms)
                if (form.Skipped is { } skipped)
                    curl.Warnings.Add($"-F {form.Name}: '{skipped}' after the ; is left out, as curl does. Quote the value to keep it: -F '{form.Name}=\"…\"'.");
            // A plain name=value is send's own -F.
            if (forms.All(f => !f.IsFile && f.ContentType is null && f.FileName is null && !f.Value.StartsWith('@')))
            {
                foreach (var form in forms) { added.Add("-F"); added.Add(form.Name + "=" + form.Value); }
                return;
            }
            curl.Parts = new List<MultipartPart>();
            foreach (var form in forms)
            {
                if (form.IsFile && !File.Exists(form.Value)) throw new CliDataException($"Form file not found: {form.Value}");
                curl.Parts.Add(new MultipartPart(form.Name, form.IsFile ? null : form.Value, form.IsFile ? form.Value : null, form.ContentType, form.FileName));
            }
        }
    }

    /// <summary>The -d values as curl joins them: @file is the file's bytes (-d without line breaks and
    /// NUL bytes, --data-binary and --json as they are), --data-raw is always literal.</summary>
    private static byte[] Join(List<DataPart> data, string separator)
    {
        using var joined = new MemoryStream();
        for (int i = 0; i < data.Count; i++)
        {
            var part = data[i];
            if (i > 0) joined.Write(Encoding.UTF8.GetBytes(separator));
            bool literal = part.Kind is DataKind.Raw or DataKind.Encoded || part.Value.Length < 2 || part.Value[0] != '@';
            if (literal)
            {
                joined.Write(Encoding.UTF8.GetBytes(part.Kind == DataKind.Encoded ? SendCommand.UrlEncodedPart(part.Value, exactBytes: true) : part.Value));
                continue;
            }
            foreach (byte b in ReadFile(part.Value))
                if (part.Kind != DataKind.Text || b is not ((byte)'\r' or (byte)'\n' or 0)) joined.WriteByte(b);
        }
        return joined.ToArray();
    }

    /// <summary>The text these bytes are, when reading and sending it gives the same bytes again.</summary>
    private static string? TextOrNull(byte[] bytes)
    {
        if (Array.IndexOf(bytes, (byte)0) >= 0 || StartsWithByteOrderMark(bytes)) return null;
        try { return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes); }
        catch (DecoderFallbackException) { return null; }
    }

    private static byte[] ReadFile(string atPath)
    {
        string path = atPath[1..];
        try
        {
            if (path != "-") return File.ReadAllBytes(path);
            CliApp.SecondCtrlCQuits = true;
            try
            {
                // A pipe carries bytes; what is typed is text.
                if (!Console.IsInputRedirected) return Encoding.UTF8.GetBytes(Console.In.ReadToEnd());
                using var stdin = Console.OpenStandardInput();
                using var copy = new MemoryStream();
                stdin.CopyTo(copy);
                return copy.ToArray();
            }
            finally { CliApp.SecondCtrlCQuits = false; }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CliDataException($"Could not read {atPath}: {ex.Message}");
        }
    }

    /// <summary>Whether send would take a byte-order mark off this file's text, or decode it as UTF-16.</summary>
    private static bool StartsWithByteOrderMark(string path)
    {
        try
        {
            using var file = File.OpenRead(path);
            var start = new byte[3];
            return StartsWithByteOrderMark(start.AsSpan(0, file.ReadAtLeast(start, 3, throwOnEndOfStream: false)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }   // send reports it
    }

    private static bool StartsWithByteOrderMark(ReadOnlySpan<byte> bytes) =>
        bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) || bytes.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) ||
        bytes.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]) || bytes.StartsWith((ReadOnlySpan<byte>)[0, 0, 0xFE]);

    /// <summary>What -E/--cert means when it is not a file: a 40-character thumbprint, or a
    /// subject (it has an = or is a plain name with no path separators).</summary>
    private static bool LooksLikeStoreQuery(string value) =>
        value.IndexOfAny(['\\', '/']) < 0 && !value.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) &&
        !value.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase) && !value.EndsWith(".p12", StringComparison.OrdinalIgnoreCase) &&
        !value.EndsWith(".crt", StringComparison.OrdinalIgnoreCase);

    /// <summary>An argument as the log may hold it. What an option was given is written out only where it
    /// cannot be a secret; an address and a header are written with theirs masked.</summary>
    private static string Shown(string arg, string before)
    {
        if (before is "-H")
        {
            int colon = arg.IndexOf(':');
            return colon > 0 && !SecretHeaders.IsSecret(arg[..colon].Trim()) ? '"' + arg + '"' : (colon > 0 ? arg[..(colon + 1)] : "") + "…";
        }
        if (arg.StartsWith('-'))
            return arg.IndexOf('=') is > 0 and var equals && arg[..equals] is not ("--method" or "--content-type" or "--upload-file" or "--data-file" or "--windows-user" or "--timeout" or "--output")
                ? arg[..(equals + 1)] + "…" : arg;
        return Uri.TryCreate(arg, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" ? MarkdownSecrets.RedactUrl(arg) : "…";
    }
}
