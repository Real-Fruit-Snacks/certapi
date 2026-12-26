using System.Buffers;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static partial class SendCommand
{
    public static string Help => HelpText.For("send");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services) =>
        Run(args, stdout, stderr, bodyOut, services, responseChecks: null);

    /// <param name="responseChecks">Assertions decided from the response itself — `call` uses this
    /// to check a body against the schema documented for the status that actually came back.</param>
    /// <param name="curl">What `certapi curl` read from its command line that has no option here.</param>
    /// <param name="checkValues">Given what fills in {{variables}}, refuses the values it cannot use.</param>
    internal static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services,
        Func<ApiResponse, IEnumerable<AssertionRule>>? responseChecks, CurlBody? curl = null, Action<Func<string, string>>? checkValues = null) =>
        new Session(args, stdout, stderr, bodyOut, services, responseChecks, curl, checkValues).Run();

    /// <summary>One `certapi send`: what was typed, the request made from it, and the answer. The
    /// constructor reads the options, and Run takes the steps in order. Most steps are methods in the
    /// other SendCommand.*.cs files.</summary>
    private sealed partial class Session
    {
        private readonly TextWriter stdout, stderr;
        private readonly Stream bodyOut;
        private readonly CliServices services;
        private readonly Func<ApiResponse, IEnumerable<AssertionRule>>? responseChecks;
        private readonly CurlBody? curl;
        private readonly Action<Func<string, string>>? checkValues;

        // What was typed.
        private readonly string method, store;
        private readonly List<string> querySpecs, urlencodeSpecs, cookieSpecs, formSpecs, hmacSet, varOverrides, diffIgnorePaths, diffIgnoreHeaders;
        private readonly string? userAgent, data, dataFile, maxFilesizeRaw, rangeSpec, continueAt, writeOut, graphql, gqlVars;
        private readonly string? bearer, basic, sigv4, hmacSecret, hmacSign, hmacHeader, hmacAlg, hmacEncoding, hmacKeyId, hmacSecretEncoding, httpSignature, hmacComponents;
        private readonly string? envName, workspace, warmPipe, outFile, dumpHeaderFile, selectPath, maxSizeRaw;
        private readonly string? untilExpr, intervalRaw, maxWaitRaw, watchRaw, cookieJarPath, winUser, winPass;
        private readonly string? diffBaseline, harPath, cassettePath, wireFile;
        private readonly bool dataIsLiteral, digest, insecure, strictVars, warm, includeTyped, include, pretty, rawSelect, json, fail, quiet, dryRun;
        private readonly bool remoteName, noAutoToken, windowsAuth, showRedirects, allIps, diffFail, harIncludeSecrets, wire, wireIncludeSecrets, frames, timing;
        private readonly TimeSpan timeout;
        private readonly TransportOverrides transportOverrides;
        private readonly System.Security.Cryptography.X509Certificates.X509Certificate2? cert;
        private readonly CertificateOrigin? certOrigin;
        private readonly List<CaptureRule> captureRules;
        private readonly string? bodyFile;
        private readonly bool consoleLimits;
        private string url;
        private string? corsOrigin, contentType;
        private List<string> headers;
        private List<AssertionRule> assertRules;

        // What the checks made of it.
        private long? maxFilesize, maxSizeBytes;
        private WriteOut? writeOutTemplate;
        private AssertionRule? untilRule;
        private double pollIntervalSec = 2.0, maxWaitSec = 60.0;

        // The request, each part set by the step that makes it.
        private List<MultipartPart> parts = [];
        private string? body;
        private byte[]? bodyBytes;
        private AppState state = null!;
        private bool lightLoad;
        private VariableSet vars = null!;
        private readonly List<string> unresolved = [];
        private List<KeyValuePair<string, string>> headerPairs = [];
        private long resumeFrom;
        private bool typedAuthorization, signsIn;
        private WindowsAuthOptions? digestAuth;
        private AwsSigV4Options? awsAuth;
        private HmacOptions? hmacAuth;
        private TransportOptions transport = null!;
        private string host = "";
        private Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trustCert = null!;
        private DiffOptions? diffOptions;
        private ResponseSnapshot? baseline;
        private ApiRequest request = null!;
        private readonly System.Net.CookieContainer cookieJar = CookieJarFile.NewContainer();
        private List<CookieJarFile.StoredCookie> jarWas = [];
        private WireLog? wireLog;

        // The answer, and what of it could not be written or did not match.
        private PhaseTimings? phases;
        private ApiResponse response = null!;
        private DiffResult? diff;
        private bool untilTimedOut, selectMissed, notResumed;
        private bool jarLost, captureLost, headLost, cassetteLost, bodyLeftOut, wireLost;

        public Session(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services,
            Func<ApiResponse, IEnumerable<AssertionRule>>? responseChecks, CurlBody? curl, Action<Func<string, string>>? checkValues)
        {
            (this.stdout, this.stderr, this.bodyOut, this.services) = (stdout, stderr, bodyOut, services);
            (this.responseChecks, this.curl, this.checkValues) = (responseChecks, curl, checkValues);
            // curl's --json <data> sends JSON; certapi's --json prints a result envelope. A value that
            // can only be JSON data means the curl one, and gets the curl answer rather than "usage".
            for (int i = 0; i + 1 < args.Original.Count; i++)
                if (args.Original[i].Equals("--json", StringComparison.OrdinalIgnoreCase) &&
                    args.Original[i + 1].TrimStart() is { Length: > 0 } next && next[0] is '{' or '[' or '@')
                    throw new CliUsageException(
                        "--json here prints a JSON envelope of the result, and takes no value. curl's --json <data> is -d <data> " +
                        "(sent as application/json, the default) — or run the whole command as `certapi curl …`, which reads it the curl way.");
            string? methodOpt = args.Value("-X", "--method");
            MethodOption.Require(methodOpt, "-X/--method");
            bool head = args.Flag("--head");
            if (head && methodOpt is not null && !methodOpt.Equals("HEAD", StringComparison.OrdinalIgnoreCase))
                throw new CliUsageException($"-I/--head sends a HEAD request, so it cannot be combined with -X {methodOpt}.");
            if (head) methodOpt = "HEAD";
            userAgent = args.Value("--user-agent");
            corsOrigin = args.Value("--origin");
            querySpecs = args.Values("--query");
            headers = args.Values("-H", "--header");
            string? referer = args.Value("-e", "--referer");
            if (referer is not null) headers.Add("Referer: " + referer);
            // curl's --data-binary is -d here (a file that is not text already goes byte for byte). Read
            // by send alone rather than aliased: run's --data is an iteration file, not a body.
            data = args.Value("-d", "--data", "--data-binary");
            // curl's --data-raw: the body exactly as written, with no @file reading.
            string? dataRaw = args.Value("--data-raw");
            if (dataRaw is not null && data is not null) throw new CliUsageException("-d/--data and --data-raw are mutually exclusive.");
            dataFile = args.Value("--data-file");
            // curl's -T/--upload-file: the file is the body, and the request a PUT unless -X says otherwise.
            string? uploadFile = args.Value("-T", "--upload-file");
            if (uploadFile is not null)
            {
                if (dataFile is not null || data is not null || dataRaw is not null)
                    throw new CliUsageException("-T/--upload-file sends a file as the body, so it cannot be combined with -d, --data-raw or --data-file.");
                dataFile = uploadFile;
                methodOpt ??= "PUT";
            }
            // curl's -G/--get: the -d data goes on the URL as a query string, and the request is a GET.
            bool getWithData = args.Flag("-G", "--get");
            string? getQuery = null;
            if (getWithData)
            {
                if (methodOpt is not null && !methodOpt.Equals("GET", StringComparison.OrdinalIgnoreCase) && !methodOpt.Equals("HEAD", StringComparison.OrdinalIgnoreCase))
                    throw new CliUsageException($"-G/--get puts the data on the URL for a GET, so it cannot be combined with -X {methodOpt}.");
                if (dataFile is not null && (data ?? dataRaw) is not null)
                    throw new CliUsageException("-d/--data and --data-file are mutually exclusive.");
                // Without its line breaks, as curl takes in the file of a -d.
                getQuery = dataFile is not null || data is ['@', _, ..]
                    ? ((dataFile is not null ? BodyFile.Read(dataFile, "--data-file") : BodyFile.FromDataOption(data)!).Text
                        ?? throw new CliUsageException("-G puts the data into the address, and this data is not text."))
                        .Replace("\r", "").Replace("\n", "")
                    : data ?? dataRaw;
                data = dataRaw = dataFile = null;
                methodOpt ??= "GET";
            }
            dataIsLiteral = dataRaw is not null;
            if (dataRaw is not null) data = dataRaw;
            urlencodeSpecs = args.Values("--data-urlencode");
            cookieSpecs = args.Values("--cookie");
            maxFilesizeRaw = args.Value("--max-filesize");
            rangeSpec = args.Value("--range");
            continueAt = args.Value("--continue-at");
            writeOut = args.Value("--write-out");
            formSpecs = args.Values("-F", "--form");
            graphql = args.Value("--graphql");
            gqlVars = args.Value("--gql-variables");
            // A body — -d, --data-file, -F, --graphql — implies a POST unless a method is given
            // explicitly (curl's behaviour). A GET with a body is what servers refuse or ignore.
            method = methodOpt ?? (data is not null || dataFile is not null || urlencodeSpecs.Count > 0 || formSpecs.Count > 0 || graphql is not null || curl is { HasBody: true } ? "POST" : "GET");
            contentType = args.Value("--content-type");
            bearer = args.Value("--bearer");
            basic = args.Value("--basic");
            digest = args.Flag("--digest");
            sigv4 = args.Value("--aws-sigv4");
            hmacSecret = args.Value("--hmac");
            hmacSign = args.Value("--hmac-sign");
            hmacHeader = args.Value("--hmac-header");
            hmacSet = args.Values("--hmac-set");
            hmacAlg = args.Value("--hmac-alg");
            hmacEncoding = args.Value("--hmac-encoding");
            hmacKeyId = args.Value("--hmac-key-id");
            hmacSecretEncoding = args.Value("--hmac-secret-encoding");
            httpSignature = args.Value("--http-signature");
            hmacComponents = args.Value("--hmac-components");
            store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
            // A switch rather than a plain flag: a profile's `insecure: true` applies when nothing is
            // typed, and --no-insecure undoes it for one run.
            insecure = args.Switch("--insecure", services.Profile?.Insecure);
            string? timeoutRaw = args.Value("--timeout") ?? services.Profile?.Timeout?.ToString();
            timeout = timeoutRaw is null ? TimeSpan.FromSeconds(100) : TransportFlags.Seconds(timeoutRaw, "--timeout");
            envName = args.Value("--env");
            varOverrides = args.Values("--var");
            workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
            strictVars = args.Flag("--strict-vars");
            warm = args.Flag("--warm") || string.Equals(services.Environment("CERTAPI_WARM"), "1", StringComparison.Ordinal);
            warmPipe = args.Value("--warm-pipe");
            outFile = Discarded(args.Value("-o", "--output"));
            dumpHeaderFile = Discarded(args.Value("-D", "--dump-header"));
            includeTyped = args.Flag("--include");
            include = includeTyped || head;
            pretty = args.Flag("--pretty");
            selectPath = args.Value("--select");
            rawSelect = args.Flag("--raw");
            json = args.Flag("--json");
            fail = args.Flag("--fail");
            maxSizeRaw = args.Value("--max-size");
            quiet = args.Flag("-q", "--quiet");
            dryRun = args.Flag("--dry-run");
            untilExpr = args.Value("--until");
            intervalRaw = args.Value("--interval");
            maxWaitRaw = args.Value("--max-wait");
            watchRaw = args.Value("--watch");
            // curl's -S/--show-error (errors are always shown here) and -#/--progress-bar (there is no
            // progress meter): accepted so a pasted command runs, and change nothing.
            args.Flag("-S", "--show-error");
            args.Flag("-#", "--progress-bar");
            remoteName = args.Flag("-O", "--remote-name");
            string? urlOption = args.Value("--url");
            var captureSpecs = args.Values("--capture");
            var assertSpecs = args.Values("--assert");
            noAutoToken = args.Flag("--no-auto-token");
            cookieJarPath = args.Value("--cookie-jar");
            windowsAuth = args.Flag("--windows-auth", "--ntlm", "--negotiate");
            winUser = args.Value("--windows-user");
            winPass = args.Value("--windows-password");
            transportOverrides = TransportFlags.Parse(args, out showRedirects, environment: services.Environment, services.Profile);
            allIps = args.Flag("--all-ips");
            diffBaseline = args.Value("--diff");
            diffFail = args.Flag("--diff-fail");
            diffIgnorePaths = args.Values("--diff-ignore");
            diffIgnoreHeaders = args.Values("--diff-ignore-header");
            harPath = args.Value("--har");
            harIncludeSecrets = args.Flag("--har-include-secrets");
            cassettePath = args.Value("--cassette");
            wire = args.Flag("--wire");
            wireFile = Discarded(args.Value("--wire-file"));
            wireIncludeSecrets = args.Flag("--wire-include-secrets");
            frames = args.Flag("--frames");
            timing = args.Flag("--timing");
            if (wireFile is not null) wire = true;
            if (frames) wire = true;                 // the frame view is a reading of the same capture
            if (wireIncludeSecrets && !wire)
                throw new CliUsageException("--wire-include-secrets only applies together with --wire.");
            // Windows' slow first-time work starts now, beside the steps below. The URL may still come from
            // the workspace; then the request itself starts what applies to it. With --warm the daemon has
            // done this work already, and starting it here would only delay the exit.
            bool https = !warm && args.Original.Any(a => a.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
            if (https) WarmUp.Certificates();
            if (https || (!warm && args.Original.Any(a => a.StartsWith("http://", StringComparison.OrdinalIgnoreCase)))) WarmUp.SystemProxy();
            // Resolve the certificate here (Windows store or a file) so its options are consumed
            // before Positionals() rejects anything option-shaped that's left over.
            cert = CliCert.Resolve(args, store, services, stderr, services.Environment, out certOrigin);
            // The daemon does not take a certificate from a file, so that request is sent from here.
            if (cert is not null && (https || (warm && certOrigin?.File is not null))) WarmUp.Certificates(cert);

            var positionals = args.Positionals();
            if (urlOption is not null && positionals.Count == 0) positionals = new List<string> { urlOption };
            else if (urlOption is not null) throw new CliUsageException("The URL was given twice: as --url and as an argument.");
            if (positionals.Count != 1) throw new CliUsageException(Help);
            url = positionals[0];
            if (getWithData && urlencodeSpecs.Count > 0)
            {
                // As curl: --data-urlencode parts join the -d data on the query string.
                string encodedParts = string.Join("&", urlencodeSpecs.Select(UrlEncodedPart));
                getQuery = getQuery is null ? encodedParts : getQuery + "&" + encodedParts;
                urlencodeSpecs.Clear();
            }
            if (getQuery is not null) url = WithQuery(url, getQuery);
            if (remoteName)
            {
                if (outFile is not null) throw new CliUsageException("-O names the file after the URL, so it cannot be combined with -o.");
                outFile = RemoteName(url);
            }
            // "-o -" is stdout, asked for by name: every byte, console or not. Without -o, a console
            // gets what it can draw (ConsoleBody); a file or a pipe gets every byte.
            bodyFile = outFile == "-" ? null : outFile;
            consoleLimits = services.StdoutIsTerminal && outFile is null;

            captureRules = CaptureRules(captureSpecs);
            // Ad-hoc response assertions (--assert). The specs were consumed above (before Positionals);
            // parse them here so a bad expression is a clean usage error before anything is sent.
            assertRules = AssertRules(assertSpecs);
        }

        public int Run()
        {
            CheckBodyAndOutputOptions();
            ReadRepeatOptions();
            CheckSigningOptions();
            CheckRepeatedSend();
            CheckDiffOptions();
            CheckFolders();

            ReadBody();
            LoadVariables();
            AddHeaders();
            AddCookies();
            AddRange();
            AddAuthorization();
            ReadHmac();
            AddProfileHeaders();
            ResolveBody();
            ReportUnresolved();
            ResolveTransport();
            ResolveBaseline();
            AttachToken();
            BuildRequest();
            LoadCookies();

            // --dry-run: print the fully resolved request without touching the network.
            if (dryRun)
                return PrintDryRun(request, cert, transport, json, stdout);

            // --watch: repeat the request every N seconds until Ctrl+C.
            if (watchRaw is not null)
                return WatchLoop(request, cert, transport, cookieJar, trustCert, TimeSpan.FromSeconds(pollIntervalSec),
                    selectPath, rawSelect, corsOrigin, SaveJar, stdout, stderr, services);

            // --all-ips is a comparison run, not a single send: it owns stdout from here on, and the
            // single-response output path below (capture, token capture, envelope) does not apply.
            if (allIps)
                return SendToEveryAddress(request, cert, transport, cookieJar, showRedirects, fail, stdout, stderr, services,
                    trustCert, harPath, harIncludeSecrets, HarCreatorVersion(), quiet, corsOrigin, SaveJar);

            StartWireLog();
            if (untilRule is not null) SendUntilMatch(untilRule);
            else SendOnce();
            return ReportAnswer();
        }

        /// <summary>The request, sent once and timed when a time is asked for.</summary>
        private void SendNow()
        {
            using (var timer = timing || writeOutTemplate?.NeedsTimes == true ? new PhaseTimer() : null)
            {
                response = services.Client.SendAsync(request, cert,
                    transport: transport,
                    trustServerCertificate: trustCert,
                    cookies: cookieJar, wireLog: wireLog, cancellationToken: services.Cancel).GetAwaiter().GetResult();
                phases = timer?.Result(response.BodyElapsed);
            }
        }
    }

    /// <summary>The address with one more query string, before its fragment.</summary>
    internal static string WithQuery(string url, string getQuery)
    {
        int hash = url.IndexOf('#');
        string fragment = hash >= 0 ? url[hash..] : "";
        string bare = hash >= 0 ? url[..hash] : url;
        return bare + (bare.Contains('?') ? "&" : "?") + getQuery + fragment;
    }

    /// <summary>-O: the file name an address ends in.</summary>
    internal static string RemoteName(string url)
    {
        string last = Uri.TryCreate(url, UriKind.Absolute, out var parsedUrl) ? Uri.UnescapeDataString(parsedUrl.AbsolutePath.TrimEnd('/')) : "";
        last = last[(last.LastIndexOf('/') + 1)..];
        if (last.Length == 0 || last.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new CliUsageException($"-O needs a URL that ends in a file name; {url} does not. Use -o <file>.");
        return last;
    }

    /// <summary>What `send --origin` reports: whether a page on the origin could read this
    /// response, without credentials and with them, and whether a preflight would have come first.</summary>
    internal static IEnumerable<string> CorsLines(string origin, ApiRequest request, ApiResponse response) =>
        CorsText(origin, request, response).Select(line => ApiResponse.PrintableText(line));

    private static IEnumerable<string> CorsText(string origin, ApiRequest request, ApiResponse response)
    {
        var sent = request.Headers.ToList();
        if (request.ContentType is { } ct) sent.Add(new("Content-Type", ct));
        var plain = new CorsRequest(origin, request.Method.Method, sent, Credentials: false);
        var withCredentials = plain with { Credentials = true };
        var (without, _, _, readable, hidden) = CorsRules.CheckResponse(plain, response.Headers);
        var (with, _, _, _, _) = CorsRules.CheckResponse(withCredentials, response.Headers);
        if (without.Count == 0 && with.Count == 0)
            yield return $"cors: a page on {origin} can read this response, with or without credentials";
        else if (without.Count == 0)
            yield return $"cors: a page on {origin} can read this response without credentials, not with them: {with[0]}";
        else
            yield return $"cors: a browser on {origin} would block this response: {without[0]}";
        if (without.Count == 0 && hidden.Count > 0)
            yield return $"cors: a script can read {(readable.Count == 0 ? "no headers" : string.Join(", ", readable))}; not {string.Join(", ", hidden)}";
        if (CorsRules.PreflightReason(plain) is { } reason)
            yield return $"cors: a browser would send a preflight first ({reason}); `certapi cors` checks it";
    }

    /// <summary>Where a command written for another system throws the body or the headers away.</summary>
    private static string? Discarded(string? file) =>
        file == "/dev/null" && OperatingSystem.IsWindows() ? "NUL" : file;

    /// <summary>Refuses a file in a folder that does not exist, before the request goes out.</summary>
    private static void RequireFolder(string option, string? file)
    {
        if (file is null or "-") return;
        string full = Path.GetFullPath(file);
        // NUL and the other devices are in no folder.
        if (full.StartsWith(@"\\.\", StringComparison.Ordinal)) return;
        if (Path.GetDirectoryName(full) is { } folder && !Directory.Exists(folder))
            throw new CliUsageException($"{option} directory does not exist: {folder}");
    }

    private static bool IsAuthorization(KeyValuePair<string, string> header) =>
        header.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether a "Name: value" option writes the Authorization header.</summary>
    private static bool NamesAuthorization(string? header) =>
        header is not null && header.Split(':')[0].Trim().Equals("Authorization", StringComparison.OrdinalIgnoreCase);

    // Around the name of a {{variable}} inside --data-urlencode content, whose value is what has to be
    // encoded and is not known yet. These two characters are reserved, so no text contains them.
    private const char EncodedStart = '\uFDD0', EncodedEnd = '\uFDD1';

    private static string Encoded(string content) =>
        !content.Contains("{{", StringComparison.Ordinal) ? Uri.EscapeDataString(content)
            : VariableResolver.EscapeOutsideTokens(content, Uri.EscapeDataString, name => EncodedStart + name + EncodedEnd);

    /// <summary>The variables <see cref="Encoded"/> left open, filled in with their encoded values.
    /// One without a value stays as it was typed, encoded like the text around it.</summary>
    private static string FillEncoded(string text, Func<string, string> resolve)
    {
        if (!text.Contains(EncodedStart)) return text;
        var sb = new StringBuilder(text.Length);
        int at = 0;
        for (int start; (start = text.IndexOf(EncodedStart, at)) >= 0;)
        {
            int end = text.IndexOf(EncodedEnd, start);
            if (end < 0) break;
            sb.Append(text, at, start - at).Append(Uri.EscapeDataString(resolve("{{" + text[(start + 1)..end] + "}}")));
            at = end + 1;
        }
        return sb.Append(text, at, text.Length - at).ToString();
    }

    /// <summary>curl's --data-urlencode forms: "content", "=content", "name=content", "@file" and
    /// "name@file" — the content (or the file's text) percent-encoded, the name as written.</summary>
    /// <param name="exactBytes">Encode the file's bytes as they are, a byte-order mark included, as
    /// curl does.</param>
    internal static string UrlEncodedPart(string spec, bool exactBytes, string option = "--data-urlencode")
    {
        int eq = spec.IndexOf('=');
        int at = spec.IndexOf('@');
        if (at >= 0 && (eq < 0 || at < eq))
        {
            string name = spec[..at];
            string path = spec[(at + 1)..];
            if (!File.Exists(path)) throw new CliDataException($"{option}: file not found: {path}");
            var content = exactBytes ? new BodyFile(null, File.ReadAllBytes(path)) : BodyFile.Read(path, option);
            string encodedFile = content.Bytes is { } bytes ? CurlParser.EscapeBytes(bytes) : Encoded(content.Text!);
            return name.Length == 0 ? encodedFile : name + "=" + encodedFile;
        }
        Func<string, string> encode = exactBytes ? Uri.EscapeDataString : Encoded;
        if (eq < 0) return encode(spec);
        if (eq == 0) return encode(spec[1..]);
        return spec[..eq] + "=" + encode(spec[(eq + 1)..]);
    }

    internal static string UrlEncodedPart(string spec) => UrlEncodedPart(spec, exactBytes: false);

    /// <summary>-C: a 206 continues the file from where it stopped; a 200 means the server ignored
    /// the range and sent everything, so the file is replaced; a 416 for a file that is already
    /// whole leaves it alone. Any other answer is not the download, an error page for one: the file
    /// keeps what it has, and the result is false.</summary>
    private static bool WriteResumed(string file, long from, ApiResponse response, bool quiet, TextWriter stderr)
    {
        bool NotResumed(string why)
        {
            stderr.WriteLine($"error: {file} was not continued: {why}.{(File.Exists(file) ? " It is as it was." : "")}");
            return false;
        }

        var range = response.Headers.FirstOrDefault(h => h.Key.Equals("Content-Range", StringComparison.OrdinalIgnoreCase)).Value is { } sent &&
                    System.Net.Http.Headers.ContentRangeHeaderValue.TryParse(sent, out var parsed) ? parsed : null;
        if (response.StatusCode == 206 && from > 0)
        {
            if (range?.From is { } start && start != from)
                return NotResumed($"byte {from} was asked for, and the server sent from byte {start}");
            using var stream = new FileStream(file, FileMode.OpenOrCreate, FileAccess.Write);
            stream.SetLength(from);
            stream.Seek(from, SeekOrigin.Begin);
            stream.Write(response.Body);
            if (!quiet) stderr.WriteLine($"resumed {file} at {OutputText.Size(from)}; now {OutputText.Size(stream.Length)}");
            return true;
        }
        if (response.StatusCode == 416 && from > 0)
        {
            if (range?.Length is { } whole && whole != from)
                return NotResumed($"byte {from} was asked for, and the server's file has {whole} bytes");
            if (!quiet) stderr.WriteLine($"note: {file} is already complete ({OutputText.Size(from)}); nothing was downloaded.");
            return true;
        }
        // 201 to 205 say that something else happened, and carry no file to replace this one with.
        if (response.StatusCode is not (>= 200 and < 300) || (from > 0 && response.StatusCode is not (200 or 203)))
            return NotResumed($"the server answered {response.StatusCode} {response.ReasonPhrase}".TrimEnd());
        if (from > 0 && !quiet)
            stderr.WriteLine("note: the server ignored the range and sent the whole file, so it was written from the start.");
        File.WriteAllBytes(file, response.Body);
        return true;
    }

    /// <summary>curl's <c>--aws-sigv4 "aws:amz[:region[:service]]"</c>. Only the AWS provider
    /// pair is accepted: the other providers curl knows sign with their own names and dates.</summary>
    internal static AwsSigV4Options SigV4Options(string spec, string? keyPair, string url, Func<string, string?> environment)
    {
        var parts = spec.Split(':');
        if (parts.Length < 2 || !parts[0].Equals("aws", StringComparison.OrdinalIgnoreCase) ||
            !parts[1].Equals("amz", StringComparison.OrdinalIgnoreCase) || parts.Length > 4)
            throw new CliUsageException($"--aws-sigv4 expects aws:amz[:region[:service]], got '{spec}'.");
        string keyId, secret;
        if (keyPair is not null)
        {
            int colon = keyPair.IndexOf(':');
            if (colon <= 0) throw new CliUsageException("--aws-sigv4 reads the key from -u/--basic <key-id:secret>.");
            keyId = keyPair[..colon];
            secret = keyPair[(colon + 1)..];
        }
        else
        {
            keyId = environment("AWS_ACCESS_KEY_ID") ?? "";
            secret = environment("AWS_SECRET_ACCESS_KEY") ?? "";
            if (keyId.Length == 0 || secret.Length == 0)
                throw new CliUsageException("--aws-sigv4 needs -u/--basic <key-id:secret>, or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.");
        }
        string scope = (parts.Length > 2 ? parts[2] : "") + "/" + (parts.Length > 3 ? parts[3] : "");
        var options = SavedAuth.Aws(keyId, secret, scope, url, out var problem)
            ?? throw new CliUsageException("--aws-sigv4: " + problem + " Write it as aws:amz:<region>:<service>.");
        // Like the AWS CLI: temporary credentials from the environment bring their session token.
        if (keyPair is null && environment("AWS_SESSION_TOKEN") is { Length: > 0 } token)
            options = options with { SessionToken = token };
        return options;
    }

    /// <summary>The transport configuration in one --debug line, so a support log says how the
    /// request was actually routed rather than only where it was pointed.</summary>
    private static string DescribeTransport(TransportOptions t) =>
        $"proxy {(t.Proxy switch { ProxyMode.None => "off", ProxyMode.Explicit => t.ProxyUrl is null ? "explicit" : MarkdownSecrets.RedactProxy(t.ProxyUrl), _ => "system" })}"
        + $" · redirects {(t.FollowRedirects ? $"follow (max {t.MaxRedirects})" : "off")}"
        + $" · decompress {(t.Decompress ? "on" : "off")}"
        + $" · http {(t.Version switch { HttpVersionMode.Http11 => "1.1", HttpVersionMode.Http2 => "2", _ => "auto" })}"
        + $" · revocation {(t.Revocation switch { RevocationMode.Offline => "offline", RevocationMode.Online => "online", _ => "off" })}{(t.RevocationStrict ? " (strict)" : "")}";

    /// <summary>The flattened InnerException chain on --debug. For a refused client certificate the
    /// AuthenticationException and the SChannel status code are several links down and never in the
    /// outermost message, so the chain is the whole diagnostic.</summary>
    private static void LogErrorChain(ApiError? error, CliServices services)
    {
        if (error is null) return;
        if (error.SocketErrorCode is { } socketError) services.Log.Debug($"socket error: {socketError}");
        foreach (var d in error.Detail ?? Array.Empty<ErrorDetail>())
            services.Log.Debug($"caused by: {d.ExceptionType}: {d.Message}"
                + (d.NativeErrorCode is { } native ? $" (native error {native})" : ""));
    }

    /// <summary>--all-ips: the same request once per address the host resolves to, so the nodes
    /// behind a load balancer can be compared. Built entirely from the --resolve primitive, so the
    /// TLS server name and the Host header still carry the original hostname on every send.</summary>
    private static int SendToEveryAddress(
        ApiRequest request, System.Security.Cryptography.X509Certificates.X509Certificate2? cert,
        TransportOptions transport, System.Net.CookieContainer cookies, bool showRedirects, bool fail,
        TextWriter stdout, TextWriter stderr, CliServices services,
        Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trustServerCertificate,
        string? harPath, bool harIncludeSecrets, string harVersion, bool quiet, string? corsOrigin, Func<bool> saveJar)
    {
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri))
            throw new CliUsageException($"--all-ips needs an absolute URL, got '{request.Url}'.");

        // A host that is already an IP literal has nothing to pin: it is one address by definition.
        bool literal = System.Net.IPAddress.TryParse(uri.Host.Trim('[', ']'), out _);
        // A typed --resolve says which addresses the host has; those of other hosts stay for redirects.
        bool Pins(ResolveOverride r) => r.Port == uri.Port && r.Host.Equals(uri.IdnHost, StringComparison.OrdinalIgnoreCase);
        var pins = transport.Resolve.Where(Pins).Select(r => r.Address).Distinct().ToList();
        var addresses = literal ? new[] { uri.Host } : pins.Count > 0 ? pins : ResolveAll(uri.Host, transport.AddressFamily);
        services.Log.Debug($"all-ips: {uri.Host} -> {string.Join(", ", addresses)}");

        var rows = new List<(string Address, ApiResponse Response)>();
        // One entry-set per address — the honest record of what --all-ips actually performed.
        var harEntries = harPath is not null ? new List<HarEntry>() : null;
        foreach (var address in addresses)
        {
            var pinned = literal
                ? transport
                : transport with { Resolve = [new ResolveOverride(uri.Host, uri.Port, address), .. transport.Resolve.Where(r => !Pins(r))] };
            var response = services.Client.SendAsync(request, cert, transport: pinned,
                trustServerCertificate: trustServerCertificate,
                cookies: cookies, cancellationToken: services.Cancel).GetAwaiter().GetResult();
            rows.Add((address, response));
            harEntries?.AddRange(HarWriter.FromExchangeWithRedirects(request, response, harIncludeSecrets));
            LogErrorChain(response.Error, services);
            if (showRedirects && response.Redirects.Count > 0)
                stderr.WriteLine($"{address}:\n{OutputText.RedirectLines(response.Redirects)}");
            if (corsOrigin is not null && response.Error is null)
                foreach (var line in CorsLines(corsOrigin, request, response)) stderr.WriteLine($"{address}: {line}");
        }

        int width = rows.Max(r => r.Address.Length);
        foreach (var (address, r) in rows)
            stdout.WriteLine(
                $"{address.PadRight(width)}  {(r.Error is null ? r.StatusCode?.ToString() ?? "—" : "ERR"),4}  " +
                $"{r.Elapsed.TotalMilliseconds,6:F0} ms  {OutputText.Size(r.Body.LongLength),9}" +
                (r.Error is not null ? $"  ({r.Error.Message})" : ""));
        int responded = rows.Count(r => r.Response.Error is null);
        stdout.WriteLine($"----\n{rows.Count} address{(rows.Count == 1 ? "" : "es")} · " +
                         $"{responded} responded · {rows.Count - responded} failed");

        bool harLost = harPath is not null && harEntries is not null && !HarOutput.Write(harPath, harEntries, harVersion, stderr, quiet);

        // A comparison run succeeds when any address answered; --fail keeps its own meaning on top.
        if (!saveJar() || responded == 0 || harLost) return ExitCodes.Failure;
        if (fail && rows.Any(r => r.Response.StatusCode is >= 400)) return ExitCodes.Failure;
        return ExitCodes.Ok;
    }

    /// <summary>The creator version written into a captured HAR document — the same idiom as
    /// <c>certapi --version</c>: the assembly's informational version with any <c>+build</c>
    /// metadata stripped.</summary>
    /// <summary>Write the byte transcript where it was asked for. To a file when named — a large
    /// exchange is easier to read in an editor — and otherwise to stdout with the response, since
    /// the transcript IS the output the user asked for.</summary>
    /// <returns>False when the file it was asked for in could not be written.</returns>
    private static bool WriteWire(WireLog log, string? file, bool includeSecrets, bool frames,
                                  TextWriter stdout, TextWriter stderr)
    {
        if (log.Chunks.Count == 0)
        {
            stderr.WriteLine("note: there is no wire transcript: no connection was made, so no bytes were exchanged");
            return true;
        }
        string rendered = frames ? log.RenderFrames(includeSecrets) : log.Render(includeSecrets);
        if (file is null) { stdout.Write(rendered); return true; }
        try
        {
            File.WriteAllText(file, rendered);
            stderr.WriteLine($"wrote the wire transcript to {file}");
            return true;
        }
        catch (Exception ex)
        {
            stderr.WriteLine("error: could not write the wire transcript: " + ex.Message);
            return false;
        }
    }

    /// <summary>--pretty. To a console a binary body's hex dump covers its first 64 KB, and
    /// formatted text is cut at 1 MB; anywhere else all of it is written.</summary>
    private static void WritePretty(ApiResponse response, bool consoleLimits, TextWriter stdout, TextWriter stderr, Stream bodyOut)
    {
        // A NUL never parses as JSON or XML, so the formatter would dump this as hex: dump only
        // what will be shown instead of building the whole dump (several times the body) first.
        if (consoleLimits && response.Body.Length > ConsoleBody.MaxHexBytes && ConsoleBody.HasNul(response.Body))
        {
            stdout.Write(ResponseFormatter.HexDump(response.Body[..ConsoleBody.MaxHexBytes]));
            stderr.WriteLine($"note: the console shows the first 64 KB of this {OutputText.Size(response.Body.LongLength)} " +
                             "binary body as hex. -o <file> saves all of it.");
            return;
        }
        // Formatting a body this large would take a while only to show its first megabyte.
        if (consoleLimits && response.Body.Length > ConsoleBody.MaxFormatBytes)
        {
            if (ConsoleBody.LooksBinary(response.Body, response.ContentType))
            {
                stderr.WriteLine($"note: the body is binary ({OutputText.Size(response.Body.LongLength)}), so it was not printed " +
                                 "to the console. -o <file> saves it; -o - prints it here anyway.");
                return;
            }
            stdout.Flush();
            bodyOut.Write(response.Body, 0, ConsoleBody.CutAt(response.Body, ConsoleBody.MaxBytes));
            bodyOut.Flush();
            stdout.WriteLine();
            stderr.WriteLine($"note: this {OutputText.Size(response.Body.LongLength)} body is too large to format on the console; " +
                             "the first 1 MB is shown as received. -o <file> saves all of it; -o - --pretty formats all of it here.");
            return;
        }
        // A JSON body that is not going to a console is written as it is formatted, in chunks,
        // rather than built into one string first — several times the body's size for a big one.
        byte[] utf8 = ResponseCharset.ToUtf8(response.Body, response.ContentType);
        if (!consoleLimits && ResponseFormatter.TriesJsonFirst(response) && ResponseFormatter.IsWellFormedJson(utf8))
        {
            using (var chunks = new TextWriterBufferWriter(stdout))
                ResponseFormatter.TryWriteJson(utf8, chunks);
            stdout.WriteLine();
            return;
        }
        string text = new ResponseFormatter().Format(response).Text;
        if (consoleLimits && text.Length > ConsoleBody.MaxBytes)
        {
            int cut = ConsoleBody.MaxBytes;
            if (char.IsHighSurrogate(text[cut - 1])) cut--;
            stdout.WriteLine(text[..cut]);
            stderr.WriteLine("note: the console shows the first 1 MB of the formatted body. " +
                             "-o <file> saves the body; -o - --pretty prints all of it here.");
            return;
        }
        stdout.WriteLine(text);
    }

    private static string HarCreatorVersion() => CliApp.ProductVersion;

    private static IReadOnlyList<string> ResolveAll(string host, AddressFamilyPreference family)
    {
        System.Net.IPAddress[] found;
        try { found = System.Net.Dns.GetHostAddresses(host); }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ArgumentException)
        { throw new CliDataException($"Could not resolve {host}: {ex.Message}"); }
        if (found.Length == 0) throw new CliDataException($"Could not resolve {host}: no addresses.");
        if (family != AddressFamilyPreference.Any)
        {
            bool v4 = family == AddressFamilyPreference.IPv4;
            found = Array.FindAll(found, a => (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) == v4);
            if (found.Length == 0) throw new CliDataException($"{host} has no {(v4 ? "IPv4" : "IPv6")} address.");
        }
        return found.Select(a => a.ToString()).ToList();
    }

    /// <summary>Like <see cref="CliWorkspace.Load"/>, but a missing explicit workspace file yields an
    /// empty workspace instead of an error — --capture is allowed to create the file on save. A
    /// corrupt *live* state (no --workspace given) is tolerated:
    /// warn on stderr and start fresh, rather than failing every plain send. An explicit --workspace
    /// keeps its current behavior — a corrupt file the caller named is a data error.</summary>
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    private static AppState LoadWorkspaceLightOrEmpty(string? workspace, CliServices services, TextWriter stderr)
    {
        string path = workspace ?? services.LiveStatePath;
        if (!WorkspaceStore.Exists(path)) return new AppState();
        try
        {
            return WorkspaceStore.LoadLightFrom(path);
        }
        catch (Exception ex)
        {
            if (workspace is not null)
                throw new CliDataException($"Could not read '{workspace}': {ex.Message}");
            string? kept = AppState.PreserveUnreadable(services.LiveStatePath);
            stderr.WriteLine($"warning: could not read the live state ({ex.Message}) — continuing without saved tokens/environments" +
                             (kept is null ? "" : $"; the file was kept as {kept}"));
            return new AppState();
        }
    }

    private static int PrintDryRun(
        ApiRequest request,
        System.Security.Cryptography.X509Certificates.X509Certificate2? cert,
        TransportOptions transport,
        bool json,
        TextWriter stdout)
    {
        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteBoolean("dryRun", true);
                w.WriteString("method", request.Method.Method);
                w.WriteString("url", MarkdownSecrets.RedactUrl(request.Url));
                w.WriteStartArray("headers");
                foreach (var h in request.Headers)
                {
                    w.WriteStartObject();
                    w.WriteString("name", h.Key);
                    w.WriteString("value", SecretHeaders.MaskValue(h.Key, h.Value));
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                CliJson.WriteNullableString(w, "contentType", request.ContentType);
                w.WriteNumber("bodyBytes", request.BodyBytes?.Length ?? (request.Body is null ? 0 : Encoding.UTF8.GetByteCount(request.Body)));
                if (cert is null) w.WriteNull("certificate");
                else
                {
                    w.WriteStartObject("certificate");
                    w.WriteString("subject", cert.Subject);
                    w.WriteString("thumbprint", cert.Thumbprint);
                    w.WriteEndObject();
                }
                w.WriteString("transport", DescribeTransport(transport));
                w.WriteBoolean("proxyWillBeUsed", ApiClient.ProxyWillBeUsed(request.Url, transport));
                w.WriteEndObject();
            }));
            return ExitCodes.Ok;
        }

        stdout.WriteLine($"[dry-run] {request.Method} {MarkdownSecrets.RedactUrl(request.Url)}");
        stdout.WriteLine($"  certificate : {(cert is null ? "(none)" : $"{cert.Subject} ({cert.Thumbprint})")}");
        stdout.WriteLine($"  transport   : {DescribeTransport(transport)}");
        stdout.WriteLine($"  proxy       : {(ApiClient.ProxyWillBeUsed(request.Url, transport) ? "yes" : "direct")}");
        foreach (var h in request.Headers)
        {
            string val = SecretHeaders.MaskValue(h.Key, h.Value);
            stdout.WriteLine($"  header      : {h.Key}: {val}");
        }
        if (request.ContentType is not null)
            stdout.WriteLine($"  content-type: {request.ContentType}");
        if (request.Body is not null)
            stdout.WriteLine($"  body        : {request.Body.Length} chars");
        else if (request.BodyBytes is not null)
            stdout.WriteLine($"  body        : {request.BodyBytes.Length} bytes (binary)");
        else if (request.Parts is { Count: > 0 } parts)
            stdout.WriteLine($"  multipart   : {parts.Count} part(s)");
        return ExitCodes.Ok;
    }

    private static int WatchLoop(
        ApiRequest request,
        System.Security.Cryptography.X509Certificates.X509Certificate2? cert,
        TransportOptions transport,
        System.Net.CookieContainer cookieJar,
        Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trustCert,
        TimeSpan interval,
        string? selectPath,
        bool rawSelect,
        string? corsOrigin,
        Func<bool> saveJar,
        TextWriter stdout,
        TextWriter stderr,
        CliServices services)
    {
        string verdict = "";
        bool jarSaved = true;
        while (!services.Cancel.IsCancellationRequested && !OutputReader.HasGone(stdout))
        {
            var response = services.Client.SendAsync(request, cert,
                transport: transport,
                trustServerCertificate: trustCert,
                cookies: cookieJar, wireLog: null, cancellationToken: services.Cancel).GetAwaiter().GetResult();
            string stamp = DateTime.Now.ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
            if (selectPath is not null && response.Error is null &&
                TrySelectJsonPath(ResponseCharset.ToUtf8(response.Body, response.ContentType), selectPath, rawSelect, out string val, out _))
            {
                stdout.WriteLine($"[{stamp}] {OutputText.MetaLine(response)}  =>  {val}");
            }
            else
            {
                stdout.WriteLine($"[{stamp}] {OutputText.MetaLine(response)}");
            }
            stdout.Flush();
            // Said again only when it is another one.
            if (corsOrigin is not null && response.Error is null &&
                string.Join('\n', CorsLines(corsOrigin, request, response)) is var judged && judged != verdict)
                stderr.WriteLine(verdict = judged);
            // One that cannot be written is told once.
            jarSaved = jarSaved && saveJar();
            try { Task.Delay(interval, services.Cancel).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { break; }
        }
        return jarSaved ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static bool TrySelectJsonPath(byte[] body, string path, bool raw, out string value, out string? error)
    {
        value = "";
        error = null;
        try
        {
            ReadOnlyMemory<byte> mem = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
                ? body.AsMemory(3)
                : body.AsMemory();
            using var doc = JsonDocument.Parse(mem);
            var found = JsonPath.Evaluate(doc.RootElement, path);
            if (found is not { } el)
            {
                error = "path not found in JSON response.";
                return false;
            }
            value = raw && el.ValueKind == JsonValueKind.String
                ? (el.GetString() ?? "")
                : el.GetRawText();
            return true;
        }
        catch (JsonException ex)
        {
            error = $"response body is not valid JSON ({ex.Message}).";
            return false;
        }
    }

    /// <summary>The workspace, or an empty one when there is none. A live state whose contents cannot
    /// be parsed also becomes an empty one, after a copy is kept. <paramref name="toSave"/>: the result
    /// will be written over the file, so a file that is only out of reach for now (another program
    /// holds it open, or access was denied) is an error. An empty workspace saved over it would
    /// erase everything it holds.</summary>
    private static AppState LoadWorkspaceOrEmpty(string? workspace, CliServices services, TextWriter stderr, bool toSave = false)
    {
        if (workspace is not null && !WorkspaceStore.Exists(workspace)) return new AppState();
        TextWriter? warn = toSave ? null : stderr;   // the load at the start of the send has said it
        if (workspace is null)
        {
            try { return CliWorkspace.Load(null, services.LiveStatePath, warn); }
            catch (CliDataException ex) when (!toSave || ex.InnerException is not (IOException or UnauthorizedAccessException))
            {
                // A captured token is saved back after the send; that save must not replace the
                // workspace it could not read, so a copy of it is kept first.
                string? kept = AppState.PreserveUnreadable(services.LiveStatePath);
                stderr.WriteLine($"warning: could not read the live state ({ex.Message}) — continuing without saved tokens/environments" +
                                 (kept is null ? "" : $"; the file was kept as {kept}"));
                return new AppState();
            }
        }
        return CliWorkspace.Load(workspace, services.LiveStatePath, warn);
    }

    /// <summary>--query name=value pairs; a pair without '=' is a name with an empty value.</summary>
    internal static List<KeyValuePair<string, string>> ParseQuery(IEnumerable<string> specs)
    {
        var pairs = new List<KeyValuePair<string, string>>();
        foreach (var raw in specs)
        {
            int eq = raw.IndexOf('=');
            if (eq == 0) throw new CliUsageException($"--query expects name=value, got '{raw}'.");
            pairs.Add(eq < 0 ? new(raw, "") : new(raw[..eq], raw[(eq + 1)..]));
        }
        return pairs;
    }

    /// <summary>The --json result envelope. Written field by field with a <see cref="Utf8JsonWriter"/>
    /// rather than serialized from dictionaries and anonymous objects: the reflection serializer cost
    /// about 25 ms of every `send --json` before it wrote a byte. The output is the same text the
    /// serializer produced — the same names, order, escaping and number forms (a test holds the two
    /// side by side).</summary>
    /// <param name="shown">The body to write instead of the one that came.</param>
    internal static string BuildEnvelope(ApiResponse r, bool includeBody, IReadOnlyList<string>? notes = null,
                                         DiffResult? diff = null, PhaseTimings? timing = null, byte[]? shown = null)
    {
        byte[] body = shown ?? r.Body;
        bool binary = false;
        string? text = null;
        if (includeBody && r.Error is null)
        {
            binary = !System.Text.Unicode.Utf8.IsValid(body) || body.AsSpan().IndexOf("\uFFFD"u8) >= 0;
            if (!binary) text = Encoding.UTF8.GetString(body);
        }

        var buffer = new ArrayBufferWriter<byte>(Math.Max(1024, (text?.Length ?? 0) + (binary ? body.Length * 4 / 3 : 0) + 1024));
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            static void Str(Utf8JsonWriter w, string name, string? value)
            {
                if (value is null) w.WriteNull(name); else w.WriteString(name, value);
            }
            static void Num(Utf8JsonWriter w, string name, double? value)
            {
                if (value is { } v) w.WriteNumber(name, v); else w.WriteNull(name);
            }

            w.WriteStartObject();
            if (r.StatusCode is { } status) w.WriteNumber("status", status); else w.WriteNull("status");
            Str(w, "reasonPhrase", r.ReasonPhrase);
            w.WriteNumber("elapsedMs", Math.Round(r.Elapsed.TotalMilliseconds));
            Str(w, "contentType", r.ContentType);
            w.WriteNumber("sizeBytes", r.Body.LongLength);

            // One entry per name, in order of first appearance, case-insensitively; a name sent
            // more than once is an array of its values.
            w.WriteStartObject("headers");
            var seen = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            var order = new List<string>();
            foreach (var h in r.Headers)
            {
                if (!seen.TryGetValue(h.Key, out var values)) { seen[h.Key] = values = []; order.Add(h.Key); }
                values.Add(h.Value);
            }
            foreach (var name in order)
            {
                var values = seen[name];
                if (values.Count == 1) w.WriteString(name, values[0]);
                else
                {
                    w.WriteStartArray(name);
                    foreach (var v in values) w.WriteStringValue(v);
                    w.WriteEndArray();
                }
            }
            w.WriteEndObject();

            Str(w, "tlsProtocol", r.Connection?.TlsProtocol);
            w.WriteBoolean("clientCertPresented", r.Connection?.ClientCertificateSent ?? false);
            // Enum .ToString() here matches how error.kind is rendered, so a consumer parses one
            // consistent style rather than two.
            Str(w, "revocationMode", r.Connection?.RevocationMode.ToString());
            Str(w, "revocationStatus", r.Connection?.RevocationStatus.ToString());
            // kind/message keep the shape existing consumers already parse; socketError and the
            // flattened InnerException chain are additive, and null when the failure had neither.
            if (r.Error is null) w.WriteNull("error");
            else
            {
                w.WriteStartObject("error");
                w.WriteString("kind", r.Error.Kind.ToString());
                w.WriteString("message", r.Error.Message);
                Str(w, "socketError", r.Error.SocketErrorCode?.ToString());
                if (r.Error.Detail is null) w.WriteNull("detail");
                else
                {
                    w.WriteStartArray("detail");
                    foreach (var d in r.Error.Detail)
                    {
                        w.WriteStartObject();
                        w.WriteString("exceptionType", d.ExceptionType);
                        w.WriteString("message", d.Message);
                        if (d.NativeErrorCode is { } code) w.WriteNumber("nativeErrorCode", code); else w.WriteNull("nativeErrorCode");
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                }
                w.WriteEndObject();
            }

            // Only when something was actually followed: adding "redirects": [] to every envelope
            // would churn the output of every existing user for nothing.
            if (r.Redirects.Count > 0)
            {
                w.WriteStartArray("redirects");
                foreach (var h in r.Redirects)
                {
                    w.WriteStartObject();
                    w.WriteNumber("status", h.StatusCode);
                    w.WriteString("from", h.From);
                    w.WriteString("to", h.To);
                    w.WriteBoolean("authorizationDropped", h.AuthorizationDropped);
                    w.WriteBoolean("schemeDowngrade", h.SchemeDowngrade);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            // Only when a retry actually happened, for the same reason.
            if (r.Attempts > 1) w.WriteNumber("attempts", r.Attempts);
            // Only with --timing: milliseconds per phase, null for a phase that did not happen.
            if (timing is not null)
            {
                static double? Ms(TimeSpan? t) => t is { } v ? Math.Round(v.TotalMilliseconds, 1) : null;
                w.WriteStartObject("timing");
                Num(w, "dnsMs", Ms(timing.Dns));
                Num(w, "connectMs", Ms(timing.Connect));
                Num(w, "tlsMs", Ms(timing.Tls));
                Num(w, "waitMs", Ms(timing.Wait));
                Num(w, "firstByteMs", Ms(timing.FirstByte));
                Num(w, "downloadMs", Ms(timing.Download));
                Num(w, "totalMs", Ms(timing.Total));
                w.WriteBoolean("reused", timing.Reused);
                w.WriteNumber("requests", timing.Requests);
                w.WriteEndObject();
            }
            if (diff is not null)
            {
                w.WriteStartObject("diff");
                w.WriteBoolean("identical", diff.Identical);
                Num(w, "statusBefore", diff.StatusBefore);
                Num(w, "statusAfter", diff.StatusAfter);
                w.WriteStartArray("headers");
                foreach (var h in diff.Headers)
                {
                    w.WriteStartObject();
                    w.WriteString("name", h.Name);
                    Str(w, "before", h.Before);
                    Str(w, "after", h.After);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("body");
                foreach (var b in diff.Body)
                {
                    w.WriteStartObject();
                    w.WriteString("path", b.Path);
                    w.WriteString("kind", b.Kind.ToString());
                    Str(w, "before", b.Before);
                    Str(w, "after", b.After);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }
            if (notes is { Count: > 0 })
            {
                w.WriteStartArray("notes");
                foreach (var n in notes) w.WriteStringValue(n);
                w.WriteEndArray();
            }
            if (includeBody && r.Error is null)
            {
                if (binary) w.WriteString("bodyBase64", Convert.ToBase64String(body));
                else w.WriteString("body", text);
                // Only when a cap cut the body, so every other envelope keeps its shape.
                if (r.BodyTruncated) w.WriteBoolean("truncated", true);
            }
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }
}
