using System.Buffers;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class SendCommand
{
    public static string Help => HelpText.For("send");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services) =>
        Run(args, stdout, stderr, bodyOut, services, responseChecks: null);

    /// <param name="responseChecks">Assertions decided from the response itself — `call` uses this
    /// to check a body against the schema documented for the status that actually came back.</param>
    /// <param name="curl">What `certapi curl` read from its command line that has no option here.</param>
    /// <param name="checkValues">Given what fills in {{variables}}, refuses the values it cannot use.</param>
    internal static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services,
        Func<ApiResponse, IEnumerable<AssertionRule>>? responseChecks, CurlBody? curl = null, Action<Func<string, string>>? checkValues = null)
    {
        // ---- bind options ----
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
        string? userAgent = args.Value("--user-agent");
        string? corsOrigin = args.Value("--origin");
        var querySpecs = args.Values("--query");
        var headers = args.Values("-H", "--header");
        string? referer = args.Value("-e", "--referer");
        if (referer is not null) headers.Add("Referer: " + referer);
        // curl's --data-binary is -d here (a file that is not text already goes byte for byte). Read
        // by send alone rather than aliased: run's --data is an iteration file, not a body.
        string? data = args.Value("-d", "--data", "--data-binary");
        // curl's --data-raw: the body exactly as written, with no @file reading.
        string? dataRaw = args.Value("--data-raw");
        if (dataRaw is not null && data is not null) throw new CliUsageException("-d/--data and --data-raw are mutually exclusive.");
        string? dataFile = args.Value("--data-file");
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
        bool dataIsLiteral = dataRaw is not null;
        if (dataRaw is not null) data = dataRaw;
        var urlencodeSpecs = args.Values("--data-urlencode");
        var cookieSpecs = args.Values("--cookie");
        string? maxFilesizeRaw = args.Value("--max-filesize");
        string? rangeSpec = args.Value("--range");
        string? continueAt = args.Value("--continue-at");
        string? writeOut = args.Value("--write-out");
        var formSpecs = args.Values("-F", "--form");
        string? graphql = args.Value("--graphql");
        string? gqlVars = args.Value("--gql-variables");
        // A body — -d, --data-file, -F, --graphql — implies a POST unless a method is given
        // explicitly (curl's behaviour). A GET with a body is what servers refuse or ignore.
        string method = methodOpt ?? (data is not null || dataFile is not null || urlencodeSpecs.Count > 0 || formSpecs.Count > 0 || graphql is not null || curl is { HasBody: true } ? "POST" : "GET");
        string? contentType = args.Value("--content-type");
        string? bearer = args.Value("--bearer");
        string? basic = args.Value("--basic");
        bool digest = args.Flag("--digest");
        string? sigv4 = args.Value("--aws-sigv4");
        string? hmacSecret = args.Value("--hmac");
        string? hmacSign = args.Value("--hmac-sign");
        string? hmacHeader = args.Value("--hmac-header");
        var hmacSet = args.Values("--hmac-set");
        string? hmacAlg = args.Value("--hmac-alg");
        string? hmacEncoding = args.Value("--hmac-encoding");
        string? hmacKeyId = args.Value("--hmac-key-id");
        string? hmacSecretEncoding = args.Value("--hmac-secret-encoding");
        string? httpSignature = args.Value("--http-signature");
        string? hmacComponents = args.Value("--hmac-components");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        // A switch rather than a plain flag: a profile's `insecure: true` applies when nothing is
        // typed, and --no-insecure undoes it for one run.
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? timeoutRaw = args.Value("--timeout") ?? services.Profile?.Timeout?.ToString();
        var timeout = timeoutRaw is null ? TimeSpan.FromSeconds(100) : TransportFlags.Seconds(timeoutRaw, "--timeout");
        string? envName = args.Value("--env");
        var varOverrides = args.Values("--var");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool strictVars = args.Flag("--strict-vars");
        bool warm = args.Flag("--warm") || string.Equals(services.Environment("CERTAPI_WARM"), "1", StringComparison.Ordinal);
        string? warmPipe = args.Value("--warm-pipe");
        string? outFile = Discarded(args.Value("-o", "--output"));
        string? dumpHeaderFile = Discarded(args.Value("-D", "--dump-header"));
        bool includeTyped = args.Flag("--include"), include = includeTyped || head;
        bool pretty = args.Flag("--pretty");
        string? selectPath = args.Value("--select");
        bool rawSelect = args.Flag("--raw");
        bool json = args.Flag("--json");
        bool fail = args.Flag("--fail");
        string? maxSizeRaw = args.Value("--max-size");
        bool quiet = args.Flag("-q", "--quiet");
        bool dryRun = args.Flag("--dry-run");
        string? untilExpr = args.Value("--until");
        string? intervalRaw = args.Value("--interval");
        string? maxWaitRaw = args.Value("--max-wait");
        string? watchRaw = args.Value("--watch");
        // curl's -S/--show-error (errors are always shown here) and -#/--progress-bar (there is no
        // progress meter): accepted so a pasted command runs, and change nothing.
        args.Flag("-S", "--show-error");
        args.Flag("-#", "--progress-bar");
        bool remoteName = args.Flag("-O", "--remote-name");
        string? urlOption = args.Value("--url");
        var captureSpecs = args.Values("--capture");
        var assertSpecs = args.Values("--assert");
        bool noAutoToken = args.Flag("--no-auto-token");
        string? cookieJarPath = args.Value("--cookie-jar");
        bool windowsAuth = args.Flag("--windows-auth", "--ntlm", "--negotiate");
        string? winUser = args.Value("--windows-user");
        string? winPass = args.Value("--windows-password");
        var transportOverrides = TransportFlags.Parse(args, out bool showRedirects, environment: services.Environment, services.Profile);
        bool allIps = args.Flag("--all-ips");
        string? diffBaseline = args.Value("--diff");
        bool diffFail = args.Flag("--diff-fail");
        var diffIgnorePaths = args.Values("--diff-ignore");
        var diffIgnoreHeaders = args.Values("--diff-ignore-header");
        string? harPath = args.Value("--har");
        bool harIncludeSecrets = args.Flag("--har-include-secrets");
        string? cassettePath = args.Value("--cassette");
        bool wire = args.Flag("--wire");
        string? wireFile = args.Value("--wire-file");
        bool wireIncludeSecrets = args.Flag("--wire-include-secrets");
        bool frames = args.Flag("--frames");
        bool timing = args.Flag("--timing");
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
        var cert = CliCert.Resolve(args, store, services, stderr, services.Environment, out var certOrigin);
        // The daemon does not take a certificate from a file, so that request is sent from here.
        if (cert is not null && (https || (warm && certOrigin?.File is not null))) WarmUp.Certificates(cert);

        var positionals = args.Positionals();
        if (urlOption is not null && positionals.Count == 0) positionals = new List<string> { urlOption };
        else if (urlOption is not null) throw new CliUsageException("The URL was given twice: as --url and as an argument.");
        if (positionals.Count != 1) throw new CliUsageException(Help);
        string url = positionals[0];
        if (getWithData && urlencodeSpecs.Count > 0)
        {
            // As curl: --data-urlencode parts join the -d data on the query string.
            string encodedParts = string.Join("&", urlencodeSpecs.Select(UrlEncodedPart));
            getQuery = getQuery is null ? encodedParts : getQuery + "&" + encodedParts;
            urlencodeSpecs.Clear();
        }
        if (getQuery is not null)
        {
            int hash = url.IndexOf('#');
            string fragment = hash >= 0 ? url[hash..] : "";
            string bare = hash >= 0 ? url[..hash] : url;
            url = bare + (bare.Contains('?') ? "&" : "?") + getQuery + fragment;
        }
        if (remoteName)
        {
            if (outFile is not null) throw new CliUsageException("-O names the file after the URL, so it cannot be combined with -o.");
            string last = Uri.TryCreate(url, UriKind.Absolute, out var parsedUrl) ? Uri.UnescapeDataString(parsedUrl.AbsolutePath.TrimEnd('/')) : "";
            last = last[(last.LastIndexOf('/') + 1)..];
            if (last.Length == 0 || last.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new CliUsageException($"-O needs a URL that ends in a file name; {url} does not. Use -o <file>.");
            outFile = last;
        }

        var captureRules = new List<CaptureRule>();
        foreach (var raw in captureSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"--capture expects var=path, got '{raw}'.");
            string variable = raw[..eq].Trim();
            if (variable.Length == 0) throw new CliUsageException($"--capture needs a variable name, got '{raw}'.");
            string path = raw[(eq + 1)..];
            bool header = path.StartsWith("header:", StringComparison.OrdinalIgnoreCase);
            captureRules.Add(new CaptureRule
            {
                Variable = variable,
                Source = header ? CaptureSource.Header : CaptureSource.Body,
                Path = header ? path["header:".Length..] : path
            });
        }

        // Ad-hoc response assertions (--assert). The specs were consumed above (before Positionals);
        // parse them here so a bad expression is a clean usage error before anything is sent.
        var assertRules = new List<AssertionRule>();
        foreach (var raw in assertSpecs)
        {
            try { assertRules.Add(AssertionParser.Parse(raw)); }
            catch (FormatException ex) { throw new CliUsageException($"--assert: {ex.Message}"); }
        }
        if (urlencodeSpecs.Count > 0 && (dataFile is not null || formSpecs.Count > 0 || graphql is not null))
            throw new CliUsageException("--data-urlencode builds a form body; it cannot be combined with --data-file, -F or --graphql (it can join -d, as in curl).");
        if (continueAt is not null && (outFile is null || outFile == "-"))
            throw new CliUsageException("-C/--continue-at resumes a download into a file: give -o <file>.");
        if (continueAt is not null && selectPath is not null)
            throw new CliUsageException("-C/--continue-at continues the file with the response itself, and --select writes one value of it: give one.");
        if (continueAt is not null && rangeSpec is not null)
            throw new CliUsageException("-C/--continue-at and --range both set the Range header: give one.");
        long? maxFilesize = null;
        if (maxFilesizeRaw is not null)
        {
            if (ServeCommand.ParseSize(maxFilesizeRaw) is not { } cap || cap <= 0)
                throw new CliUsageException($"--max-filesize expects a size such as 500k or 10m, got '{maxFilesizeRaw}'.");
            maxFilesize = cap;
        }
        var writeOutTemplate = writeOut is null ? null : WriteOut.Load(writeOut);
        if (data is not null && dataFile is not null)
            throw new CliUsageException("-d/--data and --data-file are mutually exclusive.");
        if ((formSpecs.Count > 0 || curl?.Parts is not null) && (data is not null || dataFile is not null || curl?.Bytes is not null))
            throw new CliUsageException("-F/--form (multipart) and -d/--data are mutually exclusive.");
        if (graphql is not null && (data is not null || dataFile is not null || formSpecs.Count > 0))
            throw new CliUsageException("--graphql cannot be combined with -d/--data or -F/--form.");
        if (bearer is not null && basic is not null)
            throw new CliUsageException("--bearer and --basic are mutually exclusive.");
        if (rawSelect && selectPath is null)
            throw new CliUsageException("--raw only applies together with --select <path>.");
        if (untilExpr is not null && watchRaw is not null)
            throw new CliUsageException("--until and --watch are mutually exclusive.");
        if ((intervalRaw is not null || maxWaitRaw is not null) && untilExpr is null && watchRaw is null)
            throw new CliUsageException("--interval and --max-wait only apply with --until or --watch.");
        long? maxSizeBytes = null;
        if (maxSizeRaw is not null)
        {
            if (!long.TryParse(maxSizeRaw, out long ms) || ms < 0)
                throw new CliUsageException($"--max-size expects a non-negative integer number of bytes, got '{maxSizeRaw}'.");
            maxSizeBytes = ms;
        }
        AssertionRule? untilRule = null;
        if (untilExpr is not null)
        {
            try { untilRule = AssertionParser.Parse(untilExpr); }
            catch (FormatException ex) { throw new CliUsageException($"--until: {ex.Message}"); }
        }
        double pollIntervalSec = 2.0;
        if (watchRaw is not null)
        {
            if (!double.TryParse(watchRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double ws) || ws <= 0)
                throw new CliUsageException($"--watch expects a positive number of seconds, got '{watchRaw}'.");
            pollIntervalSec = ws;
        }
        if (intervalRaw is not null)
        {
            if (!double.TryParse(intervalRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double iv) || iv <= 0)
                throw new CliUsageException($"--interval expects a positive number of seconds, got '{intervalRaw}'.");
            pollIntervalSec = iv;
        }
        double maxWaitSec = 60.0;
        if (maxWaitRaw is not null)
        {
            if (!double.TryParse(maxWaitRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double mw) || mw <= 0)
                throw new CliUsageException($"--max-wait expects a positive number of seconds, got '{maxWaitRaw}'.");
            maxWaitSec = mw;
        }
        bool anyHmacOption = hmacSign is not null || hmacHeader is not null || hmacSet.Count > 0 || hmacAlg is not null ||
            hmacEncoding is not null || hmacKeyId is not null || hmacSecretEncoding is not null || httpSignature is not null || hmacComponents is not null;
        if (anyHmacOption && hmacSecret is null)
            throw new CliUsageException("The --hmac-* and --http-signature options need the secret: give --hmac <secret>.");
        if (hmacSecret is not null && (digest || sigv4 is not null))
            throw new CliUsageException("--hmac and " + (digest ? "--digest" : "--aws-sigv4") + " are different schemes: give one.");
        if (hmacSecret is not null && httpSignature is null && hmacSign is null)
            throw new CliUsageException("--hmac needs --hmac-sign <template> (or --http-signature rfc9421|cavage).");
        if (httpSignature is not null && (hmacSign is not null || hmacHeader is not null || hmacSet.Count > 0 || hmacEncoding is not null))
            throw new CliUsageException("--http-signature has its own format: --hmac-sign, --hmac-header, --hmac-set and --hmac-encoding are for template signing.");
        if (hmacComponents is not null && httpSignature is null)
            throw new CliUsageException("--hmac-components only applies with --http-signature.");
        if (digest && basic is null)
            throw new CliUsageException("--digest answers with the --basic user:password; give -u/--basic too.");
        if (digest && sigv4 is not null)
            throw new CliUsageException("--digest and --aws-sigv4 are different schemes: give one.");
        if ((digest || sigv4 is not null) && bearer is not null)
            throw new CliUsageException((digest ? "--digest" : "--aws-sigv4") + " and --bearer are mutually exclusive.");
        if ((digest || sigv4 is not null) && (windowsAuth || winUser is not null))
            throw new CliUsageException((digest ? "--digest" : "--aws-sigv4") + " and Windows auth both answer for the request: give one.");
        // --watch and --all-ips send more than once and print a line each time. Every option below
        // describes a single response, and leaving it out would hide a failed --assert or a file that
        // was never written.
        if (allIps && timing)
            throw new CliUsageException("--all-ips already prints a time per address; --timing describes a single request.");
        if (allIps || watchRaw is not null)
        {
            bool watching = watchRaw is not null;
            string? single =
                assertRules.Count > 0 ? "--assert" : captureRules.Count > 0 ? "--capture" : diffBaseline is not null ? "--diff"
                : json ? "--json" : remoteName ? "-O/--remote-name" : outFile is not null ? "-o/--output"
                : dumpHeaderFile is not null ? "-D/--dump-header" : writeOut is not null ? "-w/--write-out"
                : cassettePath is not null ? "--cassette" : wireFile is not null ? "--wire-file" : frames ? "--frames"
                : wire ? "--wire" : timing ? "--timing" : maxSizeRaw is not null ? "--max-size"
                : maxFilesizeRaw is not null ? "--max-filesize" : includeTyped ? "-i/--include" : pretty ? "--pretty"
                : !watching ? selectPath is not null ? "--select" : untilExpr is not null ? "--until" : null
                : fail ? "--fail" : harPath is not null ? "--har" : showRedirects ? "--show-redirects"
                : maxWaitRaw is not null ? "--max-wait" : allIps ? "--all-ips" : null;
            string repeated = watching ? "--watch sends again and again" : "--all-ips sends once per address";
            if (single is not null)
                throw new CliUsageException($"{repeated} and prints a line each time, so it cannot be combined with {single}.");
            if (responseChecks is not null)
                throw new CliUsageException($"{repeated} and does not check the answers against the document: add --no-validate.");
        }
        // A flag that silently does nothing is worse than an error, so the diff modifiers name
        // themselves rather than quietly evaporating when there is no baseline to modify.
        string? orphanDiffFlag =
            diffBaseline is not null ? null
            : diffFail ? "--diff-fail"
            : diffIgnorePaths.Count > 0 ? "--diff-ignore"
            : diffIgnoreHeaders.Count > 0 ? "--diff-ignore-header"
            : null;
        if (orphanDiffFlag is not null)
            throw new CliUsageException(
                $"{orphanDiffFlag} needs --diff <baseline> — there is nothing to compare against without it.");
        // --har's directory must exist before the first request, not merely before the write — a
        // typo shouldn't surface after a request already went out over the wire.
        if (harPath is not null)
        {
            var harDir = Path.GetDirectoryName(Path.GetFullPath(harPath));
            if (!Directory.Exists(harDir)) throw new CliUsageException($"--har directory does not exist: {harDir}");
        }
        if (cassettePath is not null)
        {
            var casDir = Path.GetDirectoryName(Path.GetFullPath(cassettePath));
            if (!Directory.Exists(casDir)) throw new CliUsageException($"--cassette directory does not exist: {casDir}");
        }
        RequireFolder("--dump-header", dumpHeaderFile);
        RequireFolder("--output", outFile);

        // Multipart form parts: "name=value" (text) or "name=@path" (file, optionally ";type=<ct>" and
        // ";filename=<name>").
        var parts = curl?.Parts ?? new List<MultipartPart>();
        foreach (var raw in formSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"-F expects name=value or name=@file, got '{raw}'.");
            string name = raw[..eq];
            string rest = raw[(eq + 1)..];
            if (rest.StartsWith('@'))
            {
                string spec = rest[1..];
                CurlForm? options = null;
                int semi = spec.IndexOf(";type=", StringComparison.OrdinalIgnoreCase);
                int named = spec.IndexOf(";filename=", StringComparison.OrdinalIgnoreCase);
                if (semi < 0 || (named >= 0 && named < semi)) semi = named;
                if (semi >= 0)
                {
                    try { options = CurlForm.FileOptions(spec[semi..], raw); }
                    catch (FormatException ex) { throw new CliUsageException(ex.Message); }
                    spec = spec[..semi];
                }
                if (!File.Exists(spec)) throw new CliDataException($"Form file not found: {spec}");
                parts.Add(new MultipartPart(name, null, spec, options?.ContentType, options?.FileName));
            }
            else parts.Add(new MultipartPart(name, rest, null));
        }
        // As in curl, -d @file reads the body from a file. A body that genuinely starts with '@'
        // goes in a file and is passed with --data-file, which never interprets its contents.
        // A file that is not UTF-8 text goes out as its exact bytes.
        var bodySource = (dataIsLiteral && data is not null ? new BodyFile(data, null) : BodyFile.FromDataOption(data))
            ?? (dataFile is null ? null : BodyFile.Read(dataFile, "--data-file"));
        string? body = bodySource?.Text;
        byte[]? bodyBytes = bodySource?.Bytes ?? curl?.Bytes;
        if (urlencodeSpecs.Count > 0)
        {
            if (bodyBytes is not null)
                throw new CliUsageException("--data-urlencode joins a text -d body; this one is binary.");
            string encoded = string.Join("&", urlencodeSpecs.Select(UrlEncodedPart));
            body = body is null ? encoded : body + "&" + encoded;
            contentType ??= "application/x-www-form-urlencoded";
        }
        if (bodyBytes is not null)
            services.Log.Debug($"body: {bodyBytes.Length} bytes of binary data, sent as they are ({{{{variables}}}} are not resolved in it)");

        // An explicit --workspace that doesn't exist is an error — unless --capture is
        // creating it (a capture write starts from an empty workspace).
        if (workspace is not null && captureRules.Count == 0 && !WorkspaceStore.Exists(workspace))
            throw new CliDataException($"Workspace not found: {workspace}");

        // ---- variables ----
        // Skip loading/decrypting the workspace when nothing in this send reads or writes it.
        // When we only read tokens/cookies/trust/environments (no capture rules and no known-good
        // diff), only those parts are read, and only this request's secrets are decrypted.
        bool needsWorkspace = workspace is not null || envName is not null || captureRules.Count > 0 ||
            !noAutoToken || !insecure ||
            string.Equals(diffBaseline, "known-good", StringComparison.OrdinalIgnoreCase);
        bool lightLoad = needsWorkspace && captureRules.Count == 0 &&
            !string.Equals(diffBaseline, "known-good", StringComparison.OrdinalIgnoreCase);
        var state = !needsWorkspace ? new AppState()
                  : lightLoad ? LoadWorkspaceLightOrEmpty(workspace, services, stderr)
                  : LoadWorkspaceOrEmpty(workspace, services, stderr);
        state.DecryptEnvironment(envName);
        var vars = CliWorkspace.BuildVars(state, envName, varOverrides);
        var unresolved = new List<string>();
        string R(string s)
        {
            var (resolved, missing) = VariableResolver.Resolve(s ?? "", vars);
            foreach (var m in missing) if (!unresolved.Contains(m)) unresolved.Add(m);
            return resolved;
        }

        assertRules = AssertionEvaluator.Resolve(assertRules, vars);
        if (untilRule is not null) untilRule = AssertionEvaluator.Resolve([untilRule], vars)[0];
        // It can never pass, so there is nothing to poll for.
        if (untilRule?.WithoutValue is { } untilMissing) throw new CliDataException($"--until: {untilMissing}.");

        checkValues?.Invoke(R);
        url = R(FillEncoded(url, R));
        if (querySpecs.Count > 0) url = RequestUrl.AppendQuery(url, ParseQuery(querySpecs).Select(kv => new KeyValuePair<string, string>(R(kv.Key), R(kv.Value))));
        var headerPairs = new List<KeyValuePair<string, string>>();
        // A Content-Type typed with -H describes the body, as in curl; the HTTP stack only takes it
        // from the body itself, so it becomes the body's type (--content-type still wins). Without a
        // body it stays a header.
        if (curl is { NoContentType: true }) contentType = "";
        if (contentType is null && (body is not null || bodyBytes is not null || graphql is not null) &&
            headers.LastOrDefault(h => h.TrimStart().StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase)) is { } typed)
        {
            contentType = R(typed[(typed.IndexOf(':') + 1)..].Trim());
            headers = headers.Where(h => !h.TrimStart().StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase)).ToList();
        }
        if (corsOrigin is not null)
        {
            corsOrigin = CorsCommand.NormalizeOrigin(corsOrigin);
            if (!headers.Any(h => h.TrimStart().StartsWith("Origin:", StringComparison.OrdinalIgnoreCase)))
                headerPairs.Add(new("Origin", corsOrigin));
        }
        // `--assert "cors <origin> …"` judges the answer for a page on that origin, so the request
        // comes from it.
        if (corsOrigin is null && !headers.Any(h => h.TrimStart().StartsWith("Origin:", StringComparison.OrdinalIgnoreCase)) &&
            AssertionEvaluator.CorsOrigin(assertRules, headerPairs) is { } assertedOrigin)
            headerPairs.Add(new("Origin", assertedOrigin));
        // As in curl, a User-Agent typed with -H wins over -A.
        if (userAgent is not null && !headers.Any(h => h.TrimStart().StartsWith("User-Agent:", StringComparison.OrdinalIgnoreCase)))
            headerPairs.Add(new("User-Agent", R(userAgent)));
        foreach (var raw in headers)
        {
            int colon = raw.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
            headerPairs.Add(new(R(raw[..colon].Trim()), R(raw[(colon + 1)..].Trim())));
        }
        // -b/--cookie: "name=value; …" as written, or a Netscape cookie file (curl's and browsers'
        // export format) whose cookies for this URL are sent.
        var cookieValues = new List<string>();
        foreach (var spec in cookieSpecs)
            // The file --cookie-jar names is read as a jar further down, and its cookies are sent from there.
            if (spec.Contains('=')) cookieValues.Add(R(spec));
            else if (cookieJarPath is null || !Path.GetFullPath(spec).Equals(Path.GetFullPath(cookieJarPath), StringComparison.OrdinalIgnoreCase))
                cookieValues.Add(NetscapeCookies.HeaderFor(spec, R(url), stderr));
        cookieValues.RemoveAll(string.IsNullOrEmpty);
        if (cookieValues.Count > 0) headerPairs.Add(new("Cookie", string.Join("; ", cookieValues)));
        long resumeFrom = 0;
        if (continueAt is not null)
        {
            if (continueAt == "-") resumeFrom = File.Exists(outFile!) ? new FileInfo(outFile!).Length : 0;
            else if (!long.TryParse(continueAt, out resumeFrom) || resumeFrom < 0)
                throw new CliUsageException($"-C/--continue-at expects a byte offset or -, got '{continueAt}'.");
            if (resumeFrom > 0) headerPairs.Add(new("Range", $"bytes={resumeFrom}-"));
        }
        if (rangeSpec is not null)
            headerPairs.Add(new("Range", rangeSpec.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase) ? rangeSpec : "bytes=" + rangeSpec));
        // As in curl, an Authorization typed with -H wins over --bearer and -u.
        bool typedAuthorization = headerPairs.Exists(IsAuthorization);
        if (bearer is not null && !typedAuthorization) headerPairs.Add(new("Authorization", "Bearer " + R(bearer)));
        WindowsAuthOptions? digestAuth = null;
        AwsSigV4Options? awsAuth = null;
        if (digest)
        {
            string pair = R(basic!);
            int colon = pair.IndexOf(':');
            digestAuth = WindowsAuthOptions.ForDigest(colon < 0 ? pair : pair[..colon], colon < 0 ? "" : pair[(colon + 1)..]);
        }
        else if (sigv4 is not null)
            awsAuth = SigV4Options(sigv4, basic is null ? null : R(basic), url, services.Environment);
        else if (basic is not null && !typedAuthorization) headerPairs.Add(new("Authorization",
            "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(R(basic)))));
        HmacOptions? hmacAuth = null;
        if (hmacSecret is not null)
        {
            var scheme = httpSignature?.ToLowerInvariant() switch
            {
                null => HmacScheme.Template,
                "rfc9421" or "9421" => HmacScheme.Rfc9421,
                "cavage" => HmacScheme.Cavage,
                _ => throw new CliUsageException($"--http-signature expects rfc9421 or cavage, got '{httpSignature}'.")
            };
            var settings = new HmacSettings
            {
                Scheme = scheme,
                Algorithm = hmacAlg ?? "sha256",
                SecretEncoding = hmacSecretEncoding ?? "utf8",
                StringToSign = hmacSign is null ? null : R(hmacSign),
                Header = hmacHeader ?? "X-Signature: {signature}",
                Encoding = hmacEncoding ?? "hex",
                AlsoSend = hmacSet.ToList(),
                Components = hmacComponents
            };
            hmacAuth = new HmacOptions(settings, R(hmacSecret), hmacKeyId is null ? null : R(hmacKeyId));
            if (hmacAuth.Problem() is { } hmacProblem) throw new CliUsageException(hmacProblem);
        }
        // These sign in through the Authorization header themselves: a profile's header or a stored token
        // in it would be judged in their place. A signature in another header goes beside a token.
        bool signsIn = digest || awsAuth is not null || windowsAuth || winUser is not null ||
            (hmacSecret is not null && (NamesAuthorization(hmacHeader) || hmacSet.Exists(NamesAuthorization)));
        // The profile's standing headers fill in behind whatever was typed: a name set here wins.
        if (services.Profile is { } sendProfile)
        {
            headerPairs = new List<KeyValuePair<string, string>>(sendProfile.WithStandingHeaders(headerPairs));
            if (signsIn && !typedAuthorization) headerPairs.RemoveAll(IsAuthorization);
        }
        if (body is not null) body = R(FillEncoded(body, R));
        string? resolvedGraphql = null;
        if (graphql is not null)
        {
            resolvedGraphql = R(graphql);
            try { body = GraphQL.BuildBody(resolvedGraphql, string.IsNullOrWhiteSpace(gqlVars) ? null : R(gqlVars)); }
            catch (System.Text.Json.JsonException ex)
            { throw new CliDataException($"--gql-variables must be a JSON object: {ex.Message}"); }
        }
        if (services.SafeMode && (SafeModePolicy.DescribeHttpBlock(method, resolvedGraphql) ?? SafeModePolicy.DescribeHttpBlock("GET", headerPairs)) is { } safeBlock)
            throw new CliUsageException(safeBlock);

        if (unresolved.Count > 0)
        {
            var tokens = string.Join(", ", unresolved.Select(u => "{{" + u + "}}"));
            if (strictVars) throw new CliDataException($"Unresolved variables: {tokens}");
            stderr.WriteLine($"warning: unresolved variables: {tokens}");
        }

        // ---- transport ----
        // Built once the URL is final, because whether a pinned address can be honoured depends on
        // whether *this* URL goes through a proxy. An unusable combination is a usage error here,
        // before any network contact, rather than a setting silently dropped on the floor.
        var transport = transportOverrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure });
        // One byte past the cap, so a body of exactly the cap is not mistaken for a bigger one.
        if (maxFilesize is { } fileCap) transport = transport with { MaxResponseBytes = fileCap + 1 };
        if (ApiClient.ValidateTransport(transport, url) is { } transportProblem)
            throw new CliUsageException(transportProblem);

        // ---- per-site server-certificate trust ----
        // A pinned thumbprint for this host lets the send through even without the blanket
        // --insecure bypass; --insecure (above) already trusts anything and is untouched.
        string host = TokenService.HostOf(url);
        Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trustCert = c =>
            c is not null && TrustService.IsTrustedHere(state, host, c);

        // ---- diff baseline ----
        // Resolved after the URL is fully variable-resolved but before anything goes over the wire:
        // a baseline that doesn't exist has to fail the command without making a network call.
        var diffOptions = diffBaseline is null ? null : new DiffOptions
        {
            IgnorePaths = diffIgnorePaths,
            // Added to the volatile defaults rather than replacing them: a user naming one noisy
            // header has said nothing about wanting Date and Set-Cookie compared from now on.
            IgnoreHeaders = diffIgnoreHeaders.Count == 0
                ? DiffOptions.DefaultIgnoredHeaders
                : DiffOptions.DefaultIgnoredHeaders.Concat(diffIgnoreHeaders).ToList(),
            CompareHeaderValues = true
        };
        var baseline = diffBaseline is null ? null : DiffBaseline.Resolve(diffBaseline, method, url, state, vars, transport.FollowRedirects);

        if (!noAutoToken) state.DecryptFor(url);
        if (lightLoad) CliWorkspace.ReportSecretWarnings(state, stderr);

        // ---- automatic session token ----
        if (!noAutoToken && !signsIn)
        {
            var used = TokenService.AutoAttach(state, url, headerPairs, out var expired);
            if (used is not null)
            {
                if (!quiet) stderr.WriteLine($"note: using captured token for {TokenService.HostOf(url)}");
                services.Log.Debug($"auto token attached for {used.Origin} ({used.Source})");
            }
            else if (expired is not null && !quiet)
            {
                stderr.WriteLine($"note: the captured token for {TokenService.HostOf(url)} has expired — sending without it");
            }
        }


        // ---- send ----
        var request = new ApiRequest
        {
            Method = new HttpMethod(method.ToUpperInvariant()),
            Url = url,
            Headers = headerPairs,
            Body = body,
            BodyBytes = bodyBytes,
            Parts = parts.Count > 0
                ? parts.Select(p => p with { Name = R(p.Name), Value = p.Value is null ? null : R(p.Value) }).ToList()
                : null,
            ContentType = body is not null ? (contentType ?? "application/json")
                        : bodyBytes is not null ? (contentType ?? "application/octet-stream") : null,
            WindowsAuth = winUser is not null ? WindowsAuthOptions.FromCredentials(winUser, winPass)
                       : windowsAuth ? new WindowsAuthOptions(true)
                       : digestAuth,
            AwsSigV4 = awsAuth,
            Hmac = hmacAuth,
            Timeout = timeout,
            KeepMethodOnRedirect = curl is { MethodGiven: true },
            KeepBodyOnRedirect = curl is { IsUpload: true }
        };
        services.Log.Debug($"{request.Method} {MarkdownSecrets.RedactUrl(request.Url)}");
        foreach (var h in headerPairs)
            services.Log.Debug($"header: {h.Key}: {SecretHeaders.MaskValue(h.Key, h.Value)}");
        services.Log.Debug(cert is null ? "certificate: none" : $"certificate: {cert.Subject} ({cert.Thumbprint})");
        services.Log.Debug($"timeout: {timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)} s · insecure: {insecure} · store: {store}");
        services.Log.Debug($"transport: {DescribeTransport(transport)}");
        foreach (var pin in transport.Resolve)
            services.Log.Debug($"resolve: {pin.Host}:{pin.Port} -> {pin.Address}");
        // Attach any browser-captured session cookies for this origin (honors --no-auto-token
        // and the workspace's AutoCookies switch).
        var cookieJar = CookieJarFile.NewContainer();
        if (!noAutoToken) CookieService.SeedContainer(state, url, cookieJar);
        List<CookieJarFile.StoredCookie> jarWas = [];
        bool jarLost = false;
        if (cookieJarPath is not null)
        {
            try { services.Log.Debug($"cookie jar: loaded {CookieJarFile.Load(cookieJarPath, cookieJar, out jarWas)} cookie(s) from {cookieJarPath}"); }
            catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
        }

        // After every response of --watch and --all-ips: an interrupted run keeps what it was given.
        bool SaveJar()
        {
            if (cookieJarPath is null) return true;
            try { CookieJarFile.SaveChanges(cookieJarPath, cookieJar, ref jarWas); return true; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeoutException)
            {
                stderr.WriteLine($"error: could not write --cookie-jar {cookieJarPath}: {ex.Message}");
                return false;
            }
        }

        string harVersion = HarCreatorVersion();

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
                trustCert, harPath, harIncludeSecrets, harVersion, quiet, corsOrigin, SaveJar);

        // The byte view works only where this product drives its own TLS: the direct path. A
        // proxied send lets the handler own the tunnel's TLS, and HTTP/3 runs QUIC inside the
        // handler — neither has a plaintext stream to tee. Saying so beats producing nothing.
        WireLog? wireLog = null;
        if (wire)
        {
            string? why = ApiClient.ProxyWillBeUsed(request.Url, transport)
                ? "the request goes through a proxy, which owns the tunnel's TLS"
                : transport.Version == HttpVersionMode.Http3
                    ? "HTTP/3 runs QUIC inside the HTTP handler"
                    : null;
            if (why is not null)
                stderr.WriteLine($"note: --wire cannot show the bytes here because {why}. " +
                                 "The request is sent normally; use --trace for what the stack reports.");
            else wireLog = new WireLog();
        }

        // --frames reads the capture as HTTP/2. Nothing forces the connection to be HTTP/2, and
        // quietly switching the protocol would change the very thing the user is measuring — so
        // say what to add rather than deciding for them.
        if (frames && transport.Version is not HttpVersionMode.Http2 and not HttpVersionMode.Auto)
            stderr.WriteLine("note: --frames reads HTTP/2 framing, but this request is pinned to " +
                             $"{transport.Version.ToString().ToUpperInvariant()}. Add --http2 to get frames.");

        PhaseTimings? phases;
        ApiResponse response;
        bool untilTimedOut = false;
        if (untilRule is not null)
        {
            var waitClock = System.Diagnostics.Stopwatch.StartNew();
            var deadline = TimeSpan.FromSeconds(maxWaitSec);
            var interval = TimeSpan.FromSeconds(pollIntervalSec);
            int attempt = 0;
            while (true)
            {
                attempt++;
                using (var timer = timing || writeOutTemplate?.NeedsTimes == true ? new PhaseTimer() : null)
                {
                    response = services.Client.SendAsync(request, cert,
                        transport: transport,
                        trustServerCertificate: trustCert,
                        cookies: cookieJar, wireLog: wireLog, cancellationToken: services.Cancel).GetAwaiter().GetResult();
                    phases = timer?.Result(response.BodyElapsed);
                }
                var check = AssertionEvaluator.Evaluate(new[] { untilRule }, response);
                if (check[0].Passed)
                {
                    if (!quiet && attempt > 1)
                        stderr.WriteLine($"note: --until condition matched on attempt {attempt} ({waitClock.Elapsed.TotalSeconds:0.0} s)");
                    break;
                }
                if (services.Cancel.IsCancellationRequested || waitClock.Elapsed >= deadline)
                {
                    untilTimedOut = true;
                    stderr.WriteLine($"--until condition did not match after {attempt} attempt(s) ({waitClock.Elapsed.TotalSeconds:0.0} s): {check[0].Description} (last actual: {check[0].Actual ?? "<none>"})");
                    break;
                }
                if (!quiet)
                    stderr.WriteLine($"waiting (attempt {attempt}, {OutputText.MetaLine(response)})…");
                var remaining = deadline - waitClock.Elapsed;
                var delay = remaining < interval ? remaining : interval;
                try { Task.Delay(delay, services.Cancel).GetAwaiter().GetResult(); }
                catch (OperationCanceledException) { untilTimedOut = true; break; }
            }
        }
        else
        {
            ApiResponse? warmResp = null;
            bool warmEligible = warm &&
                !services.Tracing &&
                wireLog is null &&
                !timing &&
                writeOutTemplate?.NeedsTimes != true &&
                request.Parts is null or { Count: 0 } &&
                request.RequestBodyFilePath is null &&
                request.WindowsAuth is null &&
                request.AwsSigV4 is null &&
                request.Hmac is null &&
                cookieJarPath is null &&
                cookieJar.Count == 0 &&
                certOrigin?.File is null &&
                certOrigin?.Pin is null &&
                !TrustService.HasPinsForHost(state, host) &&
                !(transport.FollowRedirects && (state.TrustedServerCerts.Count > 0 || request.KeepMethodOnRedirect)) &&
                transport.Proxy == ProxyMode.System &&
                string.IsNullOrEmpty(transport.ProxyUrl) &&
                string.IsNullOrEmpty(transport.PacUrl) &&
                transport.NoProxy.Count == 0 &&
                transport.ProxyHeaders.Count == 0 &&
                (transport.ExtraRoots is null or { Count: 0 }) &&
                transport.PinnedPublicKeys.Count == 0 &&
                !transport.CustomDial &&
                transport.Resolve.Count == 0 &&
                transport.ConnectTo.Count == 0 &&
                transport.LocalAddress is null &&
                transport.UnixSocket is null &&
                transport.NamedPipe is null;
            var warmBodyBytes = !warmEligible ? null
                : request.BodyBytes ?? (request.Body is not null ? Encoding.UTF8.GetBytes(request.Body) : null);
            string? withoutDaemon = null;
            if (warmBodyBytes?.Length > WarmDaemonClient.MaxBase64BodyBytes)
            {
                warmEligible = false;
                if (WarmDaemonClient.PipeExists(warmPipe)) withoutDaemon = WarmDaemonClient.BodyTooLarge;
            }
            if (warmEligible && timeout.Ticks % TimeSpan.TicksPerSecond != 0)
            {
                warmEligible = false;
                if (WarmDaemonClient.PipeExists(warmPipe)) withoutDaemon = "it takes --timeout in whole seconds only";
            }

            if (warmEligible)
            {
                var callResult = WarmDaemonClient.CallDetailedAsync(new WarmDaemonRequest
                {
                    Op = WarmDaemonRequest.SendOp,
                    ProxyEnvironment = ProxyEnvironment.Fingerprint(services.Environment),
                    Method = request.Method.Method,
                    Url = request.Url,
                    Headers = request.Headers.Select(h => new WarmHeader { Key = h.Key, Value = h.Value }).ToList(),
                    BodyBase64 = warmBodyBytes is not null ? Convert.ToBase64String(warmBodyBytes) : null,
                    ContentType = request.ContentType,
                    CertThumbprint = cert?.Thumbprint,
                    CertStore = certOrigin?.LocalMachine == true ? "LocalMachine" : store,
                    IgnoreServerCert = transport.IgnoreServerCertificateErrors,
                    FollowRedirects = transport.FollowRedirects,
                    MaxRedirects = transport.MaxRedirects,
                    TimeoutSeconds = (int)timeout.TotalSeconds,
                    MinTls = (int)transport.MinTls,
                    HttpVersion = (int)transport.Version,
                    Decompress = transport.Decompress,
                    AddressFamily = (int)transport.AddressFamily,
                    Offline = transport.Offline,
                    ConnectTimeoutMs = transport.ConnectTimeout is { } cto ? (int)cto.TotalMilliseconds : null,
                    Revocation = (int)transport.Revocation,
                    RevocationStrict = transport.RevocationStrict,
                    Sni = transport.Sni,
                    Retries = transport.Retries,
                    RetryOn = transport.RetryOn.ToList(),
                    RetryDelayMs = (int)transport.RetryDelay.TotalMilliseconds,
                    RetryUnsafeMethods = transport.RetryUnsafeMethods,
                    RetryOnTransportError = transport.RetryOnTransportError,
                    MaxResponseBytes = transport.MaxResponseBytes
                }, warmPipe, connectTimeoutMs: 300, services.Cancel).GetAwaiter().GetResult();

                if (callResult.Status == WarmDaemonCallStatus.Ok && callResult.Response is { } daemonResp)
                {
                    services.Log.Debug("warm daemon: served via named pipe");
                    var hops = daemonResp.Redirects?.Select(h => new RedirectHop(
                        h.StatusCode, h.From, h.To, h.CrossOriginWithAuth, h.SchemeDowngrade)
                    { Elapsed = TimeSpan.FromMilliseconds(h.ElapsedMs) }).ToList() ?? new List<RedirectHop>();
                    var warmConn = (daemonResp.HasConnection || daemonResp.TlsProtocol is not null)
                        ? new ConnectionInfo
                        {
                            TlsProtocol = daemonResp.TlsProtocol,
                            ClientCertificateSent = daemonResp.ClientCertificateSent,
                            ClientCertificateWithheld = daemonResp.ClientCertificateWithheld,
                            ServerCertificateSubject = daemonResp.ServerSubject,
                            RevocationMode = (RevocationMode)daemonResp.RevocationMode,
                            RevocationStatus = (RevocationStatus)daemonResp.RevocationStatus
                        }
                        : null;
                    warmResp = daemonResp.Ok
                        ? new ApiResponse
                        {
                            StatusCode = daemonResp.StatusCode,
                            ReasonPhrase = daemonResp.ReasonPhrase,
                            Headers = daemonResp.Headers?.Select(h => new KeyValuePair<string, string>(h.Key, h.Value)).ToList()
                                ?? new List<KeyValuePair<string, string>>(),
                            Body = daemonResp.RawBody ?? Array.Empty<byte>(),
                            ContentType = daemonResp.ContentType,
                            BodyTruncated = daemonResp.BodyTruncated,
                            Attempts = Math.Max(1, daemonResp.Attempts),
                            Elapsed = TimeSpan.FromMilliseconds(daemonResp.ElapsedMs),
                            Redirects = hops,
                            Connection = warmConn
                        }
                        : new ApiResponse
                        {
                            Attempts = Math.Max(1, daemonResp.Attempts),
                            Elapsed = TimeSpan.FromMilliseconds(daemonResp.ElapsedMs),
                            Redirects = hops,
                            Connection = warmConn,
                            Error = new ApiError((ApiErrorKind)(daemonResp.ErrorKind ?? (int)ApiErrorKind.Unknown), daemonResp.Error ?? "daemon send failed")
                        };
                }
                else if (callResult.Status == WarmDaemonCallStatus.Declined) withoutDaemon = callResult.Error;
                else if (callResult.Status == WarmDaemonCallStatus.Failed)
                {
                    // Never fall back to direct send after the daemon accepted the pipe connection,
                    // because non-idempotent requests may already have been sent to the server.
                    warmResp = new ApiResponse
                    {
                        Error = new ApiError(ApiErrorKind.Network, callResult.Error ?? "warm daemon failed after accepting request")
                    };
                }
            }

            if (withoutDaemon is not null)
            {
                services.Log.Debug($"warm daemon: not used, {withoutDaemon}");
                if (!quiet) stderr.WriteLine($"note: sent directly, not through the daemon: {withoutDaemon}.");
            }
            if (warmResp is not null)
            {
                response = warmResp;
                phases = null;
            }
            else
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

        if (maxFilesize is { } limit && response.Error is null && (response.BodyTruncated || response.Body.LongLength > limit))
            response = response with
            {
                Body = Array.Empty<byte>(),
                Error = new ApiError(ApiErrorKind.Unknown, $"The response is larger than --max-filesize ({OutputText.Size(limit)}); nothing was kept.")
            };
        if (wireLog is not null) WriteWire(wireLog, wireFile, wireIncludeSecrets, frames, stdout, stderr);
        if (cookieJarPath is not null)
        {
            jarLost = !SaveJar();
            services.Log.Debug($"cookie jar: {(jarLost ? "not saved" : "saved")} to {cookieJarPath}");
        }
        services.Log.Debug("result: " + (response.Error is null
            ? $"{response.StatusCode} {response.ReasonPhrase}".Trim()
            : $"[{response.Error.Kind}] {response.Error.Message}")
            + $" · {response.Elapsed.TotalMilliseconds:F0} ms · {response.Body.LongLength} bytes");
        if (response.Connection is { } conn)
        {
            // BypassedByRule and Direct both mean "no proxy was used", but they must read differently:
            // a rule-driven bypass is a decision, where Direct is simply "there was never a proxy here".
            string proxyDebug = conn.ProxyDisposition switch
            {
                ProxyDisposition.Proxied => "yes",
                ProxyDisposition.BypassedByRule => $"no (bypassed by '{conn.ProxyBypassRule}')",
                _ => "no"
            };
            // Plain words, not the bare enum name: a support log has to answer "was revocation
            // actually verified?" without the reader needing to know what NotEnforced means.
            string revocationDebug = conn.RevocationStatus switch
            {
                RevocationStatus.NotChecked => "not checked",
                RevocationStatus.Checked => "checked, good",
                RevocationStatus.Revoked => "REVOKED",
                RevocationStatus.Unknown => "status unknown",
                RevocationStatus.NotEnforced => "NOT ENFORCED (--insecure)",
                _ => conn.RevocationStatus.ToString()
            };
            services.Log.Debug($"connection: tls {conn.TlsProtocol ?? "—"} · proxy {proxyDebug} · client cert sent {(conn.ClientCertificateSent ? "yes" : "no")} · revocation {revocationDebug}");
        }
        LogErrorChain(response.Error, services);
        List<HarEntry>? harEntries = harPath is not null
            ? HarWriter.FromExchangeWithRedirects(request, response, harIncludeSecrets).ToList()
            : null;

        // The hop chain goes to stderr even under --quiet: it was asked for explicitly, and the
        // body owns stdout.
        if (showRedirects && response.Redirects.Count > 0)
            stderr.WriteLine(OutputText.RedirectLines(response.Redirects));
        // An error is reported even under --quiet (with --json it is in the envelope): a failure that
        // says nothing leaves a script's author guessing.
        if (!quiet || (response.Error is not null && !json)) stderr.WriteLine(OutputText.MetaLine(response));
        // Asked for by name, so printed even with --quiet; with --json it is in the envelope instead.
        if (timing && !json)
            stderr.WriteLine("timing: " + (phases?.Render() ?? "no request reached the network"));
        if (!quiet && response.Error is null && response.Connection?.ServerCertificateThumbprint is { } thumb &&
            TrustService.IsTrusted(state, host, thumb))
            stderr.WriteLine($"note: trusting pinned certificate for {host}");
        // A certificate was chosen, the handshake never sent it, and the server then refused: the
        // per-path-certificate shape, which is otherwise indistinguishable from a bad token.
        if (!quiet && response.Error is null && cert is not null && response.StatusCode is 401 or 403 &&
            response.Connection is { ViaProxy: false, ClientCertificateSent: false } &&
            request.Url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            stderr.WriteLine("note: " + DoctorReport.PerPathCertificateAdvice);
        // Ruling 5: --insecure keeps overriding revocation exactly as it overrides every other chain
        // problem, but doing so silently would be the tool lying by omission — a user who passes
        // --insecure is not necessarily reading --debug, so this goes to stderr unconditionally
        // (under -q's usual gate) rather than only into the debug log above. This can only fire when
        // revocation checking was actually asked for: RevocationCheck.Decide reports NotChecked, not
        // NotEnforced, when --insecure is combined with the default --revocation none, so an existing
        // user who has never touched --revocation can never see this note.
        if (!quiet && response.Connection?.RevocationStatus == RevocationStatus.NotEnforced)
            stderr.WriteLine(
                "note: revocation checking was requested but not enforced, because --insecure accepts any certificate.");
        if (!quiet && response.Error is null && response.Connection?.RevocationStatus == RevocationStatus.Unknown)
            stderr.WriteLine("note: " + RevocationCheck.UnknownNote);
        if (!quiet && response.Error is null && response.Connection?.ClientCertificateWithheld == true && cert is not null)
            stderr.WriteLine("note: " + ApiClient.CertificateWithheldMessage(cert.Subject));

        // ---- diff ----
        // Computed here so the JSON envelope below can carry it. A transport failure produced no
        // response to compare, and the error path already returns 1 on its own.
        DiffResult? diff = null;
        if (baseline is not null && response.Error is null)
        {
            diff = ResponseDiff.WithoutCredentials(ResponseDiff.Compare(baseline, ResponseSnapshot.From(response), diffOptions));
            // Printed even under --quiet, the way --show-redirects is: it was asked for explicitly,
            // and the body still owns stdout.
            stderr.WriteLine($"diff vs {diffBaseline}:");
            stderr.WriteLine(DiffText.Format(diff));
        }

        bool stateDirty = false, captureLost = false;
        string? capturedNames = null;
        if (captureRules.Count > 0 && response.Error is null)
        {
            var outcome = CaptureApplier.Apply(state, captureRules, response.Body, response.ContentType, response.Headers, envName);
            var ok = outcome.Where(o => o.Ok).Select(o => o.Variable).ToList();
            if (ok.Count > 0) capturedNames = string.Join(", ", ok);
            foreach (var b in outcome.Where(o => !o.Ok)) stderr.WriteLine($"capture '{b.Variable}' failed: {b.Error}");
            stateDirty |= outcome.Count > 0;
        }
        if (!noAutoToken && response.Error is null &&
            TokenService.Capture(state, response.FinalUrl(url), response.Body, response.ContentType, response.Headers) is { } captured)
        {
            if (!quiet)
            {
                string expiry = captured.ExpiresUtc is { } e
                    ? $", expires in {(int)Math.Max(1, (e - DateTime.UtcNow).TotalMinutes)} min" : "";
                stderr.WriteLine($"note: captured bearer token for {TokenService.HostOf(url)} ({captured.Source}{expiry})");
            }
            services.Log.Debug($"token captured for {captured.Origin} ({captured.Source}): {TokenService.Mask(captured.Token)}");
            stateDirty = true;
        }
        if (stateDirty)
        {
            // The workspace this send loaded is seconds old by now: another certapi run may have
            // saved a pin, a token or a variable since. So the captures are applied again to the
            // file as it is now, read and written under the workspace lock, and nothing another
            // process saved meanwhile is overwritten. (Reading the full file also keeps the
            // History/Collections secrets a light load skipped.)
            bool capturesApplied = captureRules.Count > 0 && response.Error is null;
            bool tokenCaptured = !noAutoToken && response.Error is null;
            string statePath = Path.GetFullPath(workspace ?? services.LiveStatePath);
            try
            {
                WorkspaceStore.RunWithLock(statePath, () =>
                {
                    var fresh = LoadWorkspaceOrEmpty(workspace, services, stderr, toSave: true);
                    if (capturesApplied)
                        CaptureApplier.Apply(fresh, captureRules, response.Body, response.ContentType, response.Headers, envName);
                    if (tokenCaptured)
                        TokenService.Capture(fresh, response.FinalUrl(url), response.Body, response.ContentType, response.Headers);
                    string path = workspace ?? services.LiveStatePath;
                    CliWorkspace.ReportSaveResult(WorkspaceStore.SaveTo(fresh, path), path, stderr);
                });
                if (capturedNames is not null)
                    stderr.WriteLine($"captured {capturedNames} (environment " +
                                     $"{envName ?? state.Environments.First(e => e.Id == state.ActiveEnvironmentId).Name})");
            }
            catch (Exception ex)
            {
                // --capture asked for the value to be kept, and the next command counts on it. A token
                // that is picked up without being asked for is a convenience, and only worth a warning.
                captureLost = capturedNames is not null;
                stderr.WriteLine(captureLost
                    ? $"error: could not save captured values ({capturedNames}): {ex.Message}"
                    : $"warning: could not save captured values: {ex.Message}");
            }
        }

        string Head()
        {
            var head = new StringBuilder();
            head.AppendLine($"{response.StatusCode} {response.ReasonPhrase}".Trim());
            foreach (var h in response.Headers) head.Append(h.Key).Append(": ").AppendLine(h.Value);
            return head.ToString();
        }
        bool headLost = false;
        if (dumpHeaderFile == "-" && response.Error is null) stdout.WriteLine(Head());
        else if (dumpHeaderFile is not null && response.Error is null)
        {
            try { File.WriteAllText(dumpHeaderFile, Head(), new UTF8Encoding(false)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                headLost = true;
                stderr.WriteLine($"error: could not write --dump-header {dumpHeaderFile}: {ex.Message}");
            }
        }

        // ---- output ----
        // "-o -" is stdout, asked for by name: every byte, console or not. Without -o, a console
        // gets what it can draw (ConsoleBody); a file or a pipe gets every byte.
        string? bodyFile = outFile == "-" ? null : outFile;
        bool consoleLimits = services.StdoutIsTerminal && outFile is null;
        bool selectMissed = false, notResumed = false, bodyLeftOut = false;
        if (selectPath is not null && response.Error is null)
        {
            if (TrySelectJsonPath(ResponseCharset.ToUtf8(response.Body, response.ContentType), selectPath, rawSelect, out string selected, out string? selErr))
            {
                if (bodyFile is not null) File.WriteAllText(bodyFile, selected + "\n", new UTF8Encoding(false));
                else stdout.WriteLine(selected);
            }
            else
            {
                selectMissed = true;
                stderr.WriteLine($"--select '{selectPath}': {selErr}");
            }
        }
        else if (json)
        {
            if (bodyFile is not null && response.Error is null)
            {
                if (continueAt is not null) notResumed = !WriteResumed(bodyFile, resumeFrom, response, quiet, stderr);
                else File.WriteAllBytes(bodyFile, response.Body);
            }
            bodyLeftOut = bodyFile is null && response.Error is null && !HarWriter.FitsJson(response.Body);
            string tooLarge = $"the body ({OutputText.Size(response.Body.LongLength)}) is not in the JSON: it is more than one JSON string can hold. -o <file> saves it.";
            stdout.WriteLine(BuildEnvelope(response, includeBody: bodyFile is null && !bodyLeftOut, bodyLeftOut ? [tooLarge] : null, diff, timing ? phases : null));
            if (bodyLeftOut) stderr.WriteLine("error: " + tooLarge);
        }
        else if (response.Error is null)
        {
            // curl writes the head to where the body goes: "-I -o /dev/null -w …" prints only what -w asks for.
            byte[]? headInFile = include && curl is not null && bodyFile is not null && continueAt is null
                ? Encoding.UTF8.GetBytes(Head() + Environment.NewLine) : null;
            if (include && headInFile is null) stdout.WriteLine(Head());
            if (curl is { NoErrorBody: true } && response.StatusCode >= 400)
            {
                if (headInFile is not null) File.WriteAllBytes(bodyFile!, headInFile);
                // The line with the status is there already without --quiet.
                if (quiet) stderr.WriteLine($"error: the server answered {response.StatusCode} {response.ReasonPhrase}".TrimEnd() + "; -f leaves its body out (--fail-with-body prints it).");
            }
            else if (bodyFile is not null && continueAt is not null)
                notResumed = !WriteResumed(bodyFile, resumeFrom, response, quiet, stderr);
            else if (bodyFile is not null)
            {
                File.WriteAllBytes(bodyFile, headInFile is null ? response.Body : [.. headInFile, .. response.Body]);
                if (!quiet && services.StderrIsTerminal)
                    stderr.WriteLine($"saved {OutputText.Size(response.Body.LongLength)} to {bodyFile}");
            }
            else if (pretty) WritePretty(response, consoleLimits, stdout, stderr, bodyOut);
            else if (consoleLimits && ConsoleBody.LooksBinary(response.Body, response.ContentType))
                stderr.WriteLine($"note: the body is binary ({OutputText.Size(response.Body.LongLength)}" +
                                 (string.IsNullOrEmpty(response.ContentType) ? "" : $", {response.ContentType}") +
                                 "), so it was not printed to the console. -o <file> saves it; -o - prints it here anyway.");
            else if (consoleLimits && response.Body.Length > ConsoleBody.MaxBytes)
            {
                stdout.Flush();
                bodyOut.Write(response.Body, 0, ConsoleBody.CutAt(response.Body, ConsoleBody.MaxBytes));
                bodyOut.Flush();
                stdout.WriteLine();
                stderr.WriteLine($"note: the console shows the first 1 MB of this {OutputText.Size(response.Body.LongLength)} body. " +
                                 "-o <file> saves all of it; -o - prints all of it here.");
            }
            else { stdout.Flush(); bodyOut.Write(response.Body); bodyOut.Flush(); }
        }

        // The archive is written once here — before any of the returns below — so it captures
        // this send whether it succeeded, failed assertions, or came back with a transport error.
        bool harLost = harPath is not null && harEntries is not null && !HarOutput.Write(harPath, harEntries, harVersion, stderr, quiet);
        bool cassetteLost = false;
        if (cassettePath is not null && response.Error is null)
        {
            try
            {
                var entry = CassetteArchive.FromExchange(0, request, response, includeSecrets: false);
                CassetteArchive.AppendEntry(cassettePath, entry, compress: true, includeSecrets: false, toolVersion: CliApp.ProductVersion);
                if (!quiet) stderr.WriteLine($"appended entry to cassette {cassettePath}");
            }
            catch (Exception ex) when (ex is FormatException or InvalidDataException or IOException or UnauthorizedAccessException or TimeoutException)
            {
                cassetteLost = true;
                stderr.WriteLine($"error: could not update cassette '{cassettePath}': {ex.Message}");
            }
        }

        if (writeOutTemplate is not null)
        {
            stdout.Write(writeOutTemplate.Render(new WriteOut.Facts(response, request, url, phases, bodyFile,
                response.Error is null ? ExitCodes.Ok : ExitCodes.Failure)));
            stdout.Flush();
        }

        if (corsOrigin is not null && response.Error is null)
            foreach (var line in CorsLines(corsOrigin, request, response)) stderr.WriteLine(line);

        if (response.Error is not null) return ExitCodes.Failure;
        if (untilTimedOut || selectMissed || notResumed) return ExitCodes.Failure;
        if (maxSizeBytes is { } sizeLimit && response.Body.LongLength > sizeLimit)
        {
            stderr.WriteLine($"response body ({response.Body.LongLength} bytes) exceeded --max-size {sizeLimit} bytes.");
            return ExitCodes.Failure;
        }

        // ---- assertions ----
        bool assertionsFailed = false;
        if (responseChecks is not null) assertRules.AddRange(responseChecks(response));
        if (assertRules.Count > 0)
        {
            Dictionary<string, ApiResponse>? extraCors = null;
            string? sentOrigin = headerPairs.LastOrDefault(h => h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase)).Value;
            if ((request.Method == HttpMethod.Get || request.Method == HttpMethod.Head) &&
                AssertionEvaluator.ExtraCorsOrigins(assertRules, sentOrigin) is { Count: > 0 } extraOrigins)
            {
                extraCors = new Dictionary<string, ApiResponse>(StringComparer.Ordinal);
                foreach (var extraOrigin in extraOrigins)
                {
                    var probeHeaders = headerPairs.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                        .Append(new KeyValuePair<string, string>("Origin", extraOrigin)).ToList();
                    var probeReq = new ApiRequest
                    {
                        Method = request.Method,
                        Url = url,
                        Headers = probeHeaders,
                        WindowsAuth = request.WindowsAuth,
                        AwsSigV4 = request.AwsSigV4,
                        Hmac = request.Hmac,
                        Timeout = request.Timeout
                    };
                    extraCors[extraOrigin] = services.Client.SendAsync(probeReq, cert,
                        transport: transport, trustServerCertificate: trustCert,
                        cookies: cookieJar, cancellationToken: services.Cancel).GetAwaiter().GetResult();
                }
            }
            var results = AssertionEvaluator.Evaluate(assertRules, response, extraCors);
            foreach (var r in results)
            {
                stderr.WriteLine(r.Passed
                    ? $"  PASS  {r.Description}"
                    : $"  FAIL  {r.Description}  (actual: {r.Actual ?? "<none>"})");
                if (!r.Passed) assertionsFailed = true;
            }
            stderr.WriteLine($"assertions: {results.Count(r => r.Passed)}/{results.Count} passed");
        }

        // The diff was already reported above; --diff-fail is the only thing that turns a difference
        // into an exit code, and it is folded in after the assertions so a send with both has
        // reported both before either decides the result.
        if (assertionsFailed || (diffFail && diff is { Identical: false })) return ExitCodes.Failure;
        if (captureLost || jarLost || harLost || headLost || cassetteLost || bodyLeftOut || (fail && response.StatusCode is >= 400)) return ExitCodes.Failure;
        return ExitCodes.Ok;
    }

    /// <summary>What `send --origin` reports: whether a page on the origin could read this
    /// response, without credentials and with them, and whether a preflight would have come first.</summary>
    internal static IEnumerable<string> CorsLines(string origin, ApiRequest request, ApiResponse response)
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
    private static void WriteWire(WireLog log, string? file, bool includeSecrets, bool frames,
                                  TextWriter stdout, TextWriter stderr)
    {
        if (log.Chunks.Count == 0)
        {
            stderr.WriteLine("note: there is no wire transcript: no connection was made, so no bytes were exchanged");
            return;
        }
        string rendered = frames ? log.RenderFrames(includeSecrets) : log.Render(includeSecrets);
        if (file is null) { stdout.Write(rendered); return; }
        try
        {
            File.WriteAllText(file, rendered);
            stderr.WriteLine($"wrote the wire transcript to {file}");
        }
        catch (Exception ex) { stderr.WriteLine("warning: could not write the wire transcript: " + ex.Message); }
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
    internal static string BuildEnvelope(ApiResponse r, bool includeBody, IReadOnlyList<string>? notes = null,
                                         DiffResult? diff = null, PhaseTimings? timing = null)
    {
        bool binary = false;
        string? text = null;
        if (includeBody && r.Error is null)
        {
            binary = !System.Text.Unicode.Utf8.IsValid(r.Body) || r.Body.AsSpan().IndexOf("\uFFFD"u8) >= 0;
            if (!binary) text = Encoding.UTF8.GetString(r.Body);
        }

        var buffer = new ArrayBufferWriter<byte>(Math.Max(1024, (text?.Length ?? 0) + (binary ? r.Body.Length * 4 / 3 : 0) + 1024));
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
                if (binary) w.WriteString("bodyBase64", Convert.ToBase64String(r.Body));
                else w.WriteString("body", text);
                // Only when a cap cut the body, so every other envelope keeps its shape.
                if (r.BodyTruncated) w.WriteBoolean("truncated", true);
            }
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }
}
