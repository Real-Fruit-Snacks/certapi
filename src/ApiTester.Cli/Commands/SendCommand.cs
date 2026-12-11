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
    public const string Help = """
        Usage: certapi send <url> [options]
               (or --url <url>)

        Request:
          -X, --method <m>        HTTP method (default GET)
          -I, --head              Send HEAD and print the status line and headers
          -H, --header "k: v"     Add a header (repeatable)
          -e, --referer <url>     Set the Referer header
          -A, --user-agent <ua>   Set the User-Agent header
          --origin <origin>       Send Origin: <origin>, as a page on that origin would, and say on
                                  stderr whether a browser there could read the response (with and
                                  without credentials). `certapi cors` also checks the preflight
          --query name=value      Add a query parameter to the URL, percent-encoded (repeatable)
          -d, --data <body>       Request body (implies POST unless -X); -d @file reads it from a file, as in curl
                                  ( --data-file <file> reads a file without interpreting @ ).
                                  A file that is not UTF-8 text is sent byte for byte, with
                                  Content-Type application/octet-stream unless --content-type
          --data-raw <body>       A body taken as written: a leading @ is not a file
          --data-binary @file     The file's bytes (curl's spelling of --data-file)
          -T, --upload-file <f>   PUT the file (another -X still wins)
          -G, --get               Put the -d / --data-urlencode data in the URL's query and send
                                  GET, as curl does
          -F, --form name=value   multipart/form-data field; name=@path uploads a file
                                  (name=@path;type=<ct> sets its content type). Repeatable;
                                  implies POST. Mutually exclusive with -d.
          --graphql <query>       Send a GraphQL query (POST, application/json)
          --gql-variables <json>  A JSON object of GraphQL variables
          --data-urlencode <d>    A form field, percent-encoded for you (curl's forms: content,
                                  =content, name=content, @file, name@file). Repeatable; joins
                                  -d with &; implies POST and application/x-www-form-urlencoded
          --content-type <ct>     Body content type (default application/json)
          -b, --cookie <c>        Send cookies: "name=value; other=value" as written, or a
                                  Netscape cookie file (curl -c's format, browser exports) whose
                                  cookies for this URL are sent. Repeatable; --cookie-jar still
                                  keeps the cookies a server sets
          --bearer <token>        Authorization: Bearer …
          -u, --basic <user:pass> Authorization: Basic …
          --digest                Answer the server's Digest challenge with the --basic user and
                                  password instead (MD5 or SHA-256; the password is never sent)
          --aws-sigv4 <aws:amz[:region[:service]]>
                                  Sign with AWS Signature Version 4, curl's spelling. The key id
                                  and secret come from --basic <key:secret> or AWS_ACCESS_KEY_ID /
                                  AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN); region and service
                                  left out are read from an *.amazonaws.com host
          --hmac <secret>         Sign with an HMAC. With --hmac-sign it is a template you
                                  describe; with --http-signature, the standard formats
          --hmac-sign <template>  The string to sign. Placeholders: {method} {path} {query}
                                  {sortedQuery} {pathAndQuery} {url} {host} {scheme} {timestamp}
                                  {timestampMs} {isoTimestamp} {httpDate} {nonce} {uuid} {body}
                                  {bodySha256} {bodySha256Base64} {bodySha512} {bodyMd5}
                                  {bodyMd5Base64} {contentType} {contentLength} {keyId}
                                  {header:Name}; \n \t \\ are escapes
          --hmac-header <Name: value>
                                  Where the signature goes (default "X-Signature: {signature}");
                                  the value may also use {keyId} {timestamp} {nonce}
          --hmac-set <Name: value>
                                  Another header to send, filled before signing so the template
                                  can refer to it (e.g. "X-Timestamp: {timestamp}"). Repeatable
          --hmac-alg <alg>        sha256 (default), sha384, sha512, sha1
          --hmac-encoding <enc>   The signature as hex (default), base64 or base64url
          --hmac-key-id <id>      The key id ({keyId}; required for --http-signature)
          --hmac-secret-encoding <enc>
                                  How the secret is written: utf8 (default), base64, hex
          --http-signature <rfc9421|cavage>
                                  Sign as HTTP Message Signatures (RFC 9421, hmac-sha256) or the
                                  older HTTP Signatures draft, with --hmac and --hmac-key-id
          --hmac-components "<c> …"
                                  What the signature covers (default: method, authority, path,
                                  query, and content-type and a body digest when there is a body)
          --windows-auth          Windows Integrated Auth (Negotiate/NTLM) with your signed-in
                                  account (aliases: --ntlm, --negotiate)
          --windows-user <u>      Explicit Windows creds instead of SSO (DOMAIN\user); pair with
          --windows-password <p>  the password
          --timeout <seconds>     Default 100
          --warm                  Route through the running `certapi daemon` over a user-scoped
                                  named pipe to reuse warm HTTP/2+3 connections and unlocked certs
          --warm-pipe <name>      Override the named pipe used with --warm

        TLS / certificates:
          --cert <thumb|subject>  Client certificate from the Windows store
          --store <location>      CurrentUser (default); LocalMachine searches both stores
          --cert-file <path>      Client certificate from a file (.pfx/.p12 or .pem/.crt) instead
          -E <file[:password]>    curl's spelling of --cert-file (and --cert-password)
          --cert-password <pw>    Password for a .pfx/.p12 certificate file
          --key-file <path>       Private-key file for a PEM cert whose key is in a separate file
          --cert-issuer <substr>  Narrow --cert to certificates issued by a matching CA (or use alone)
          --cert-serial <hex>     Pick the certificate with this serial number (or use alone)
          --cert-pin <pin>        Smart-card / HSM PIN for the key, supplied ahead of time so a
                                  headless job is not stopped by the prompt. Prefer CERTAPI_CERT_PIN,
                                  which keeps it out of the shell history. Windows (CNG) only
          -k, --insecure          Ignore server certificate errors


        """ + TransportFlags.Help + """


        Addresses:
          --all-ips               Send once per address the host resolves to and compare the
                                  results (one row each; not with --json/-o/--capture/--assert/
                                  --diff)

        Automatic tokens:
          A bearer token found in a response (access_token, id_token, token, accessToken, jwt,
          or an X-Auth-Token / X-Access-Token header) is captured and scoped to that host.
          Later sends to the same host attach it automatically — unless you pass explicit auth
          (--bearer / --basic / an Authorization header).
          --no-auto-token         Disable token capture/reuse and captured-cookie attach for this send
          --cookie-jar <file>     Load cookies from this file before the send and save every cookie
                                  the response (and each redirect hop) set back into it, so a
                                  scripted multi-step login carries across invocations. Plain JSON,
                                  like curl's -b/-c in one flag; created on first use

        Variables:
          --env <name>            Environment ({{var}} values) from your workspace
          --var k=v               Override/add a variable (repeatable)
          --workspace <file>      Load environments from a workspace file instead of the live state
          --strict-vars           Unresolved {{tokens}} become an error instead of a warning
          --capture var=path      Save a response value into an environment variable after the
                                  send (repeatable). path is a JSON body path (access_token,
                                  data.token) or header:Name for a response header.

        Testing:
          --assert "<expr>"       Check the response and exit 1 if it fails (repeatable). Syntax:
                                    status == 200 | status < 300 | time < 500
                                    header <name> contains <v> | body <jsonpath> exists
                                    body-text matches <regex>
                                    cors <origin> allowed|credentials|blocked (sent with that Origin)
                                  ops: == != contains matches exists !exists < >

        Diff:
          --diff <baseline>       Compare the response against a baseline and print what changed:
                                  a .har file, a .json response file, or 'known-good' (the stored
                                  response for the matching saved request)
          --diff-fail             Exit 1 when anything differs (the CI form)
          --diff-ignore <path>    JSON path to ignore, e.g. data.timestamp (repeatable; a trailing
                                  * on a segment matches by prefix)
          --diff-ignore-header <n>  Header to ignore on top of the volatile defaults (repeatable)

        Output:
          -o, --output <file>     Write the body to a file instead of stdout (-o - writes all of
                                  it to stdout, even to a console)
          -D, --dump-header <f>   Write response status line and headers to a file
          -O, --remote-name       Write it to a file named as the URL's last path segment
          -i, --include           Print status line and headers before the body
          --pretty                Pretty-print the body (JSON/XML; hex for binary)
          --select <path>         Extract a JSON value by path (e.g. data.items[0].id); exits 1 if missing
          --raw                   With --select: print JSON strings without surrounding quotes
          --json                  Print a JSON result envelope instead of the raw body
          -f, --fail              Exit 1 when the HTTP status is 400 or higher
          --max-size <bytes>      Fail (exit 1) when the response body exceeds this many bytes
          -q, -s, --quiet         No metadata line on stderr
          -S, --show-error, -#, --progress-bar
                                  Accepted for curl habits; errors are always shown, and no
                                  progress meter is drawn
          -w, --write-out <fmt>   Print this after the response, curl's way: %{http_code}
                                  %{time_total} %{size_download} %{url_effective}
                                  %{redirect_url} %{num_redirects} %{content_type}
                                  %{header{Name}} %{json} and more; @file reads the template.
                                  \n and \t are escapes
          --max-filesize <size>   Refuse a response body larger than this (500k, 10m): nothing is
                                  kept, exit 1
          -r, --range <a-b>       Ask for part of the body (bytes=a-b; 500- from 500 on, -500 the
                                  last 500)
          -C, --continue-at <n|-> Resume a download into -o's file from byte n, or - for where the
                                  file ends. A server that ignores ranges gets the file rewritten
          --timing                Where the time went: DNS, connect, TLS, wait for the server,
                                  first byte, download, total (stderr; in the envelope with --json)
          --dry-run               Resolve variables, profile, cert, headers, and URL and print the
                                  request without sending it (credential headers masked,
                                  credential query values redacted)
          --until <expr>          Poll until this assertion passes (same syntax as --assert)
          --interval <seconds>    Delay between --until or --watch attempts (default 2)
          --max-wait <seconds>    Max total wait time for --until before failing (default 60)
          --watch <seconds>       Repeat the request every <seconds> seconds until Ctrl+C
          --har <file>            Capture the request/response (and every redirect hop) as a
                                  HAR file, written once when the command finishes
          --har-include-secrets   Keep credential header values in the captured HAR (Authorization,
                                  Cookie, Set-Cookie, token, secret and API-key headers;
                                  redacted by default)
          --cassette <file>       Append this exchange to a redacted .certsnap time-travel cassette
          --wire                  Print the plaintext bytes of the exchange: the request as it was
                                  actually framed and the response as it actually arrived, hex and
                                  ASCII for anything that isn't text. Direct connections only —
                                  through a proxy or on HTTP/3 the TLS belongs to the handler, and
                                  it says so instead of printing nothing
          --wire-file <path>      Write that transcript to a file instead of stdout
          --wire-include-secrets  Keep credential header values in it (redacted by default)
          --frames                Read the same exchange as HTTP/2 frames instead of bytes: type,
                                  stream, flags, SETTINGS values, window updates and GOAWAY error
                                  codes — the layer that explains a stalled or refused h2 request.
                                  Implies --wire; needs --http2

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          (Examples use PowerShell quoting; in cmd.exe write JSON bodies as "{\"user\":\"me\"}".)

          # Simple GET with a client certificate picked by subject
          certapi send https://api.example.com/users --cert "CN=My Client"

          # POST JSON, pretty-print the response
          certapi send https://api.example.com/users -X POST -d '{"name":"Ada"}' --pretty

          # Log in once, then call the API — the token is captured and reused automatically
          certapi send https://api.example.com/login -X POST -d '{"user":"me","pass":"..."}'
          # the follow-on call sends Authorization: Bearer … automatically
          certapi send https://api.example.com/orders

          # Headers, query strings, and a file body
          certapi send "https://api.example.com/search?q=abc" -H "Accept: application/json"
          certapi send https://api.example.com/upload -X PUT --data-file .\payload.json

          # Upload a file (and a text field) as multipart/form-data (implies POST)
          certapi send https://api.example.com/upload -F "notes=cover page" -F "file=@.\report.pdf"

          # A GraphQL query with variables
          certapi send https://api.example.com/graphql --graphql "query($id:ID!){ user(id:$id){ name } }" --gql-variables "{\"id\":1}"

          # Environments and capture rules
          certapi send "https://{{host}}/login" --env Staging --capture session=data.session_id

          # Save a binary body, keep stderr clean, fail the build on HTTP errors
          certapi send https://api.example.com/report.pdf -o report.pdf -q --fail

          # A one-line CI smoke test: assert the status and a JSON field, exit 1 if either fails
          certapi send https://api.example.com/health --assert "status == 200" --assert "body status == ok"

          # Through the corporate proxy, showing every redirect it takes on the way
          certapi send https://api.example.com/health --proxy http://proxy.corp:8080 --show-redirects

          # Troubleshoot a failing endpoint with full diagnostics in a file
          certapi send https://api.example.com/broken --debug --log-file broken.log

          # Capture the request/response (and every redirect hop) as a HAR file
          certapi send https://api.example.com/health --har session.har

          # Record a baseline once, then fail CI when the response stops matching it
          certapi send https://api.example.com/users --har baseline.har
          certapi send https://api.example.com/users --diff baseline.har --diff-fail --diff-ignore data.generatedAt

        The body goes to stdout; everything else goes to stderr. To a console window, a binary
        body is not printed and a text body stops after 1 MB, with a note saying so; a file, a
        pipe or -o - gets every byte. Exit 0 on a delivered response (any status unless --fail),
        1 on transport errors, 2/3 on usage/data errors.
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services) =>
        Run(args, stdout, stderr, bodyOut, services, responseChecks: null);

    /// <param name="responseChecks">Assertions decided from the response itself — `call` uses this
    /// to check a body against the schema documented for the status that actually came back.</param>
    internal static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services,
        Func<ApiResponse, IEnumerable<AssertionRule>>? responseChecks)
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
            getQuery = data ?? dataRaw;
            data = dataRaw = null;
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
        string method = methodOpt ?? (data is not null || dataFile is not null || urlencodeSpecs.Count > 0 || formSpecs.Count > 0 || graphql is not null ? "POST" : "GET");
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
        int timeout = 100;
        if (timeoutRaw is not null && (!int.TryParse(timeoutRaw, out timeout) || timeout <= 0))
            throw new CliUsageException($"--timeout expects a positive number of seconds, got '{timeoutRaw}'.");
        string? envName = args.Value("--env");
        var varOverrides = args.Values("--var");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        bool strictVars = args.Flag("--strict-vars");
        bool warm = args.Flag("--warm") || string.Equals(services.Environment("CERTAPI_WARM"), "1", StringComparison.Ordinal);
        string? warmPipe = args.Value("--warm-pipe");
        string? outFile = args.Value("-o", "--output");
        string? dumpHeaderFile = args.Value("-D", "--dump-header");
        bool include = args.Flag("--include") || head;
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
        // Resolve the certificate here (Windows store or a file) so its options are consumed
        // before Positionals() rejects anything option-shaped that's left over.
        var cert = CliCert.Resolve(args, store, services, stderr, services.Environment, out var certOrigin);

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
        if (formSpecs.Count > 0 && (data is not null || dataFile is not null))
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
        // --all-ips produces one response per address; every option below describes a single one,
        // and there is no honest way to pick which response it should apply to.
        if (allIps && timing)
            throw new CliUsageException("--all-ips already prints a time per address; --timing describes a single request.");
        if (allIps && (json || outFile is not null || captureRules.Count > 0 || assertRules.Count > 0 ||
                       diffBaseline is not null))
            throw new CliUsageException(
                "--all-ips sends once per address, so it cannot be combined with --json, -o/--output, " +
                "--capture, --assert, or --diff — each of those describes a single response.");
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

        // Multipart form parts: "name=value" (text) or "name=@path" (file, optionally ";type=<ct>").
        var parts = new List<MultipartPart>();
        foreach (var raw in formSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"-F expects name=value or name=@file, got '{raw}'.");
            string name = raw[..eq];
            string rest = raw[(eq + 1)..];
            if (rest.StartsWith('@'))
            {
                string spec = rest[1..];
                string? partType = null;
                int semi = spec.IndexOf(";type=", StringComparison.OrdinalIgnoreCase);
                if (semi >= 0) { partType = spec[(semi + ";type=".Length)..]; spec = spec[..semi]; }
                if (!File.Exists(spec)) throw new CliDataException($"Form file not found: {spec}");
                parts.Add(new MultipartPart(name, null, spec, partType));
            }
            else parts.Add(new MultipartPart(name, rest, null));
        }
        // As in curl, -d @file reads the body from a file. A body that genuinely starts with '@'
        // goes in a file and is passed with --data-file, which never interprets its contents.
        // A file that is not UTF-8 text goes out as its exact bytes.
        var bodySource = (dataIsLiteral && data is not null ? new BodyFile(data, null) : BodyFile.FromDataOption(data))
            ?? (dataFile is null ? null : BodyFile.Read(dataFile, "--data-file"));
        string? body = bodySource?.Text;
        byte[]? bodyBytes = bodySource?.Bytes;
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
        // diff), use LoadLightFrom so large History/Collections bodies skip DPAPI decryption.
        bool needsWorkspace = workspace is not null || envName is not null || captureRules.Count > 0 ||
            !noAutoToken || !insecure ||
            string.Equals(diffBaseline, "known-good", StringComparison.OrdinalIgnoreCase);
        bool lightLoad = needsWorkspace && captureRules.Count == 0 &&
            !string.Equals(diffBaseline, "known-good", StringComparison.OrdinalIgnoreCase);
        var state = !needsWorkspace ? new AppState()
                  : lightLoad ? LoadWorkspaceLightOrEmpty(workspace, services, stderr)
                  : LoadWorkspaceOrEmpty(workspace, services, stderr);
        var vars = CliWorkspace.BuildVars(state, envName, varOverrides);
        var unresolved = new List<string>();
        string R(string s)
        {
            var (resolved, missing) = VariableResolver.Resolve(s ?? "", vars);
            foreach (var m in missing) if (!unresolved.Contains(m)) unresolved.Add(m);
            return resolved;
        }

        url = R(url);
        if (querySpecs.Count > 0) url = RequestUrl.AppendQuery(url, ParseQuery(querySpecs).Select(kv => new KeyValuePair<string, string>(R(kv.Key), R(kv.Value))));
        var headerPairs = new List<KeyValuePair<string, string>>();
        // A Content-Type typed with -H describes the body, as in curl; the HTTP stack only takes it
        // from the body itself, so it becomes the body's type (--content-type still wins).
        if (contentType is null && headers.LastOrDefault(h => h.TrimStart().StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase)) is { } typed)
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
            cookieValues.Add(spec.Contains('=') ? R(spec) : NetscapeCookies.HeaderFor(spec, R(url)));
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
        if (bearer is not null) headerPairs.Add(new("Authorization", "Bearer " + R(bearer)));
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
        else if (basic is not null) headerPairs.Add(new("Authorization",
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
        // The profile's standing headers fill in behind whatever was typed: a name set here wins.
        if (services.Profile is { } sendProfile)
            headerPairs = new List<KeyValuePair<string, string>>(sendProfile.WithStandingHeaders(headerPairs));
        if (body is not null) body = R(body);
        string? resolvedGraphql = null;
        if (graphql is not null)
        {
            resolvedGraphql = R(graphql);
            try { body = GraphQL.BuildBody(resolvedGraphql, string.IsNullOrWhiteSpace(gqlVars) ? null : R(gqlVars)); }
            catch (System.Text.Json.JsonException ex)
            { throw new CliDataException($"--gql-variables must be a JSON object: {ex.Message}"); }
        }
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method, resolvedGraphql) is { } safeBlock)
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
        var baseline = diffBaseline is null ? null : DiffBaseline.Resolve(diffBaseline, method, url, state, vars);

        // ---- automatic session token ----
        if (!noAutoToken)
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
            Timeout = TimeSpan.FromSeconds(timeout)
        };
        services.Log.Debug($"{request.Method} {MarkdownSecrets.RedactUrl(request.Url)}");
        foreach (var h in headerPairs)
            services.Log.Debug($"header: {h.Key}: {SecretHeaders.MaskValue(h.Key, h.Value)}");
        services.Log.Debug(cert is null ? "certificate: none" : $"certificate: {cert.Subject} ({cert.Thumbprint})");
        services.Log.Debug($"timeout: {timeout} s · insecure: {insecure} · store: {store}");
        services.Log.Debug($"transport: {DescribeTransport(transport)}");
        foreach (var pin in transport.Resolve)
            services.Log.Debug($"resolve: {pin.Host}:{pin.Port} -> {pin.Address}");
        // Attach any browser-captured session cookies for this origin (honors --no-auto-token
        // and the workspace's AutoCookies switch).
        var cookieJar = CookieJarFile.NewContainer();
        if (!noAutoToken) CookieService.SeedContainer(state, url, cookieJar);
        if (cookieJarPath is not null)
        {
            try { services.Log.Debug($"cookie jar: loaded {CookieJarFile.Load(cookieJarPath, cookieJar)} cookie(s) from {cookieJarPath}"); }
            catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
        }

        string harVersion = HarCreatorVersion();

        // --dry-run: print the fully resolved request without touching the network.
        if (dryRun)
            return PrintDryRun(request, cert, transport, json, stdout);

        // --watch: repeat the request every N seconds until Ctrl+C.
        if (watchRaw is not null)
            return WatchLoop(request, cert, transport, cookieJar, trustCert, TimeSpan.FromSeconds(pollIntervalSec),
                selectPath, rawSelect, stdout, stderr, services);

        // --all-ips is a comparison run, not a single send: it owns stdout from here on, and the
        // single-response output path below (capture, token capture, envelope) does not apply.
        if (allIps)
            return SendToEveryAddress(request, cert, transport, cookieJar, showRedirects, fail, stdout, stderr, services,
                trustCert, harPath, harIncludeSecrets, harVersion, quiet);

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
                    phases = timer?.Result();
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
                !(transport.FollowRedirects && state.TrustedServerCerts.Count > 0) &&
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

            if (warmEligible)
            {
                var warmBodyBytes = request.BodyBytes ?? (request.Body is not null ? Encoding.UTF8.GetBytes(request.Body) : null);
                var callResult = WarmDaemonClient.CallDetailedAsync(new WarmDaemonRequest
                {
                    Op = "send",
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
                    TimeoutSeconds = timeout,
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
                            Body = string.IsNullOrEmpty(daemonResp.BodyBase64) ? Array.Empty<byte>() : Convert.FromBase64String(daemonResp.BodyBase64),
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
                    phases = timer?.Result();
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
            try { services.Log.Debug($"cookie jar: saved {CookieJarFile.Save(cookieJarPath, cookieJar)} cookie(s) to {cookieJarPath}"); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { stderr.WriteLine($"warning: could not write --cookie-jar {cookieJarPath}: {ex.Message}"); }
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
        if (!quiet) stderr.WriteLine(OutputText.MetaLine(response));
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

        // ---- diff ----
        // Computed here so the JSON envelope below can carry it. A transport failure produced no
        // response to compare, and the error path already returns 1 on its own.
        DiffResult? diff = null;
        if (baseline is not null && response.Error is null)
        {
            diff = ResponseDiff.Compare(baseline, ResponseSnapshot.From(response), diffOptions);
            // Printed even under --quiet, the way --show-redirects is: it was asked for explicitly,
            // and the body still owns stdout.
            stderr.WriteLine($"diff vs {diffBaseline}:");
            stderr.WriteLine(DiffText.Format(diff));
        }

        bool stateDirty = false;
        if (captureRules.Count > 0 && response.Error is null)
        {
            var outcome = CaptureApplier.Apply(state, captureRules, response.Body, response.ContentType, response.Headers);
            var ok = outcome.Where(o => o.Ok).Select(o => o.Variable).ToList();
            if (ok.Count > 0) stderr.WriteLine("captured " + string.Join(", ", ok));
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
            if (workspace is null && services.IsGuiRunning())
                SaveState(state, workspace, services, stderr);   // says why nothing is saved
            else
            {
                string statePath = Path.GetFullPath(workspace ?? services.LiveStatePath);
                try
                {
                    WorkspaceStore.RunWithLock(statePath, () =>
                    {
                        var fresh = LoadWorkspaceOrEmpty(workspace, services, stderr);
                        if (capturesApplied)
                            CaptureApplier.Apply(fresh, captureRules, response.Body, response.ContentType, response.Headers);
                        if (tokenCaptured)
                            TokenService.Capture(fresh, response.FinalUrl(url), response.Body, response.ContentType, response.Headers);
                        SaveState(fresh, workspace, services, stderr);
                    });
                }
                catch (Exception ex) when (ex is TimeoutException or CliDataException)
                { stderr.WriteLine($"warning: could not save captured values: {ex.Message}"); }
            }
        }

        if (dumpHeaderFile is not null && response.Error is null)
        {
            var hsb = new StringBuilder();
            hsb.AppendLine($"{response.StatusCode} {response.ReasonPhrase}".Trim());
            foreach (var h in response.Headers) hsb.Append(h.Key).Append(": ").AppendLine(h.Value);
            File.WriteAllText(dumpHeaderFile, hsb.ToString(), new UTF8Encoding(false));
        }

        // ---- output ----
        // "-o -" is stdout, asked for by name: every byte, console or not. Without -o, a console
        // gets what it can draw (ConsoleBody); a file or a pipe gets every byte.
        string? bodyFile = outFile == "-" ? null : outFile;
        bool consoleLimits = services.StdoutIsTerminal && outFile is null;
        bool selectMissed = false;
        if (selectPath is not null && response.Error is null)
        {
            if (TrySelectJsonPath(response.Body, selectPath, rawSelect, out string selected, out string? selErr))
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
            if (bodyFile is not null && response.Error is null) File.WriteAllBytes(bodyFile, response.Body);
            stdout.WriteLine(BuildEnvelope(response, includeBody: bodyFile is null, diff: diff, timing: timing ? phases : null));
        }
        else if (response.Error is null)
        {
            if (include)
            {
                stdout.WriteLine($"{response.StatusCode} {response.ReasonPhrase}".Trim());
                foreach (var h in response.Headers) stdout.WriteLine($"{h.Key}: {h.Value}");
                stdout.WriteLine();
            }
            if (bodyFile is not null && continueAt is not null)
                WriteResumed(bodyFile, resumeFrom, response, quiet, stderr);
            else if (bodyFile is not null)
            {
                File.WriteAllBytes(bodyFile, response.Body);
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
        if (harPath is not null && harEntries is not null)
        {
            File.WriteAllText(harPath, HarWriter.Write(harEntries, harVersion));
            if (!quiet) stderr.WriteLine($"wrote HAR to {harPath} ({harEntries.Count} entr{(harEntries.Count == 1 ? "y" : "ies")})");
        }
        if (cassettePath is not null && response.Error is null)
        {
            try
            {
                var entry = CassetteArchive.FromExchange(0, request, response, includeSecrets: false);
                CassetteArchive.AppendEntry(cassettePath, entry, compress: true, includeSecrets: false, toolVersion: CliApp.ProductVersion);
                if (!quiet) stderr.WriteLine($"appended entry to cassette {cassettePath}");
            }
            catch (Exception ex) when (ex is FormatException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not update cassette '{cassettePath}': {ex.Message}");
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
        if (untilTimedOut || selectMissed) return ExitCodes.Failure;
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
        if (fail && response.StatusCode is >= 400) return ExitCodes.Failure;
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

    /// <summary>curl's --data-urlencode forms: "content", "=content", "name=content", "@file" and
    /// "name@file" — the content (or the file's text) percent-encoded, the name as written.</summary>
    internal static string UrlEncodedPart(string spec)
    {
        int eq = spec.IndexOf('=');
        int at = spec.IndexOf('@');
        if (at >= 0 && (eq < 0 || at < eq))
        {
            string name = spec[..at];
            string path = spec[(at + 1)..];
            if (!File.Exists(path)) throw new CliDataException($"--data-urlencode: file not found: {path}");
            string encodedFile = Uri.EscapeDataString(File.ReadAllText(path));
            return name.Length == 0 ? encodedFile : name + "=" + encodedFile;
        }
        if (eq < 0) return Uri.EscapeDataString(spec);
        if (eq == 0) return Uri.EscapeDataString(spec[1..]);
        return spec[..eq] + "=" + Uri.EscapeDataString(spec[(eq + 1)..]);
    }

    /// <summary>-C: a 206 continues the file from where it stopped; a 200 means the server ignored
    /// the range and sent everything, so the file is replaced; a 416 for a file that is already
    /// whole leaves it alone.</summary>
    private static void WriteResumed(string file, long from, ApiResponse response, bool quiet, TextWriter stderr)
    {
        if (response.StatusCode == 206 && from > 0)
        {
            using var stream = new FileStream(file, FileMode.OpenOrCreate, FileAccess.Write);
            stream.SetLength(from);
            stream.Seek(from, SeekOrigin.Begin);
            stream.Write(response.Body);
            if (!quiet) stderr.WriteLine($"resumed {file} at {OutputText.Size(from)}; now {OutputText.Size(stream.Length)}");
            return;
        }
        if (response.StatusCode == 416 && from > 0)
        {
            if (!quiet) stderr.WriteLine($"note: {file} is already complete ({OutputText.Size(from)}); nothing was downloaded.");
            return;
        }
        if (from > 0 && response.StatusCode is >= 200 and < 300 && !quiet)
            stderr.WriteLine("note: the server ignored the range and sent the whole file, so it was written from the start.");
        File.WriteAllBytes(file, response.Body);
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
        $"proxy {(t.Proxy switch { ProxyMode.None => "off", ProxyMode.Explicit => t.ProxyUrl is null ? "explicit" : MarkdownSecrets.RedactUrl(t.ProxyUrl), _ => "system" })}"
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
        string? harPath, bool harIncludeSecrets, string harVersion, bool quiet)
    {
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri))
            throw new CliUsageException($"--all-ips needs an absolute URL, got '{request.Url}'.");

        // A host that is already an IP literal has nothing to pin: it is one address by definition.
        bool literal = System.Net.IPAddress.TryParse(uri.Host.Trim('[', ']'), out _);
        var addresses = literal ? new[] { uri.Host } : ResolveAll(uri.Host);
        services.Log.Debug($"all-ips: {uri.Host} -> {string.Join(", ", addresses)}");

        var rows = new List<(string Address, ApiResponse Response)>();
        // One entry-set per address — the honest record of what --all-ips actually performed.
        var harEntries = harPath is not null ? new List<HarEntry>() : null;
        foreach (var address in addresses)
        {
            var pinned = literal
                ? transport
                : transport with { Resolve = new[] { new ResolveOverride(uri.Host, uri.Port, address) } };
            var response = services.Client.SendAsync(request, cert, transport: pinned,
                trustServerCertificate: trustServerCertificate,
                cookies: cookies, cancellationToken: services.Cancel).GetAwaiter().GetResult();
            rows.Add((address, response));
            harEntries?.AddRange(HarWriter.FromExchangeWithRedirects(request, response, harIncludeSecrets));
            LogErrorChain(response.Error, services);
            if (showRedirects && response.Redirects.Count > 0)
                stderr.WriteLine($"{address}:\n{OutputText.RedirectLines(response.Redirects)}");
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

        if (harPath is not null && harEntries is not null)
        {
            File.WriteAllText(harPath, HarWriter.Write(harEntries, harVersion));
            if (!quiet) stderr.WriteLine($"wrote HAR to {harPath} ({harEntries.Count} entr{(harEntries.Count == 1 ? "y" : "ies")})");
        }

        // A comparison run succeeds when any address answered; --fail keeps its own meaning on top.
        if (responded == 0) return ExitCodes.Failure;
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
        if (!consoleLimits && ResponseFormatter.TriesJsonFirst(response) && ResponseFormatter.IsWellFormedJson(response.Body))
        {
            using (var chunks = new TextWriterBufferWriter(stdout))
                ResponseFormatter.TryWriteJson(response.Body, chunks);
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

    private static IReadOnlyList<string> ResolveAll(string host)
    {
        System.Net.IPAddress[] found;
        try { found = System.Net.Dns.GetHostAddresses(host); }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ArgumentException)
        { throw new CliDataException($"Could not resolve {host}: {ex.Message}"); }
        if (found.Length == 0) throw new CliDataException($"Could not resolve {host}: no addresses.");
        return found.Select(a => a.ToString()).ToList();
    }

    /// <summary>Like <see cref="CliWorkspace.Load"/>, but a missing explicit workspace file yields an
    /// empty workspace instead of an error — --capture is allowed to create the file on save. A
    /// corrupt *live* state (no --workspace given) is tolerated the same way the GUI tolerates it:
    /// warn on stderr and start fresh, rather than failing every plain send. An explicit --workspace
    /// keeps its current behavior — a corrupt file the caller named is a data error.</summary>
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    private static AppState LoadWorkspaceLightOrEmpty(string? workspace, CliServices services, TextWriter stderr)
    {
        string path = workspace ?? services.LiveStatePath;
        if (!WorkspaceStore.Exists(path)) return new AppState();
        try
        {
            var state = WorkspaceStore.LoadLightFrom(path);
            CliWorkspace.ReportSecretWarnings(state, stderr);
            return state;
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
        TextWriter stdout,
        TextWriter stderr,
        CliServices services)
    {
        while (!services.Cancel.IsCancellationRequested)
        {
            var response = services.Client.SendAsync(request, cert,
                transport: transport,
                trustServerCertificate: trustCert,
                cookies: cookieJar, wireLog: null, cancellationToken: services.Cancel).GetAwaiter().GetResult();
            string stamp = DateTime.Now.ToString("HH:mm:ss");
            if (selectPath is not null && response.Error is null &&
                TrySelectJsonPath(response.Body, selectPath, rawSelect, out string val, out _))
            {
                stdout.WriteLine($"[{stamp}] {OutputText.MetaLine(response)}  =>  {val}");
            }
            else
            {
                stdout.WriteLine($"[{stamp}] {OutputText.MetaLine(response)}");
            }
            stdout.Flush();
            try { Task.Delay(interval, services.Cancel).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { break; }
        }
        return ExitCodes.Ok;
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

    private static AppState LoadWorkspaceOrEmpty(string? workspace, CliServices services, TextWriter stderr)
    {
        if (workspace is not null && !WorkspaceStore.Exists(workspace)) return new AppState();
        if (workspace is null)
        {
            try { return CliWorkspace.Load(null, services.LiveStatePath, stderr); }
            catch (CliDataException ex)
            {
                // A captured token is saved back after the send; that save must not replace the
                // workspace it could not read, so a copy of it is kept first.
                string? kept = AppState.PreserveUnreadable(services.LiveStatePath);
                stderr.WriteLine($"warning: could not read the live state ({ex.Message}) — continuing without saved tokens/environments" +
                                 (kept is null ? "" : $"; the file was kept as {kept}"));
                return new AppState();
            }
        }
        return CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
    }

    private static void SaveState(AppState state, string? workspace, CliServices services, TextWriter stderr)
    {
        if (workspace is null && services.IsGuiRunning())
        {
            stderr.WriteLine("note: the GUI is running — captured values were not saved (it would overwrite them on close).");
            return;
        }
        string path = workspace ?? services.LiveStatePath;
        try { CliWorkspace.ReportSaveResult(WorkspaceStore.SaveTo(state, path), path, stderr); }
        catch (Exception ex) { stderr.WriteLine($"warning: could not save captured values: {ex.Message}"); }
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
