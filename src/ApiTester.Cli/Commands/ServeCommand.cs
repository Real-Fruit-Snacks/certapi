using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static partial class ServeCommand
{
    public static string Help => HelpText.For("serve");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services) =>
        new Session(args, stdout, stderr, services).Run();

    /// <summary>One `certapi serve`: what was typed or set in the profile, and the gateway made from it.
    /// The constructor reads the options, and Run takes the steps in order. Most steps are methods in
    /// the other ServeCommand.*.cs files.</summary>
    private sealed partial class Session
    {
        private readonly Args args;
        private readonly TextWriter stdout, stderr;
        private readonly CliServices services;
        private readonly ServeProfile? sp;

        // What was typed, or else what the profile says.
        private readonly string store;
        private readonly string? portRaw, winUser, winPass, token, timeoutRaw, workspace, allowRaw;
        private readonly string? maxBodyRaw, maxConnectionsRaw, maxRequestsRaw, lifetimeRaw;
        private readonly bool insecure, windowsAuth, quiet, forwarded, check, printPac, openTyped, vhost;
        private readonly string? openPath, vhostSuffix, cookieJarFile;
        private readonly List<string> upstreamSpecs, routesFiles;
        private readonly bool tls, tlsTrust, tlsUntrust, h2Listener;
        private readonly bool browserBundle, cors, corsNoCredentials, rewriteCookies, rewriteLocation, allowUpgrade, rewriteOrigin;
        private readonly bool stripCsp, framingTyped, rewriteBody, refererFallback, cookieJar, autoToken;
        private readonly string? corsOrigins, corsMaxAgeRaw;
        private readonly List<string> frameOrigins, corsHeaderSpecs, corsExposeSpecs, corsMethodSpecs;
        private readonly List<string> requestHeaderSets, requestHeaderRemovals, responseHeaderSets, responseHeaderRemovals;
        private readonly TransportOverrides transportOverrides;
        private readonly string? shadowUrlRaw, shadowRateRaw, shadowCertSel, shadowCertPassword, shadowKeyFile, shadowTimeoutRaw, shadowMaxBodyRaw;
        private readonly string? shadowDiffPath, shadowExportSuitePath, recordPath, replayPath;
        private readonly List<string> shadowCaFiles, shadowIgnores;
        private readonly bool shadowInsecure, recordIncludeSecrets;
        private string? listen;

        // What the checks made of it.
        private Uri? shadowUri;
        private double shadowRate = 1.0;
        private int shadowTimeoutSec = 10, shadowMaxBody = 1024 * 1024;
        private ExtraRootSet? shadowExtraRoots;
        private X509Certificate2? cert, shadowCert;
        private List<string> positionals = [];
        private IReadOnlyList<GatewayRouteSpec>? profileSites;
        private int port, timeoutSeconds, maxConnections, maxRequests, corsMaxAge;
        private TimeSpan connectionLifetime;
        private long? maxBody;
        private UpstreamAllowlist? allow;
        private IReadOnlyList<string>? corsAllowHeaders, corsExposeHeaders;
        private List<string>? corsAllowMethods;

        // The gateway, each part set by the step that makes it.
        private HeaderRules headerRules = null!;
        private bool anyHeaderRule;
        private GatewayRoutes routes = null!;
        private TransportOptions transport = null!;
        private ServeLog serveLog = null!;
        private string scheme = "http";
        private BrowserOptions browser = null!;
        private AppState trustState = null!;
        private TrustPredicates trustPredicates = null!;
        private MtlsGateway gateway = null!;
        private GatewayWebSocketRelay? relay;
        private VirtualHosts? vhosts;
        private ServePolicy policy = null!;
        private HarReplaySource? replay;
        private GatewayRecorder? recorder;
        private List<string> summary = [];
        private ConsoleClose console = null!;
        // Every certificate the gateway is given, with how it was chosen, so a renewal is found while it runs.
        private readonly List<(X509Certificate2 Certificate, CertificateOrigin Origin)> watchedCertificates = [];

        public Session(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
        {
            (this.args, this.stdout, this.stderr, this.services) = (args, stdout, stderr, services);
            // The profile's serve section supplies anything not typed: a flag on the command line
            // always wins, the same rule every other command follows.
            sp = services.Profile?.Serve;
            portRaw = args.Value("--port") ?? sp?.Port?.ToString();
            store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
            insecure = args.Switch("--insecure", services.Profile?.Insecure);
            bool windowsAuthTyped = args.Flag("--windows-auth", "--ntlm", "--negotiate");
            bool windowsAuthOff = args.Negated("--windows-auth");
            if (windowsAuthTyped && windowsAuthOff)
                throw new CliUsageException("--windows-auth and --no-windows-auth contradict each other; give one.");
            string? winUserTyped = args.Value("--windows-user");
            string? winPassTyped = args.Value("--windows-password");
            // Windows credentials are one choice: typed ones replace the profile's as a pair.
            bool windowsCredsTyped = windowsAuthTyped || windowsAuthOff || winUserTyped is not null || winPassTyped is not null;
            windowsAuth = windowsCredsTyped ? windowsAuthTyped : sp?.WindowsAuth == true;
            winUser = windowsCredsTyped ? winUserTyped : sp?.WindowsUser;
            winPass = windowsCredsTyped ? winPassTyped : sp?.WindowsPassword;
            if (winPass is not null && winUser is null)
                throw new CliUsageException("--windows-password needs --windows-user.");
            token = args.Value("--token") ?? sp?.Token;
            // An empty value — an unset variable in a script, say — would satisfy the token check for
            // anyone who sends an empty header, while the banner says a token is required.
            if (token is not null && token.Trim().Length == 0)
                throw new CliUsageException("--token needs a value: an empty token would let any caller in.");
            timeoutRaw = args.Value("--timeout") ?? sp?.Timeout?.ToString();
            workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
            quiet = args.Flag("-q", "--quiet");
            upstreamSpecs = args.Values("--upstream");
            routesFiles = args.Values("--routes");
            // --browser is a bundle over the four accommodations, each of which still works on its own;
            // the flag is read first so every one of them is consumed either way.
            browserBundle = args.Switch("--browser", sp?.Browser);
            // --cors may be repeated with origins, which add up; a bare --cors among them changes nothing.
            bool corsTyped = false;
            var corsOriginList = new List<string>();
            while (args.OptionalValue(out var oneCors, "--cors"))
            {
                corsTyped = true;
                if (oneCors is not null) corsOriginList.Add(oneCors);
            }
            bool corsOff = args.Negated("--cors");
            if (corsTyped && corsOff) throw new CliUsageException("--cors and --no-cors contradict each other; give one.");
            if (!corsTyped && !corsOff && sp?.Cors == true) { corsTyped = true; corsOriginList.AddRange(sp.CorsOrigins); }
            corsOrigins = corsOriginList.Count == 0 ? null : string.Join(",", ParseOrigins(string.Join(",", corsOriginList))!);
            cors = corsTyped || (browserBundle && !corsOff);
            // --no-cors and --no-browser switch off all of a profile's CORS, also what shapes it.
            var corsProfile = !cors && (corsOff || sp?.Cors == true || sp?.Browser == true) ? null : sp;
            rewriteCookies = args.Flag("--rewrite-cookies") || browserBundle;
            rewriteLocation = args.Flag("--rewrite-location") || browserBundle;
            allowUpgrade = args.Flag("--allow-upgrade") || browserBundle;
            rewriteOrigin = args.Flag("--rewrite-origin") || browserBundle;
            stripCsp = args.Flag("--strip-csp") || browserBundle;
            // --allow-framing [<origins>]: not in --browser, since it lowers a page's clickjacking guard.
            framingTyped = false;
            frameOrigins = new List<string>();
            while (args.OptionalValue(out var oneFrame, "--allow-framing"))
            {
                framingTyped = true;
                if (oneFrame is null) continue;
                foreach (var o in oneFrame.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    // Written into a CSP header, so nothing but an origin pattern may get through.
                    if (!System.Text.RegularExpressions.Regex.IsMatch(o, @"^https?://(\*\.)?[A-Za-z0-9.\-]+(:(\d{1,5}|\*))?$|^https?://\[[0-9A-Fa-f:]+\](:(\d{1,5}|\*))?$"))
                        throw new CliUsageException($"--allow-framing '{o}': give an origin such as http://localhost:3000 (a * port or *. subdomain is allowed).");
                    frameOrigins.Add(o);
                }
            }
            openTyped = args.OptionalValue(out openPath, "--open");
            // Not part of --browser: it buffers and decompresses page bodies, which the relay never does
            // unless asked by name.
            rewriteBody = args.Switch("--rewrite-body", sp?.RewriteBody);
            refererFallback = args.Flag("--referer-fallback") || browserBundle;
            cookieJar = args.OptionalValue(out cookieJarFile, "--cookie-jar");
            bool cookieJarOff = args.Negated("--cookie-jar");
            if (cookieJar && cookieJarOff) throw new CliUsageException("--cookie-jar and --no-cookie-jar contradict each other; give one.");
            if (!cookieJar && !cookieJarOff && sp?.CookieJar == true) { cookieJar = true; cookieJarFile = sp.CookieJarFile; }
            autoToken = args.Switch("--auto-token", sp?.AutoToken);
            corsMaxAgeRaw = args.Value("--cors-max-age") ?? corsProfile?.CorsMaxAge?.ToString(System.Globalization.CultureInfo.InvariantCulture);
            corsHeaderSpecs = args.Values("--cors-headers");
            if (corsHeaderSpecs.Count == 0 && corsProfile?.CorsHeaders is { } profileHeaders) corsHeaderSpecs = profileHeaders.ToList();
            corsExposeSpecs = args.Values("--cors-expose");
            if (corsExposeSpecs.Count == 0 && corsProfile?.CorsExpose is { } profileExpose) corsExposeSpecs = profileExpose.ToList();
            corsMethodSpecs = args.Values("--cors-methods");
            if (corsMethodSpecs.Count == 0 && corsProfile?.CorsMethods is { } profileMethods) corsMethodSpecs = profileMethods.ToList();
            corsNoCredentials = args.Flag("--cors-no-credentials") || corsProfile?.CorsCredentials == false;
            // Header rules are not a browser concern (they work with or without --browser), but they are
            // read alongside the browser flags here so every repeatable option is consumed before
            // Positionals() runs.
            requestHeaderSets = args.Values("--request-header");
            requestHeaderRemovals = args.Values("--remove-request-header");
            responseHeaderSets = args.Values("--response-header");
            responseHeaderRemovals = args.Values("--remove-response-header");
            transportOverrides = TransportFlags.Parse(args, out bool showRedirects, environment: null, services.Profile);
            // The gateway hands back the 3xx and the bytes a site sent, over HTTP/1.1 or HTTP/2.
            if (transportOverrides.Version is HttpVersionMode.Http3)
                throw new CliUsageException("serve connects to its sites over HTTP/1.1 or HTTP/2; --http3 cannot be used with it.");
            if (transportOverrides.FollowAsked || transportOverrides.MaxRedirects is not null || showRedirects)
                throw new CliUsageException("serve follows no redirects, its caller gets each 3xx as the site sent it: -L/--location, --max-redirs and --show-redirects cannot be used with it.");
            if (Typed("--compressed"))
                throw new CliUsageException("serve decompresses nothing, its caller gets the bytes the site sent: --compressed cannot be used with it.");
            allowRaw = args.ListValue("--allow") ?? (sp is { Allow.Count: > 0 } ? string.Join(",", sp.Allow) : null);
            listen = args.Value("--listen") ?? sp?.Listen;
            vhost = args.OptionalValue(out vhostSuffix, "--vhost");
            bool vhostOff = args.Negated("--vhost");
            if (vhost && vhostOff) throw new CliUsageException("--vhost and --no-vhost contradict each other; give one.");
            if (!vhost && !vhostOff && sp?.Vhost == true) { vhost = true; vhostSuffix = sp.VhostSuffix; }
            forwarded = args.Switch("--forwarded", sp?.Forwarded);
            maxBodyRaw = args.Value("--max-body") ?? sp?.MaxBody;
            maxConnectionsRaw = args.Value("--max-connections") ?? sp?.MaxConnections?.ToString();
            maxRequestsRaw = args.Value("--max-requests") ?? sp?.MaxRequests?.ToString();
            lifetimeRaw = args.Value("--connection-lifetime") ?? sp?.ConnectionLifetime?.ToString();

            check = args.Flag("--check");
            printPac = args.Flag("--print-pac");
            tls = args.Switch("--tls", sp?.Tls);
            tlsTrust = args.Flag("--tls-trust");
            tlsUntrust = args.Flag("--tls-untrust");
            h2Listener = args.Flag("--h2-listener");
            shadowUrlRaw = args.Value("--shadow");
            shadowRateRaw = args.Value("--shadow-rate");
            shadowCertSel = args.Value("--shadow-cert");
            shadowCertPassword = args.Value("--shadow-cert-password");
            shadowKeyFile = args.Value("--shadow-key-file");
            shadowCaFiles = args.Values("--shadow-ca-file");
            shadowInsecure = args.Flag("--shadow-insecure");
            shadowTimeoutRaw = args.Value("--shadow-timeout");
            shadowMaxBodyRaw = args.Value("--shadow-max-body");
            shadowIgnores = args.Values("--shadow-ignore");
            shadowDiffPath = args.Value("--shadow-diff");
            shadowExportSuitePath = args.Value("--shadow-export-suite");
            recordPath = args.Value("--record");
            replayPath = args.Value("--replay");
            recordIncludeSecrets = args.Flag("--record-include-secrets");
        }

        public int Run()
        {
            ReadShadowOptions();
            CheckRecordAndReplay();
            if (h2Listener) CheckHttp2Listener();
            if (services.SafeMode) CheckSafeMode();
            if (tlsUntrust)
            {
                // A standalone maintenance action: it removes a certificate this tool installed and has
                // nothing to do with starting a listener.
                if (tls || tlsTrust)
                    throw new CliUsageException("--tls-untrust is a standalone action; run 'certapi serve --tls-untrust' on its own.");
                return UntrustGatewayCertificate(stderr);
            }
            CheckListenAddress();
            ResolveCertificate();
            ReadSites();
            ReadPortAndLimits();
            ReadAllowedHosts();
            ReadCorsShape();
            ReadHeaderRules();
            BuildRoutes();
            BuildTransport();

            // Written by a background thread (ServeLog): a console that blocks (a QuickEdit selection)
            // or draws slowly (a remote session) must never hold up a request the gateway is relaying.
            using var openLog = serveLog = new ServeLog(stderr, rateLimit: services.StderrIsTerminal, heldBack: services.Log.Note);
            DescribeBrowser();
            LoadTrust();
            using var openGateway = gateway = services.GatewayFactory(
                routes, cert, insecure, TimeSpan.FromSeconds(timeoutSeconds), transport, trustPredicates.For);
            SetUpGateway();
            BuildVirtualHosts();
            BuildPolicy();
            LoadReplay();
            recorder = recordPath is not null ? new GatewayRecorder(recordIncludeSecrets) : null;
            Summarize();
            ResolveShadowTarget();

            if (printPac) return PrintPac();
            MakeSureOf("--record", recordPath);
            MakeSureOf("--shadow-diff", shadowDiffPath);
            MakeSureOf("--shadow-export-suite", shadowExportSuitePath);

            if (check) return ReportCheck();

            // The recording, the cookie jar and the shadow results are written at the end, so closing the
            // console window has to let the gateway come to it.
            using var openConsole = console = new ConsoleClose(services.Cancel);
            return h2Listener ? ServeHttp2() : ServeHttp();
        }

        // Whether an option is on the command line, for those a shared reader has taken already.
        private bool Typed(string name) => args.Original.Any(t => t.Equals(name, StringComparison.OrdinalIgnoreCase) ||
            t.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase));

        private void ResolveCertificate()
        {
            // Resolve the certificate before Positionals() rejects its options (store or a file). The
            // standalone --tls-untrust path above returns before this, so it never touches the store to
            // resolve a client certificate it will never use.
            cert = CliCert.Resolve(args, store, services, stderr, Environment.GetEnvironmentVariable, out var certOrigin);
            if (cert is not null && certOrigin is not null) watchedCertificates.Add((cert, certOrigin));
        }

        private void ReadSites()
        {
            positionals = args.Positionals();
            // The positional upstream is sugar for --upstream /=<url>, so one form, the other, or both
            // is fine — but a gateway with nothing to forward to, or a second bare URL with no mount
            // point to tell it apart from the first, has no sensible reading.
            if (positionals.Count > 1) throw new CliUsageException(Help);
            // Sites are one choice too: any typed on the command line replace the profile's list
            // whole, rather than mixing two lists nobody wrote together.
            bool sitesTyped = positionals.Count > 0 || upstreamSpecs.Count > 0 || routesFiles.Count > 0;
            profileSites = !sitesTyped && sp is { Sites.Count: > 0 } ? sp.Sites : null;
            if (sitesTyped && sp is { Sites.Count: > 0 })
                stderr.WriteLine($"note: sites given on the command line replace the {sp.Sites.Count} in profile '{services.Profile!.Name}'.");
            if (!sitesTyped && profileSites is null && allowRaw is null) throw new CliUsageException(Help);
        }
    }

    private static X509Certificate2 ResolveShadowCert(string selector, string? password, string? keyFile, string store, CliServices services)
    {
        if (File.Exists(selector))
        {
            try { return services.Own(CertificateFileLoader.Load(selector, password, keyFile)); }
            catch (CertificateFileException ex) { throw new CliDataException($"--shadow-cert: {ex.Message}"); }
        }
        if (password is not null || keyFile is not null)
            throw new CliUsageException($"--shadow-cert-password and --shadow-key-file belong to a certificate file, and --shadow-cert names none ('{selector}' is no file).");
        bool includeLocalMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        var items = services.ListCertificates(includeLocalMachine);
        var matches = items.Where(c =>
            c.Thumbprint.Equals(selector, StringComparison.OrdinalIgnoreCase) ||
            c.Subject.Contains(selector, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0)
            throw new CliDataException($"--shadow-cert: no certificate matching '{selector}' in {store} store (and no file found at that path).");
        if (matches.Count > 1)
            throw new CliDataException($"--shadow-cert: '{selector}' matched {matches.Count} certificates; use a full thumbprint.");
        return services.Own(services.FindCertificate(matches[0].Thumbprint)
            ?? throw new CliDataException($"--shadow-cert: could not open certificate {matches[0].Thumbprint}."));
    }

    /// <summary>`serve --tls-untrust`: remove a previously trusted gateway certificate and exit. A
    /// standalone maintenance action — it never generates a certificate or binds a port, so it reads
    /// only the cached one on disk, if any.</summary>
    private static int UntrustGatewayCertificate(TextWriter stderr)
    {
        using var cert = GatewayCertificate.TryLoadCached();
        if (cert is null)
        {
            stderr.WriteLine("no gateway certificate is cached, so there is nothing to untrust.");
            return ExitCodes.Ok;
        }

        string thumb = LoopbackTlsBinding.NormalizeThumbprint(cert.Thumbprint!);
        if (GatewayCertificate.Untrust(thumb))
            stderr.WriteLine($"removed the gateway certificate {thumb} from CurrentUser\\Root.");
        else
            stderr.WriteLine($"the gateway certificate {thumb} was not in CurrentUser\\Root; nothing to remove.");
        // And any earlier one this tool generated and later replaced, still trusted from before.
        foreach (var previous in GatewayCertificate.PreviousThumbprints())
        {
            string p = LoopbackTlsBinding.NormalizeThumbprint(previous);
            if (!p.Equals(thumb, StringComparison.OrdinalIgnoreCase) && GatewayCertificate.Untrust(p))
                stderr.WriteLine($"removed an earlier gateway certificate {p} from CurrentUser\\Root.");
            if (LoopbackTlsBinding.RemoveMachineCopy(p))
                stderr.WriteLine($"removed the copy of {p} that --tls installed in LocalMachine\\My.");
        }
        // The copy --tls installed for http.sys, with a key persisted for the machine.
        if (LoopbackTlsBinding.RemoveMachineCopy(thumb))
            stderr.WriteLine($"removed the copy of {thumb} that --tls installed in LocalMachine\\My.");
        else if (OperatingSystem.IsWindows())
            stderr.WriteLine($"if --tls bound a port, a copy of {thumb} may remain in LocalMachine\\My; run this from an elevated prompt to remove it.");
        return ExitCodes.Ok;
    }

    /// <summary>Parses a repeatable "Name: value" flag using the same first-colon rule as the request
    /// commands: a header value is allowed to contain a colon of its own, so only the first one
    /// separates the name from the value.</summary>
    private static List<KeyValuePair<string, string>> ParseHeaderSets(IReadOnlyList<string> raw, string flag)
    {
        var result = new List<KeyValuePair<string, string>>();
        foreach (var entry in raw)
        {
            int colon = entry.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"{flag} expects \"Name: value\", got '{entry}'.");
            string value = entry[(colon + 1)..].Trim();
            if (HeaderValues.HasLineBreak(value))
                throw new CliUsageException($"{flag} '{entry[..colon].Trim()}': the value contains a line break or NUL character, which would be sent as another header line.");
            result.Add(new(entry[..colon].Trim(), value));
        }
        return result;
    }

    /// <summary>Header values a user wrote, as the gateway holds the ones it relays: sent as UTF-8.</summary>
    private static IReadOnlyList<KeyValuePair<string, string>> AsHeaderValues(IReadOnlyList<KeyValuePair<string, string>> typed)
    {
        var result = new List<KeyValuePair<string, string>>(typed.Count);
        foreach (var h in typed) result.Add(new(h.Key, MtlsGateway.AsHeaderValue(h.Value)));
        return result;
    }

    /// <summary>Parses a repeatable bare-header-name flag: an empty or whitespace-only name is a
    /// usage error rather than a removal rule that silently matches nothing.</summary>
    private static List<string> ParseHeaderRemovals(IReadOnlyList<string> raw, string flag)
    {
        var result = new List<string>();
        foreach (var entry in raw)
        {
            string name = entry.Trim();
            if (name.Length == 0) throw new CliUsageException($"{flag} needs a header name.");
            result.Add(name);
        }
        return result;
    }

    /// <summary>One --upstream mount: <c>name=url</c> (a site called <c>name</c>, mounted at
    /// <c>/name</c> and, under --vhost, at <c>name.gw.localhost</c>) or <c>/path=url</c> (a mount at
    /// a path). The URL must be spelled out in full: a mount point is a routing decision, and
    /// resolving a saved-website name per site would make it ambiguous which half of the spec a
    /// bare word belonged to.</summary>
    internal static GatewayRoute ParseUpstream(string spec)
    {
        // The first '=' only: a URL is allowed to contain more of them, in a query string.
        int eq = spec.IndexOf('=');
        if (eq <= 0)
            throw new CliUsageException(
                $"--upstream expects <name>=<url> or /<path>=<url> (for example api=https://api.internal), got '{MarkdownSecrets.RedactUrl(spec)}'.");

        string prefix = spec[..eq].Trim();
        string url = spec[(eq + 1)..].Trim();
        if (prefix.Length == 0)
            throw new CliUsageException($"--upstream needs a name or a path before the '=', got '{MarkdownSecrets.RedactUrl(spec)}'.");
        if (!Uri.TryCreate(url, UriKind.Absolute, out var upstream) ||
            (upstream.Scheme != Uri.UriSchemeHttp && upstream.Scheme != Uri.UriSchemeHttps))
            throw new CliUsageException($"--upstream needs an absolute http(s) URL after the '=', got '{MarkdownSecrets.RedactUrl(spec)}'.");
        RefuseCredentials(upstream, $"--upstream {prefix}");

        // Scheme + host + port only, as the positional form is: the forwarded path always replaces
        // whatever path was written here, so keeping one would only misdescribe where traffic goes.
        var authority = new Uri(upstream.GetLeftPart(UriPartial.Authority));
        if (prefix.StartsWith('/')) return new GatewayRoute(prefix, authority);
        if (!GatewayRoute.IsValidName(prefix))
            throw new CliUsageException(
                $"--upstream: a site name is letters, digits and inner hyphens (it is also a host name), got '{prefix}'. Write /{prefix}=… to mount it at a path instead.");
        string name = prefix.ToLowerInvariant();
        return new GatewayRoute("/" + name, authority) { Name = name };
    }

    /// <summary>A user name and password in an upstream's address would not be sent, and would show in
    /// the startup table and in /_certapi/routes. Refused, as in a --routes file.</summary>
    private static void RefuseCredentials(Uri upstream, string where)
    {
        if (upstream.UserInfo.Length > 0)
            throw new CliUsageException($"{where}: credentials do not belong in the upstream URL; use a certificate, --windows-user or --request-header.");
    }

    /// <summary>The sites in a --routes file, each with its certificate and settings resolved up
    /// front: a certificate or file that cannot be found is a startup error naming the site, not a
    /// handshake failure discovered from the browser later.</summary>
    internal static List<GatewayRoute> LoadRoutesFile(string path, string store, CliServices services, TextWriter stderr,
        ExtraRootSet? gatewayRoots = null, List<(X509Certificate2 Certificate, CertificateOrigin Origin)>? origins = null)
    {
        if (!File.Exists(path)) throw new CliDataException($"--routes: {path} does not exist.");
        IReadOnlyList<GatewayRouteSpec> specs;
        try { specs = GatewayRoutesFile.Parse(InputFile.ReadText(path), path, Path.GetDirectoryName(Path.GetFullPath(path))); }
        catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
        return BuildSites(specs, "--routes", store, services, stderr, gatewayRoots, origins);
    }

    /// <summary>Sites from their written form — a routes file or a profile — into the gateway's
    /// routes: certificate loaded, CA files merged with the gateway's own, Windows credentials and
    /// headers validated. One place, so the two sources can never mean different things.</summary>
    internal static List<GatewayRoute> BuildSites(IReadOnlyList<GatewayRouteSpec> specs, string where, string store,
        CliServices services, TextWriter stderr, ExtraRootSet? gatewayRoots,
        List<(X509Certificate2 Certificate, CertificateOrigin Origin)>? origins = null)
    {
        bool localMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        var routes = new List<GatewayRoute>();
        foreach (var spec in specs)
        {
            if (spec.Note is { } note) stderr.WriteLine("note: " + note);
            string label = $"{where} {spec.Name ?? spec.Prefix}";
            X509Certificate2? cert = null;
            if (spec.CertFile is not null)
            {
                try { cert = services.Own(CertificateFileLoader.Load(spec.CertFile, spec.CertPassword, spec.KeyFile)); }
                catch (CertificateFileException ex) { throw new CliDataException($"{label}: {ex.Message}"); }
                CliCert.NoteMissingIntermediates(spec.CertFile, cert.Thumbprint!, stderr, spec.CertPassword);
                origins?.Add((cert, new CertificateOrigin { File = spec.CertFile, Password = spec.CertPassword, KeyFile = spec.KeyFile }));
            }
            else if (spec.Cert is not null)
            {
                try { cert = CertPicker.Resolve(services.ListCertificates(localMachine), spec.Cert.Length == 0 ? null : spec.Cert, null, null, stderr).Certificate; }
                catch (CliUsageException ex) { throw new CliDataException($"{label}: {ex.Message}"); }
                catch (CliDataException ex) { throw new CliDataException($"{label}: {ex.Message}"); }
                origins?.Add((cert, new CertificateOrigin { Query = spec.Cert.Length == 0 ? null : spec.Cert, LocalMachine = localMachine }));
            }

            SiteSettings? settings = null;
            if (spec.HasSettings)
            {
                ExtraRootSet? roots = null;
                if (spec.CaFiles.Count > 0)
                {
                    var all = (gatewayRoots?.Sources ?? Array.Empty<string>()).Concat(spec.CaFiles).Distinct().ToList();
                    try { roots = TransportFlags.LoadExtraRoots(all); }
                    catch (CliUsageException ex) { throw new CliDataException($"{label}: {ex.Message}"); }
                }
                if (spec.Headers.Count > 0 &&
                    HeaderRules.TryCreate(spec.Headers, Array.Empty<string>(), Array.Empty<KeyValuePair<string, string>>(), Array.Empty<string>(), out var problem) is null)
                    throw new CliUsageException($"{label}: {problem}");
                settings = new SiteSettings
                {
                    Insecure = spec.Insecure,
                    ExtraRoots = roots,
                    CaFiles = spec.CaFiles,
                    Revocation = spec.Revocation is null ? null : TransportFlags.ParseRevocation(spec.Revocation),
                    WindowsAuth = spec.WindowsUser is not null ? WindowsAuthOptions.FromCredentials(spec.WindowsUser, spec.WindowsPassword)
                                : spec.WindowsAuth == true ? new WindowsAuthOptions(true) : null,
                    WindowsAuthOff = spec.WindowsAuth == false,
                    RequestHeaders = AsHeaderValues(spec.Headers),
                    Sni = spec.Sni,
                };
            }
            routes.Add(new GatewayRoute(spec.Prefix, spec.Upstream) { Certificate = cert, Name = spec.Name, Settings = settings });
        }
        return routes;
    }

    private static string? HeaderValue(IReadOnlyList<KeyValuePair<string, string>> headers, string name) =>
        headers.FirstOrDefault(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    /// <summary>Up to <paramref name="limit"/> bytes, and whether that was the whole stream.</summary>
    private static async Task<(byte[] Bytes, bool Complete)> ReadUpToAsync(Stream source, int limit, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        while (buffer.Length <= limit)
        {
            int read = await source.ReadAsync(chunk, ct);
            if (read == 0) return (buffer.ToArray(), true);
            buffer.Write(chunk, 0, read);
        }
        return (buffer.ToArray(), false);
    }

    /// <summary>The path a URL carries beyond "/", or null — what a site URL would silently lose.</summary>
    private static string? PathIn(string url) =>
        Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u) && u.AbsolutePath.TrimEnd('/').Length > 0
            ? u.AbsolutePath.TrimEnd('/') + "/" : null;

    /// <summary>The caller's cookies and the ones --cookie-jar holds for <paramref name="target"/> as
    /// one Cookie header, each name once. Without a jar the caller's headers go on as they came.</summary>
    private static IReadOnlyList<KeyValuePair<string, string>> WithJarCookies(
        IReadOnlyList<KeyValuePair<string, string>> headers, GatewayCookieJar? jar, Uri target)
    {
        if (jar is null) return headers;
        static bool IsCookie(KeyValuePair<string, string> h) => h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase);
        string sent = string.Join("; ", headers.Where(IsCookie).Select(h => h.Value));
        if (jar.Merge(target, sent.Length == 0 ? null : sent) is not { } merged) return headers;
        return headers.Where(h => !IsCookie(h)).Append(new("Cookie", merged)).ToList();
    }

    private static Uri ResolveUpstream(string value, string? workspace, CliServices services, TextWriter stderr)
    {
        if (Uri.TryCreate(value, UriKind.Absolute, out var abs) &&
            (abs.Scheme == Uri.UriSchemeHttp || abs.Scheme == Uri.UriSchemeHttps))
        {
            RefuseCredentials(abs, "<upstream>");
            return new Uri(abs.GetLeftPart(UriPartial.Authority));   // scheme + host + port only
        }

        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        var saved = state.SavedBaseUrls.FirstOrDefault(b =>
            b.Equals(value, StringComparison.OrdinalIgnoreCase) ||
            (Uri.TryCreate(b, UriKind.Absolute, out var u) && u.Host.Equals(value, StringComparison.OrdinalIgnoreCase)));
        if (saved is null || !Uri.TryCreate(saved, UriKind.Absolute, out var savedUri))
            throw new CliDataException($"'{value}' is not an absolute URL or a saved website. Use https://… or a saved website name.");
        RefuseCredentials(savedUri, $"saved website '{value}'");
        return new Uri(savedUri.GetLeftPart(UriPartial.Authority));
    }

    /// <summary>The origins named by --cors, or null when it was given without a value — which means
    /// "echo whoever asks", the loopback-only default.</summary>
    private static IReadOnlyList<string>? ParseOrigins(string? raw)
    {
        if (raw is null) return null;
        var origins = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        // Compared with the Origin header as it comes, so anything a browser never writes would refuse every page.
        for (int i = 0; i < origins.Length; i++)
        {
            string typed = origins[i];
            // A page of an app or an extension has a scheme of its own.
            origins[i] = (typed.Contains('*') ? null : CorsCommand.OriginOf(typed) ??
                    (typed.IndexOf("://", StringComparison.Ordinal) > 0 && !typed.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? typed.TrimEnd('/') : null))
                ?? throw new CliUsageException($"--cors '{typed}': give an origin such as https://app.example.com, without a wildcard.");
        }
        return origins;
    }

    /// <summary>Relay a WebSocket upgrade to the matched route's upstream. This path never enters
    /// MtlsGateway.ForwardAsync — HttpClient cannot carry an upgrade — so the plain HTTP relay keeps
    /// its exact semantics.</summary>
    private static async Task RelayUpgradeAsync(
        HttpListenerContext context, MtlsGateway gateway, GatewayWebSocketRelay relay,
        IReadOnlyList<KeyValuePair<string, string>> headers, string pathAndQuery, Action<string> log, CancellationToken ct)
    {
        var req = context.Request;
        string method = req.HttpMethod;
        // What the log calls this request: without the credentials its query may carry, which would
        // otherwise stay in a console's scrollback and in the --log-file.
        string Shown() => MarkdownSecrets.RedactUrl(pathAndQuery);

        // The same resolution — and the same off-host refusal — the HTTP relay applies: an upgrade
        // whose target walks off the route's upstream ("//evil.example/x") is refused before any
        // socket is opened, exactly as a request would be.
        GatewayRoute? route;
        Uri? target;
        try { route = gateway.ResolveTarget(pathAndQuery, out target, out _); }
        catch (GatewayTargetException)
        {
            try { context.Response.StatusCode = 400; context.Response.Close(); } catch { }
            log($"{method,-6} {Shown()}  -> 400 (off-host target)");
            return;
        }
        catch (GatewayHostNotAllowedException ex)
        {
            try { context.Response.StatusCode = 403; context.Response.Close(); } catch { }
            log($"{method,-6} {Shown()}  -> 403 ({ex.Message})");
            return;
        }
        if (route is null || target is null)
        {
            // Nothing is contacted and nothing is upgraded: there is no upstream under this path.
            try { context.Response.StatusCode = 404; context.Response.Close(); } catch { }
            log($"{method,-6} {Shown()}  -> 404 (no route)");
            return;
        }

        // Every subprotocol the browser offered, in its order: picking is the upstream's job, and
        // the browser is told the one it picked.
        var subProtocols = (req.Headers["Sec-WebSocket-Protocol"] ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        GatewayWebSocketRelay.Upstream? site = null;
        Exception? failure = null;
        try { site = await relay.ConnectAsync(GatewayWebSocketRelay.ToWebSocketUri(target), route, subProtocols, headers, ct); }
        catch (Exception ex) { failure = ex; }

        // Still an ordinary HTTP exchange until the accept succeeds, so a refusal is an ordinary
        // HTTP answer rather than a close frame. An upstream that was not reached picked nothing: the
        // first subprotocol offered then stands in, because a browser that is told none of those it
        // offered drops the connection before it reads why.
        HttpListenerWebSocketContext accepted;
        try { accepted = await context.AcceptWebSocketAsync(site is not null ? site.SubProtocol : subProtocols.FirstOrDefault()); }
        catch (Exception ex)
        {
            site?.Dispose();
            try { context.Response.StatusCode = 400; context.Response.Close(); } catch { }
            log($"{method,-6} {Shown()}  -> 400 (upgrade refused: {ex.Message})");
            return;
        }

        try
        {
            if (site is null)
            {
                await relay.RefuseAsync(accepted.WebSocket, failure!, ct);
                log($"{method,-6} {Shown()}  -> websocket failed ({failure!.Message})");
                return;
            }
            await relay.RelayAsync(accepted.WebSocket, site, ct);
            log($"{method,-6} {Shown()}  -> 101 (websocket closed)");
        }
        catch (Exception ex) { log($"{method,-6} {Shown()}  -> websocket failed ({ex.Message})"); }
        // The browser's socket belongs to the context that accepted it, so it is disposed here; the
        // relay disposes only its own.
        finally { accepted.WebSocket.Dispose(); }
    }

    /// <summary>The per-gateway knobs the request handler needs that are not routing, browser or
    /// header-rule concerns.</summary>
    private sealed record ServePolicy(string? Token, bool Forwarded, long? MaxBody, string LocalHost, string Scheme)
    {
        public GatewayCookieJar? CookieJar { get; init; }

        /// <summary>The gateway's load figures, for /_certapi/health. Set once the gateway runs.</summary>
        internal ServeHealth? Health { get; set; }
        public AppState? TokenState { get; init; }
        public bool RefererFallback { get; init; }
        /// <summary>`--vhost`: Host-header routing beside the path form. Null in path mode.</summary>
        public VirtualHosts? VirtualHosts { get; init; }
        /// <summary>No --listen: a caller from beyond loopback is refused even where the bound
        /// prefix (the wildcard --vhost needs) would have let it in.</summary>
        public bool LoopbackOnly { get; init; }
    }

    /// <summary>The sites whose own CORS headers this gateway has already said it replaced — kept
    /// per gateway (its options), so the note appears once per site, not on every response.</summary>
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<BrowserOptions,
        System.Collections.Concurrent.ConcurrentDictionary<string, bool>> UpstreamCorsNoted = new();

    private static async Task HandleAsync(
        HttpListenerContext context, MtlsGateway gateway, GatewayRoutes routes,
        BrowserOptions browser, HeaderRules headerRules, GatewayWebSocketRelay? relay, ServePolicy policy,
        HarReplaySource? replay, GatewayRecorder? recorder, string localBase,
        Action<string> log, CancellationToken ct)
    {
        var req = context.Request;
        var res = context.Response;
        string method = req.HttpMethod;
        string asSent = RequestBytes.Target(req);
        string pathAndQuery = asSent;
        // What the log calls this request: without the credentials its query may carry, which would
        // otherwise stay in a console's scrollback and in the --log-file.
        string Shown() => MarkdownSecrets.RedactUrl(pathAndQuery);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        // Set once the request goes to its site: the caller, for as long as it stays.
        CallerWatch.Caller? caller = null;
        string inRecording = "";
        try
        {
            RequestBytes.KeepHeaderBytes(req);
            string? contentType = req.Headers["Content-Type"];
            if (policy.LoopbackOnly && req.RemoteEndPoint is { } remote && !IPAddress.IsLoopback(remote.Address))
            {
                res.StatusCode = 403;
                res.Close();
                log($"{method,-6} {Shown()}  -> 403 (caller {remote.Address} is not loopback; --listen admits it)");
                return;
            }

            // DNS rebinding: a page on attacker.example whose name now resolves to 127.0.0.1 is
            // same-origin with the gateway, so no CORS rule applies to it. Its Host header still
            // names attacker.example, which no loopback-only gateway has any reason to answer.
            // With --listen beyond loopback callers use other names, and the token guards them.
            if (policy.LoopbackOnly && HostRefused(req.Headers["Host"]) is { } badHost)
            {
                res.StatusCode = 421;
                res.Close();
                log($"{method,-6} {Shown()}  -> 421 (Host '{badHost}' is not a name this gateway answers)");
                return;
            }

            // A request to a virtual host is the same request to its mount: the Host header picks
            // the prefix, and from here on the path-based gateway answers it. What the browser then
            // sees — Location, cookies, Origin — is measured against that host's own origin, with
            // the mount at its root, so nothing it is told carries the prefix.
            string? vhostMount = policy.VirtualHosts?.MountFor(req.Headers["Host"]);
            if (vhostMount is not null)
            {
                pathAndQuery = VirtualHosts.GatewayPath(vhostMount, pathAndQuery);
                var vhostRoute = new GatewayRoute(vhostMount, new Uri("https://unused.invalid"));
                var self = policy.VirtualHosts!;
                var pathFor = browser.GatewayPathFor;
                browser = browser with
                {
                    LocalOrigin = self.OriginFor(vhostRoute),
                    GatewayPathFor = pathFor is null ? null : target => self.UrlFor(target, pathFor)
                };
            }
            // The route a rewrite is told about: under a virtual host the mount is the origin's root.
            GatewayRoute ForBrowser(GatewayRoute r) => vhostMount is null ? r : r with { PathPrefix = "/" };
            // A gateway path from a browser-relative one (a Referer's path, say).
            string FromBrowser(string p) => vhostMount is null ? p : VirtualHosts.GatewayPath(vhostMount, p);

            // The headers of a site's answer as the caller gets them. With every accommodation off the
            // rewriter hands back the upstream's headers as they were, which is what keeps the default
            // relay faithful.
            IReadOnlyList<KeyValuePair<string, string>> ForCaller(IReadOnlyList<KeyValuePair<string, string>> from, GatewayRoute? site, BrowserOptions options)
            {
                if (site is not null)
                {
                    from = BrowserRewriter.RewriteResponseHeaders(from, req.Headers["Origin"], ForBrowser(site), options, out var warnings);
                    foreach (var warning in warnings)
                    {
                        // The upstream answering CORS itself is the same news on every response;
                        // said once per site, it is a hint rather than noise.
                        if (warning.StartsWith(BrowserRewriter.UpstreamCorsNote, StringComparison.Ordinal) &&
                            !UpstreamCorsNoted.GetOrCreateValue(browser).TryAdd(site.Upstream.Host, true)) continue;
                        log("warning: " + warning);
                    }
                }
                // After the browser rewrites, so a header the operator configured explicitly wins
                // over one the gateway injected — someone overriding Access-Control-Allow-Origin
                // deliberately gets their value. Applied whether or not any browser accommodation is
                // on: a header rule is not a browser concern.
                return headerRules.ApplyToResponse(from);
            }
            bool RewritesBody(int status, IReadOnlyList<KeyValuePair<string, string>> answer, bool whole = false) =>
                browser.RewriteBody &&
                !method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) &&
                status is not (204 or 206 or 304) &&
                HeaderValue(answer, "Content-Range") is null &&
                BodyRewriter.Applies(HeaderValue(answer, "Content-Type"), whole || HeaderValue(answer, "Content-Length") is not null);
            // Null for a body that cannot be read or names nothing to rewrite: it goes out byte for
            // byte, headers untouched.
            byte[]? Rewritten(byte[] body, GatewayRoute site, ref IReadOnlyList<KeyValuePair<string, string>> answer)
            {
                if (BodyRewriter.Rewrite(body, RecordedBody.EncodingOf(answer),
                        HeaderValue(answer, "Content-Type"), ForBrowser(site), browser) is not { } rewritten) return null;
                answer = answer
                    .Where(h => !h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) &&
                                !h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    .Append(new("Content-Length", rewritten.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                    .ToList();
                return rewritten;
            }

            // A CORS preflight is answered before the token check: a browser cannot attach
            // Authorization or a custom header to a preflight, so checking first would make
            // --token and --cors mutually exclusive. The preflight itself carries nothing and
            // reaches no upstream; the real request that follows it is still token-checked.
            if (browser.Cors && method.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase) &&
                req.Headers["Origin"] is not null && req.Headers["Access-Control-Request-Method"] is not null)
            {
                var earlyHeaders = HeaderList(req);
                var earlyReq = new GatewayRequest(method, pathAndQuery, earlyHeaders, null, contentType);
                if (BrowserRewriter.TryPreflight(earlyReq, browser) is { } early)
                {
                    res.StatusCode = early.StatusCode;
                    foreach (var h in early.Headers) res.Headers.Add(h.Key, h.Value);
                    res.Close();
                    log($"{method,-6} {Shown()}  -> {early.StatusCode} (preflight)");
                    return;
                }
            }

            // A preflight protects only what needs one: a form POST, an image or a WebSocket from
            // another site arrives without asking. Refused here, before anything is forwarded.
            if (BrowserRewriter.RefuseCrossSite(method, HeaderList(req), browser) is { } crossSite)
            {
                res.StatusCode = 403;
                res.Close();
                log($"{method,-6} {Shown()}  -> 403 ({crossSite})");
                return;
            }

            if (policy.Token is not null && !TokenOk(req, policy.Token))
            {
                res.StatusCode = 401;
                res.Close();
                log($"{method,-6} {Shown()}  -> 401 (token)");
                return;
            }

            // The gateway's own endpoints: never forwarded, never recorded.
            // Read from the path as sent, before a virtual host's mount is put in front of it, so
            // http://api.gw.localhost:8819/_certapi/health answers as the path form does.
            if (MtlsGateway.IsOwnEndpoint(asSent))
            {
                await AnswerSelfAsync(res, method, asSent, gateway, routes, policy, ct);
                log($"{method,-6} {Shown()}  -> {res.StatusCode} (gateway)");
                return;
            }

            // A path nothing owns, from a page the gateway served: send the browser to the same
            // path under that page's mount. A redirect rather than a silent forward, so the browser
            // ends up on the canonical gateway path and everything relative to it keeps working.
            if (policy.RefererFallback &&
                gateway.FallbackPathFor(pathAndQuery, req.Headers["Referer"], browser.LocalOrigin) is { } fallback)
            {
                res.StatusCode = 307;
                res.Headers.Add("Location", browser.LocalOrigin.GetLeftPart(UriPartial.Authority) + fallback);
                res.Close();
                log($"{method,-6} {Shown()}  -> 307 {MarkdownSecrets.RedactUrl(fallback)} (referer fallback)");
                return;
            }

            if (policy.MaxBody is { } limit && req.ContentLength64 > limit)
            {
                res.StatusCode = 413;
                res.Close();
                log($"{method,-6} {Shown()}  -> 413 (body {req.ContentLength64} > {limit})");
                return;
            }

            // Replay short-circuits before anything is forwarded: the recorded response is the
            // answer, and no upstream is contacted. A miss is the source's own no-match status.
            if (replay is not null)
            {
                var recorded = replay.Match(method, pathAndQuery, out var matchKind);
                if (recorded is not null)
                {
                    res.StatusCode = recorded.Status;
                    if (recorded.StatusText is { } st) res.StatusDescription = st;
                    GatewayRoute? site = null;
                    try { site = gateway.ResolveTarget(pathAndQuery, out _, out _); } catch (GatewayTargetException) { } catch (GatewayHostNotAllowedException) { }
                    // A session recorded with --rewrite-location has the site's mount in its paths already.
                    bool mounted = site is not null && site.PathPrefix != "/" &&
                        HeaderValue(recorded.Headers, "Location")?.StartsWith(site.PathPrefix + "/", StringComparison.Ordinal) == true;
                    var recordedHeaders = ForCaller(recorded.Headers, site, mounted ? browser with { RewriteLocation = false } : browser);
                    byte[] recordedBody = recorded.Body;
                    if (site is not null && RewritesBody(recorded.Status, recordedHeaders, whole: true))
                        recordedBody = Rewritten(recordedBody, site, ref recordedHeaders) ?? recordedBody;
                    foreach (var h in recordedHeaders)
                        try { res.Headers.Add(h.Key, h.Value); } catch (ArgumentException) { /* restricted header HttpListener manages */ }
                    await SendOwnAsync(res, method, recordedBody, ct);
                    log($"{method,-6} {Shown()}  -> {recorded.Status} (replay {matchKind})  {sw.ElapsedMilliseconds} ms");
                }
                else
                {
                    res.StatusCode = replay.Options.NoMatchStatus;
                    res.Close();
                    log($"{method,-6} {Shown()}  -> {replay.Options.NoMatchStatus} (replay miss)");
                }
                return;
            }

            // Without --allow-upgrade an upgrade request falls through to the plain relay exactly as
            // it always has, so nothing changes for callers who never asked for WebSockets.
            // The caller's headers, less the gateway's own secret: the token authenticates the
            // caller to the gateway and has no business reaching an upstream (or a recording).
            var headers = HopByHop.FromCaller(HeaderList(req));
            if (policy.Token is not null) headers = StripToken(headers, policy.Token);
            if (policy.Forwarded) headers = AddForwarded(headers, req, policy);

            // What a request to this site gets on top: the site's own headers, the browser rewrites, the
            // cookies --cookie-jar holds for it and the token --auto-token has.
            IReadOnlyList<KeyValuePair<string, string>> ForSite(IReadOnlyList<KeyValuePair<string, string>> from, GatewayRoute site, Uri target)
            {
                var result = MtlsGateway.WithSiteHeaders(from, site);
                result = BrowserRewriter.RewriteRequestHeaders(result, ForBrowser(site), browser,
                    p => { try { return gateway.ResolveTarget(FromBrowser(p), out var u, out _) is null ? null : u; } catch { return null; } });
                result = WithJarCookies(result, policy.CookieJar, target);
                if (policy.TokenState is not { } tokenState) return result;
                var mutable = new List<KeyValuePair<string, string>>(result);
                return TokenService.AutoAttach(tokenState, target.ToString(), mutable, out _) is null ? result : mutable;
            }

            if (relay is not null && browser.AllowUpgrade && req.IsWebSocketRequest)
            {
                var upgradeHeaders = headerRules.ApplyToRequest(headers);
                try
                {
                    if (gateway.ResolveTarget(pathAndQuery, out var wsTarget, out _) is { } wsRoute && wsTarget is not null)
                        upgradeHeaders = ForSite(upgradeHeaders, wsRoute, wsTarget);
                }
                catch (GatewayTargetException) { } catch (GatewayHostNotAllowedException) { }   // RelayUpgradeAsync answers these
                await RelayUpgradeAsync(context, gateway, relay, upgradeHeaders, pathAndQuery, log, ct);
                return;
            }

            Stream? requestBody = req.HasEntityBody ? req.InputStream : null;
            long? declaredLength = req.HasEntityBody && req.ContentLength64 >= 0 ? req.ContentLength64 : null;
            if (requestBody is not null && policy.MaxBody is { } cap)
                requestBody = new LimitedStream(requestBody, cap);
            // A small body with a declared length is read before it is forwarded, so it can be sent
            // again: a Windows sign-in (NTLM, Negotiate) answers the first send with 401 and the
            // handler repeats the request, and a send on a pooled connection the server has just
            // closed is retried. Both need a body that can be read twice. A larger or chunked body
            // streams through as it arrives and is never held whole.
            byte[]? smallBody = null;
            if (requestBody is not null && declaredLength is { } small && small <= ReplayableBodyBytes)
            {
                smallBody = new byte[small];
                // Bounded by --timeout, as a streamed body is (the upstream waits for it): a client
                // that stalls its upload is answered 504, not held until http.sys gives up.
                try { await requestBody.ReadExactlyAsync(smallBody, ct).AsTask().WaitAsync(gateway.UpstreamTimeout, ct); }
                catch (TimeoutException)
                { throw new TimeoutException($"The request body did not arrive within {gateway.UpstreamTimeout.TotalSeconds:0} s."); }
                requestBody = new MemoryStream(smallBody, writable: false);
            }
            // When recording, a streamed body goes upstream through a capture that keeps a copy of it
            // for the HAR, within the recording's limits.
            CapturingStream? requestCapture = null;
            if (recorder is not null && requestBody is not null && smallBody is null)
                requestBody = requestCapture = recorder.Capture(requestBody);
            // Disposed however this request ends, so a failed one hands its share of the budget back.
            using var requestCaptureLease = requestCapture;

            var gwReq = new GatewayRequest(method, pathAndQuery, headers, requestBody, contentType) { ContentLength = declaredLength };

            // A preflight is the browser asking the gateway's own permission, so the gateway answers
            // it. Forwarding it would ask the upstream a question about a policy that is not theirs.
            if (BrowserRewriter.TryPreflight(gwReq, browser) is { } preflight)
            {
                res.StatusCode = preflight.StatusCode;
                foreach (var h in preflight.Headers) res.Headers.Add(h.Key, h.Value);
                res.Close();
                log($"{method,-6} {Shown()}  -> {preflight.StatusCode} (preflight)");
                return;
            }

            // The rules describe what reaches the upstream, so they are applied to the forwarded
            // request and not to the preflight decision above — a preflight is answered here and
            // never forwarded, and a user rule must not be able to change the Origin that decision is
            // made on. With no request rules this hands back the very same header list, so the
            // forwarded request is identical to today's.
            var forwardHeaders = headerRules.ApplyToRequest(headers);
            // Where this request is going, for the per-upstream accommodations below. A path that
            // resolves nowhere is left for ForwardAsync to answer 404/403 exactly as before.
            GatewayRoute? targetRoute = null;
            Uri? targetUri = null;
            try { targetRoute = gateway.ResolveTarget(pathAndQuery, out targetUri, out _); } catch (GatewayTargetException) { } catch (GatewayHostNotAllowedException) { }
            if (targetRoute is not null && targetUri is not null) forwardHeaders = ForSite(forwardHeaders, targetRoute, targetUri);
            var forwardReq = gwReq with { Headers = forwardHeaders };

            caller = gateway.Callers.Watch(req.LocalEndPoint, req.RemoteEndPoint, ct);
            // While the site has not answered, only a request that changes nothing is given up with
            // its caller: a POST that is on its way is left to finish.
            bool onlyReads = method.Equals("GET", StringComparison.OrdinalIgnoreCase) || method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
            var gwResp = await gateway.ForwardAsync(forwardReq, onlyReads ? caller.Token : ct);
            if (policy.CookieJar is { } storeJar && targetUri is not null)
                storeJar.Store(targetUri, gwResp.Headers.Where(h => h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)).Select(h => h.Value));
            using (gwResp.Lifetime)
            {
                res.StatusCode = gwResp.StatusCode;
                if (gwResp.ReasonPhrase is { } reason) res.StatusDescription = reason;

                // The forward above refused a path that matches nothing, so this route is the one
                // the response came from.
                GatewayRoute? responseRoute = gateway.ResolveTarget(pathAndQuery, out _, out _);
                var responseHeaders = ForCaller(gwResp.Headers, responseRoute, browser);

                // --rewrite-body: a page's own URLs back through the gateway. Read whole (up to the
                // limit) because a URL can straddle any read boundary.
                byte[]? bodyPrefix = null;
                byte[]? rewrittenBody = null;
                if (responseRoute is not null && RewritesBody(gwResp.StatusCode, responseHeaders))
                {
                    var (buffered, complete) = await ReadUpToAsync(gwResp.Body, BodyRewriter.MaxBytes, caller.Token);
                    bodyPrefix = buffered;
                    if (complete) rewrittenBody = Rewritten(buffered, responseRoute, ref responseHeaders);
                }
                long? contentLength = null;
                async Task CopyBodyAsync(Stream destination)
                {
                    if (rewrittenBody is not null) { await destination.WriteAsync(rewrittenBody, ct); return; }
                    if (bodyPrefix is not null) await destination.WriteAsync(bodyPrefix, ct);
                    long sent = bodyPrefix?.Length ?? 0;
                    byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(81920);
                    try
                    {
                        // Under the caller's token: a site that says nothing more (a quiet event
                        // stream) is let go when the caller has left, not at its next event.
                        int read;
                        while ((read = await gwResp.Body.ReadAsync(buffer, caller.Token)) > 0)
                        {
                            await destination.WriteAsync(buffer.AsMemory(0, read), caller.Token);
                            sent += read;
                            caller.Reached();
                        }
                    }
                    // A caller may leave as soon as it has the last byte, before this end is seen here.
                    catch (OperationCanceledException) when (sent == contentLength) { }
                    finally { System.Buffers.ArrayPool<byte>.Shared.Return(buffer); }
                }

                foreach (var h in responseHeaders)
                {
                    if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    { if (long.TryParse(h.Value, out var cl)) contentLength = cl; continue; }
                    try { res.Headers.Add(h.Key, h.Value); } catch (ArgumentException) { /* restricted header HttpListener manages itself — skip */ }
                }
                // A 204 or 304 is over with its head. Chunked framing or a length of its own (a 304
                // may state the one its 200 would have) promises bytes, and a caller that keeps the
                // connection takes whatever follows for the start of the next response.
                if (gwResp.StatusCode is 204 or 304) res.ContentLength64 = 0;
                else if (contentLength is { } len) res.ContentLength64 = len;
                // HTTP/1.0 has no chunks: there the end of the connection is the end of the body.
                else if (req.ProtocolVersion.Minor > 0) res.SendChunked = true;

                if (recorder is null)
                {
                    await CopyBodyAsync(res.OutputStream);
                }
                else
                {
                    // Tee the body as it streams: the client gets every byte as it arrives, and the
                    // HAR a copy of it within the recording's limits (past them, the entry says the
                    // body was left out instead). A body over the per-body limit is relayed without
                    // being held; one under it is held until it is recorded.
                    using var responseCapture = recorder.Capture(res.OutputStream);
                    bool whole = false;
                    try { await CopyBodyAsync(responseCapture); whole = true; }
                    finally
                    {
                        // One that broke off is recorded as well: an event stream ends no other way.
                        using (requestCapture)
                        {
                            long? requestBodySize = requestCapture is { Overflowed: true } rq ? rq.Total : null;
                            long? responseBodySize = responseCapture.Overflowed ? responseCapture.Total : null;
                            // The captures' share of the budget is handed to the entry built from them;
                            // released when they are disposed, just after.
                            recorder.Record(
                                method, localBase + pathAndQuery, headers, smallBody ?? requestCapture?.Captured ?? Array.Empty<byte>(), contentType,
                                gwResp.StatusCode, gwResp.ReasonPhrase, responseHeaders, responseCapture.Captured, sw.Elapsed.TotalMilliseconds,
                                requestBodySize: requestBodySize, responseBodySize: responseBodySize,
                                heldReservation: (requestCapture?.Reserved ?? 0) + responseCapture.Reserved,
                                brokeOff: !whole);
                        }
                        inRecording = " (recorded)";
                    }
                }
            }
            res.Close();
            log($"{method,-6} {Shown()}  -> {gwResp.StatusCode}  {sw.ElapsedMilliseconds} ms" +
                (gwResp.Version == "2" ? "  HTTP/2" : "") +
                (gwResp.Attempts > 1 ? $"  ({gwResp.Attempts} attempts)" : "") +
                inRecording);
        }
        catch (OperationCanceledException) when (caller is { Left: true })
        {
            try { res.Abort(); } catch { /* it is closed already */ }
            log($"{method,-6} {Shown()}  -> given up: the caller has left  {sw.ElapsedMilliseconds} ms{inRecording}");
        }
        catch (GatewayRouteNotFoundException ex)
        {
            // Nothing was contacted: there is no upstream mounted under this path to contact.
            await AnswerFailureAsync(res, method, 404, "Not Found", ex.Message, ct);
            log($"{method,-6} {Shown()}  -> 404 (no route)");
        }
        catch (GatewayTargetException ex)
        {
            await AnswerFailureAsync(res, method, 400, "Bad Request", ex.Message, ct);
            log($"{method,-6} {Shown()}  -> 400 (off-host target)");
        }
        catch (GatewayHostNotAllowedException ex)
        {
            await AnswerFailureAsync(res, method, 403, "Forbidden", ex.Message, ct);
            log($"{method,-6} {Shown()}  -> 403 (host not allowed)");
        }
        catch (BodyTooLargeException ex)
        {
            await AnswerFailureAsync(res, method, 413, "Payload Too Large", null, ct);
            log($"{method,-6} {Shown()}  -> 413 ({ex.Message})");
        }
        catch (TimeoutException ex)
        {
            await AnswerFailureAsync(res, method, 504, "Gateway Timeout", ex.Message, ct);
            log($"{method,-6} {Shown()}  -> 504 ({ex.Message})");
        }
        catch (Exception ex)
        {
            await AnswerFailureAsync(res, method, 502, "Bad Gateway", ex.Message, ct);
            log($"{method,-6} {Shown()}  -> 502 ({ex.Message}){inRecording}");
        }
        finally { caller?.Dispose(); }
    }

    /// <summary>Tells the caller that its request failed: with an error of the gateway's own while
    /// nothing has been sent, and by breaking the connection off once the site's answer has begun.
    /// Leaving it open would have the caller wait for the rest of a response that never comes, where
    /// the site itself would have hung up.</summary>
    private static async Task AnswerFailureAsync(HttpListenerResponse res, string method, int status, string reason, string? message, CancellationToken ct)
    {
        try
        {
            // First, because it throws once the head is out. What the site's answer had set by then
            // (its framing, its Content-Encoding, its cookies) does not belong to this one.
            res.SendChunked = false;
            res.Headers.Clear();
            res.StatusCode = status;
            res.StatusDescription = reason;
            var bytes = message is null ? Array.Empty<byte>() : System.Text.Encoding.UTF8.GetBytes($"{status} {reason}: {message}");
            if (message is not null) res.ContentType = "text/plain";
            await SendOwnAsync(res, method, bytes, ct);
        }
        catch
        {
            try { res.Abort(); } catch { /* the caller is gone already */ }
        }
    }

    /// <summary>Ends an answer that the gateway has whole. A HEAD gets the length and no body:
    /// HttpListener takes none for it, and the caller would see its connection reset.</summary>
    private static async Task SendOwnAsync(HttpListenerResponse res, string method, byte[] body, CancellationToken ct)
    {
        res.ContentLength64 = body.Length;
        if (body.Length > 0 && !method.Equals("HEAD", StringComparison.OrdinalIgnoreCase)) await res.OutputStream.WriteAsync(body, ct);
        res.Close();
    }

    /// <summary>The gateway jar, pre-loaded from an encrypted file when one is named. A file this
    /// user cannot read is a data error up front, not a surprise at shutdown.</summary>
    private static GatewayCookieJar LoadGatewayJar(string? file, TextWriter stderr)
    {
        var jar = new GatewayCookieJar();
        if (file is null) return jar;
        if (!SecretProtection.Default.IsAvailable)
            throw new CliDataException("--cookie-jar <file>: the jar is only written encrypted (DPAPI), which this machine cannot do. Use --cookie-jar without a file to keep it in memory.");
        try
        {
            int loaded = jar.Load(file, SecretProtection.Default);
            if (loaded > 0) stderr.WriteLine($"loaded {loaded} cookie(s) from {file}.");
        }
        catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
        return jar;
    }

    /// <summary>No --listen, or one naming this machine's loopback: only local callers are answered.</summary>
    /// <summary>The Host header's name when it is not one a loopback-only gateway answers —
    /// a loopback address, <c>localhost</c> or <c>*.localhost</c> (which covers --vhost names) —
    /// or null when it is fine. A request with no Host is HTTP/1.0 and is let through.</summary>
    internal static string? HostRefused(string? hostHeader)
    {
        if (string.IsNullOrWhiteSpace(hostHeader)) return null;
        string host = hostHeader.Trim();
        if (host.StartsWith('['))
        {
            int close = host.IndexOf(']');
            host = close > 0 ? host[..(close + 1)] : host;
        }
        else if (host.LastIndexOf(':') is var colon and > 0) host = host[..colon];
        return BrowserRewriter.IsLocalHostName(host) ? null : host;
    }

    internal static bool IsLoopbackListen(string? listen) =>
        listen is null || listen.Trim() is "127.0.0.1" or "::1" or "[::1]" or "localhost";

    /// <summary>The HttpListener prefix for --listen: "+" and 0.0.0.0 become the wildcard prefix,
    /// an IPv6 literal gets its brackets, and loopback spellings collapse to the one already added.</summary>
    internal static string? ListenPrefix(string? listen, string scheme, int port)
    {
        if (listen is null) return null;
        return listen switch
        {
            "+" or "*" or "0.0.0.0" or "::" => $"{scheme}://+:{port}/",
            "localhost" or "127.0.0.1" => $"{scheme}://127.0.0.1:{port}/",
            "::1" => $"{scheme}://[::1]:{port}/",
            _ when listen.Contains(':') => $"{scheme}://[{listen}]:{port}/",
            _ => $"{scheme}://{listen}:{port}/"
        };
    }

    /// <summary>Constant-time on the token itself: a loopback timing side channel is a small thing,
    /// and so is the cost of not having one.</summary>
    private static bool TokenOk(HttpListenerRequest req, string token)
    {
        if (req.Headers["Authorization"] is { } auth && IsBearer(auth, token)) return true;
        string? custom = req.Headers["X-Certapi-Token"];
        return custom is not null && IsToken(custom, token);
    }

    /// <summary>Whether a header value is the token, sent as UTF-8 or in a western code page.</summary>
    private static bool IsToken(string value, string token) =>
        FixedTimeEquals(value, token) || FixedTimeEquals(value, MtlsGateway.AsHeaderValue(token));

    /// <summary>Whether an Authorization value is this token. The scheme's name is not case-sensitive
    /// (RFC 9110 §11.1).</summary>
    private static bool IsBearer(string authorization, string token) =>
        authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) &&
        IsToken(authorization[7..], token);

    private static bool FixedTimeEquals(string a, string b)
    {
        var ba = System.Text.Encoding.UTF8.GetBytes(a);
        var bb = System.Text.Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static List<KeyValuePair<string, string>> HeaderList(HttpListenerRequest req)
    {
        var headers = new List<KeyValuePair<string, string>>();
        foreach (string? key in req.Headers.AllKeys)
            if (key is not null)
                foreach (var v in req.Headers.GetValues(key) ?? Array.Empty<string>())
                    headers.Add(new(key, v));
        return headers;
    }

    /// <summary>The gateway's own credential never travels upstream. Only the matching header goes:
    /// an app's own Authorization (when the token arrived as X-Certapi-Token) is left alone.</summary>
    private static List<KeyValuePair<string, string>> StripToken(List<KeyValuePair<string, string>> headers, string token)
    {
        var kept = new List<KeyValuePair<string, string>>(headers.Count);
        foreach (var h in headers)
        {
            if (h.Key.Equals("X-Certapi-Token", StringComparison.OrdinalIgnoreCase)) continue;
            if (h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) && IsBearer(h.Value, token)) continue;
            kept.Add(h);
        }
        return kept;
    }

    /// <summary>X-Forwarded-For/Proto/Host plus Via, appended to any the caller already sent so a
    /// chain of proxies stays a chain.</summary>
    private static List<KeyValuePair<string, string>> AddForwarded(
        List<KeyValuePair<string, string>> headers, HttpListenerRequest req, ServePolicy policy)
    {
        var result = new List<KeyValuePair<string, string>>(headers);
        string caller = req.RemoteEndPoint?.Address.ToString() ?? "127.0.0.1";
        Append(result, "X-Forwarded-For", caller, ", ");
        if (!result.Any(h => h.Key.Equals("X-Forwarded-Proto", StringComparison.OrdinalIgnoreCase)))
            result.Add(new("X-Forwarded-Proto", policy.Scheme));
        if (!result.Any(h => h.Key.Equals("X-Forwarded-Host", StringComparison.OrdinalIgnoreCase)))
            result.Add(new("X-Forwarded-Host", req.Headers["Host"] ?? policy.LocalHost));
        Append(result, "Via", "1.1 certapi", ", ");
        return result;

        static void Append(List<KeyValuePair<string, string>> list, string name, string value, string separator)
        {
            int i = list.FindIndex(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (i < 0) list.Add(new(name, value));
            else list[i] = new(list[i].Key, list[i].Value + separator + value);
        }
    }

    internal const int DefaultMaxRequests = 256;

    /// <summary>Whether the gateway answers this request itself, contacting nothing: one of its own
    /// endpoints, or a CORS preflight under --cors (answered, or refused with 403, here). The same
    /// tests <see cref="HandleAsync"/> makes before either.</summary>
    internal static bool AnsweredHere(HttpListenerRequest req, BrowserOptions browser)
    {
        if (MtlsGateway.IsOwnEndpoint(req.RawUrl ?? "/")) return true;
        if (!browser.Cors || !req.HttpMethod.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase)) return false;
        RequestBytes.KeepHeaderBytes(req);
        return req.Headers["Origin"] is not null && req.Headers["Access-Control-Request-Method"] is not null;
    }

    /// <summary>A request past --max-requests: 503 and a line in the log, without starting it.</summary>
    private static async Task AnswerBusyAsync(HttpListenerContext context, int maxRequests, Action<string> log)
    {
        string method = context.Request.HttpMethod, target = MarkdownSecrets.RedactUrl(RequestBytes.Target(context.Request));
        try
        {
            var res = context.Response;
            res.StatusCode = 503;
            res.AddHeader("Retry-After", "1");
            var bytes = System.Text.Encoding.UTF8.GetBytes(
                $"503 Service Unavailable: the gateway is already handling {maxRequests} requests (--max-requests).");
            res.ContentType = "text/plain";
            await SendOwnAsync(res, method, bytes, CancellationToken.None);
        }
        catch { /* client already gone */ }
        log($"{method,-6} {target}  -> 503 (busy: {maxRequests} requests in flight, --max-requests)");
    }

    /// <summary>/_certapi/health and /_certapi/routes — the gateway describing itself. JSON, small,
    /// and never a forward.</summary>
    private static async Task AnswerSelfAsync(HttpListenerResponse res, string method, string pathAndQuery,
        MtlsGateway gateway, GatewayRoutes routes, ServePolicy policy, CancellationToken ct)
    {
        if (AnswerSelf(pathAndQuery, gateway, routes, policy) is not { } bytes)
        {
            res.StatusCode = 404;
            res.Close();
            return;
        }
        res.StatusCode = 200;
        res.ContentType = "application/json";
        await SendOwnAsync(res, method, bytes, ct);
    }

    /// <summary>The JSON for one of the gateway's own endpoints, or null when there is none at that path.</summary>
    private static byte[]? AnswerSelf(string pathAndQuery, MtlsGateway gateway, GatewayRoutes routes, ServePolicy policy)
    {
        string path = pathAndQuery.Split('?')[0].TrimEnd('/').ToLowerInvariant();
        byte[] bytes;
        switch (path)
        {
            case "/_certapi/health":
            case "/_certapi":
                bytes = CliJson.WriteIndentedUtf8(w =>
                {
                    w.WriteStartObject();
                    w.WriteString("status", "ok");
                    w.WriteString("version", CliApp.ProductVersion);
                    w.WriteNumber("routes", routes.All.Count);
                    w.WriteBoolean("dynamic", gateway.DynamicAllowlist is not null);
                    CliJson.WriteNullableInt(w, "maxConnectionsPerSite", gateway.MaxConnectionsPerSite);
                    if (policy.Health is null) w.WriteNull("load");
                    else { w.WritePropertyName("load"); policy.Health.WriteJson(w); }
                    w.WriteStartArray("certificates");
                    foreach (var c in gateway.PresentedCertificates())
                    {
                        w.WriteStartObject();
                        w.WriteString("subject", c.Subject);
                        w.WriteString("thumbprint", c.Thumbprint);
                        w.WriteString("notAfter", c.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture));
                        w.WriteNumber("daysLeft", (int)Math.Floor((c.NotAfter - DateTime.Now).TotalDays));
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteEndObject();
                });
                break;
            case "/_certapi/routes":
                bytes = CliJson.WriteIndentedUtf8(w =>
                {
                    w.WriteStartObject();
                    w.WriteStartArray("routes");
                    foreach (var r in routes.All)
                    {
                        w.WriteStartObject();
                        w.WriteString("name", r.DisplayName);
                        w.WriteString("prefix", r.PathPrefix);
                        w.WriteString("upstream", r.Upstream.ToString());
                        CliJson.WriteNullableString(w, "cert", (gateway.Current(r.Certificate) ?? gateway.CertificateFor(r.Upstream))?.Subject);
                        CliJson.WriteStringArray(w, "settings", r.Settings?.Describe() ?? Array.Empty<string>());
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    CliJson.WriteStringArray(w, "allow", gateway.DynamicAllowlist?.Entries);
                    CliJson.WriteNullableString(w, "dynamicPrefix", gateway.DynamicAllowlist is null ? null : MtlsGateway.DynamicPrefix + "<scheme>://<host>/");
                    w.WriteBoolean("forwarded", policy.Forwarded);
                    CliJson.WriteNullableLong(w, "maxBody", policy.MaxBody);
                    CliJson.WriteNullableInt(w, "cookieJar", policy.CookieJar is null ? null : policy.CookieJar.Count);
                    w.WriteBoolean("autoToken", policy.TokenState is not null);
                    w.WriteEndObject();
                });
                break;
            case "/_certapi/status":
                var now = DateTime.UtcNow;
                bytes = CliJson.WriteIndentedUtf8(w =>
                {
                    w.WriteStartObject();
                    w.WriteString("status", "ok");
                    w.WriteString("version", CliApp.ProductVersion);
                    if (policy.Health is null) w.WriteNull("load");
                    else { w.WritePropertyName("load"); policy.Health.WriteJson(w); }
                    w.WriteStartArray("sites");
                    foreach (var r in routes.All)
                    {
                        var c = gateway.Current(r.Certificate) ?? gateway.CertificateFor(r.Upstream);
                        w.WriteStartObject();
                        w.WriteString("name", r.DisplayName);
                        w.WriteString("prefix", r.PathPrefix);
                        w.WriteString("upstream", r.Upstream.ToString());
                        if (c is null) w.WriteNull("certificate");
                        else
                        {
                            w.WriteStartObject("certificate");
                            w.WriteString("subject", c.Subject);
                            w.WriteString("thumbprint", c.Thumbprint);
                            w.WriteString("expiresUtc", c.NotAfter.ToUniversalTime());
                            w.WriteNumber("daysRemaining", (int)Math.Floor((c.NotAfter.ToUniversalTime() - now).TotalDays));
                            w.WriteBoolean("expired", c.NotAfter.ToUniversalTime() <= now);
                            w.WriteEndObject();
                        }
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    CliJson.WriteStringArray(w, "allow", gateway.DynamicAllowlist?.Entries);
                    w.WriteEndObject();
                });
                break;
            default:
                return null;
        }
        return bytes;
    }

    private static string BuildPacScript(GatewayRoutes routes, UpstreamAllowlist? allow, int port)
    {
        var hosts = new List<string>();
        foreach (var r in routes.All)
            if (!hosts.Contains(r.Upstream.Host, StringComparer.OrdinalIgnoreCase))
                hosts.Add(r.Upstream.Host);
        if (allow is not null)
            foreach (var entry in allow.Entries)
                if (!hosts.Contains(entry, StringComparer.OrdinalIgnoreCase))
                    hosts.Add(entry);

        var sb = new System.Text.StringBuilder();
        sb.AppendLine("// Generated by certapi serve --print-pac");
        sb.AppendLine($"// Needs a proxy on 127.0.0.1:{port}, for example: certapi mitm --port {port}");
        sb.AppendLine("// certapi serve is a gateway, not a proxy, and cannot answer these requests itself.");
        sb.AppendLine("function FindProxyForURL(url, host) {");
        foreach (var h in hosts)
        {
            if (h == "*")
                sb.AppendLine($"  return \"PROXY 127.0.0.1:{port}; DIRECT\";");
            else if (h.StartsWith("*.", StringComparison.Ordinal))
                sb.AppendLine($"  if (shExpMatch(host, \"{h}\") || dnsDomainIs(host, \"{h[1..]}\")) return \"PROXY 127.0.0.1:{port}; DIRECT\";");
            else
                sb.AppendLine($"  if (localHostOrDomainIs(host, \"{h}\") || host.toLowerCase() === \"{h.ToLowerInvariant()}\") return \"PROXY 127.0.0.1:{port}; DIRECT\";");
        }
        sb.AppendLine("  return \"DIRECT\";");
        sb.Append('}');
        return sb.ToString();
    }

    private static readonly System.Text.Json.JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    /// <summary>k/m/g suffixes, case-insensitive; a bare number is bytes.</summary>
    internal static long? ParseSize(string raw)
    {
        string s = raw.Trim().ToLowerInvariant();
        long mult = 1;
        if (s.EndsWith('k')) { mult = 1024; s = s[..^1]; }
        else if (s.EndsWith('m')) { mult = 1024 * 1024; s = s[..^1]; }
        else if (s.EndsWith('g')) { mult = 1024L * 1024 * 1024; s = s[..^1]; }
        // A size too large to count is refused rather than wrapped into a negative limit that
        // would answer every request 413.
        return long.TryParse(s, out var n) && n > 0 && n <= long.MaxValue / mult ? n * mult : null;
    }

    /// <summary>A request body up to this size, with a declared length, is read before it is
    /// forwarded so the handler can send it again (see HandleAsync).</summary>
    internal const int ReplayableBodyBytes = 1024 * 1024;

    private sealed class BodyTooLargeException(long limit) : Exception($"request body exceeds --max-body {limit}");

    /// <summary>Counts what passes through and stops at the cap — for chunked bodies, which declare
    /// no length up front.</summary>
    private sealed class LimitedStream(Stream inner, long limit) : Stream
    {
        private long _read;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = inner.Read(buffer, offset, count);
            if ((_read += n) > limit) throw new BodyTooLargeException(limit);
            return n;
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = await inner.ReadAsync(buffer, cancellationToken);
            if ((_read += n) > limit) throw new BodyTooLargeException(limit);
            return n;
        }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
