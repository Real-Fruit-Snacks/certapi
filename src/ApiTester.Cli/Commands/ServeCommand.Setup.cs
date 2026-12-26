using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// The gateway: its sites, how it reaches them, what it does for a browser, and what it says of itself.
public static partial class ServeCommand
{
    private sealed partial class Session
    {
        private void BuildRoutes()
        {
            var routeList = new List<GatewayRoute>();
            // Resolve the positional upstream: an absolute http(s) URL, or a saved-website name.
            if (positionals.Count == 1)
                routeList.Add(new GatewayRoute("/", ResolveUpstream(positionals[0], workspace, services, stderr)));
            foreach (var spec in upstreamSpecs)
            {
                var site = ParseUpstream(spec);
                routeList.Add(site);
                // Only scheme, host and port are kept; a path in the URL would otherwise vanish unseen.
                if (PathIn(spec[(spec.IndexOf('=') + 1)..]) is { } dropped)
                    stderr.WriteLine($"note: --upstream {MarkdownSecrets.RedactUrl(spec)}: only the scheme, host and port are used; request {site.PathPrefix.TrimEnd('/')}{dropped}… to reach {dropped}….");
            }
            if (positionals.Count == 1 && PathIn(positionals[0]) is { } droppedRoot)
                stderr.WriteLine($"note: {MarkdownSecrets.RedactUrl(positionals[0])}: only the scheme, host and port are used; request {droppedRoot}… to reach it.");
            foreach (var routesFile in routesFiles) routeList.AddRange(LoadRoutesFile(routesFile, store, services, stderr, transportOverrides.ExtraRoots, watchedCertificates));
            if (profileSites is not null)
                routeList.AddRange(BuildSites(profileSites, $"profile '{services.Profile!.Name}'", store, services, stderr, transportOverrides.ExtraRoots, watchedCertificates));

            // Two upstreams on one mount point is a configuration mistake with no right answer, so it is
            // refused here rather than quietly sending that prefix's traffic to whichever came last.
            try { routes = new GatewayRoutes(routeList); }
            // The parameter-name suffix ArgumentException appends is about the API it guards, not about
            // the command line the user typed; the sentence before it is the part they need.
            catch (ArgumentException ex) { throw new CliUsageException(ex.Message.Split(" (Parameter")[0]); }
        }

        // Only the settings that decide how the gateway *reaches* an upstream matter here; the rest
        // are accepted (the shared parser consumes them) and documented as not applying. Validated
        // per route before the listener binds, so an unusable combination is a usage error rather
        // than a setting silently dropped on the floor.
        private void BuildTransport()
        {
            transport = transportOverrides.ApplyTo(new TransportOptions());
            if (h2Listener && transportOverrides.Version is null)
                transport = transport with { Version = HttpVersionMode.Http2 };
            // The gateway retries on its callers' behalf only when asked to for the gateway: --retry
            // typed here, or the profile's serve section. A profile's top-level retry is for send, and
            // a caller that retries itself would otherwise have each of its attempts multiplied.
            bool retryTyped = Typed("--retry");
            if (!retryTyped)
            {
                if (sp?.Retry is < 0 or > 100)
                    throw new CliUsageException($"profile serve.retry expects 0-100, got {sp.Retry}.");
                transport = transport with { Retries = sp?.Retry ?? 0 };
                if (transport.Retries == 0 && (Typed("--retry-on") || Typed("--retry-delay") || Typed("--retry-unsafe") || Typed("--no-retry-transport")))
                    throw new CliUsageException("--retry-on, --retry-delay, --retry-unsafe and --no-retry-transport shape the retries --retry asks for, so they need --retry <n>.");
            }
            foreach (var route in routes.All)
            {
                var siteTransport = route.Settings?.Sni is { } siteSni ? transport with { Sni = siteSni } : transport;
                if (ApiClient.ValidateTransport(siteTransport, route.Upstream.ToString()) is { } transportProblem)
                    throw new CliUsageException(route.Settings?.Sni is null ? transportProblem : $"site {route.Name ?? route.PathPrefix}: {transportProblem.Replace("--sni", "\"sni\"")}");
            }
            // Whether a proxy applies to a host on the --allow list is known when a caller names it, except
            // when one was named here for all of them.
            if (allow is not null && ApiClient.ValidateTransport(transport,
                    transport.Proxy == ProxyMode.Explicit && transport.NoProxy.Count == 0 ? "https://any.invalid/" : "") is { } dynamicProblem)
                throw new CliUsageException(dynamicProblem);
        }

        // The origin the browser is actually talking to, which is what a rewritten Location and an
        // allow-origin decision are measured against. https when --tls is on, so Location rewriting
        // targets the right scheme and Secure/SameSite=None survive as the upstream sent them.
        private void DescribeBrowser()
        {
            scheme = tls ? "https" : "http";
            browser = new BrowserOptions(
                cors, ParseOrigins(corsOrigins), rewriteCookies, rewriteLocation, allowUpgrade,
                LocalOrigin: new Uri($"{scheme}://127.0.0.1:{port}"))
            {
                SecureOrigin = tls, CorsMaxAgeSeconds = corsMaxAge, RewriteOrigin = rewriteOrigin, StripCsp = stripCsp,
                CorsAllowHeaders = corsAllowHeaders, CorsExposeHeaders = corsExposeHeaders,
                CorsAllowMethods = corsAllowMethods, CorsCredentials = !corsNoCredentials,
                RewriteBody = rewriteBody
            };
        }

        // Pins come from the same state file saved-website names resolve against; loaded here (not
        // lazily) because the gateway's upstream connections need them for their whole lifetime.
        // With this, an upstream pinned via `certapi trust add` is reachable without --insecure —
        // the gateway was the last connection in the product that could not say that.
        private void LoadTrust()
        {
            trustState = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
            trustPredicates = new TrustPredicates(trustState);
        }

        private void SetUpGateway()
        {
            if (allow is not null) gateway.EnableDynamicUpstreams(allow);
            gateway.SafeMode = services.SafeMode;
            gateway.PlainHttp2 = transportOverrides.Version is HttpVersionMode.Http2;
            gateway.PriorKnowledgeHttp2 = Typed("--http2-prior-knowledge");
            gateway.MaxConnectionsPerSite = maxConnections;
            gateway.ConnectionLifetime = connectionLifetime;
            if (winUser is not null || windowsAuth)
                gateway.UseWindowsAuth(winUser is not null ? WindowsAuthOptions.FromCredentials(winUser, winPass) : new WindowsAuthOptions(true));
            // Now that the gateway exists, a Location to any host it can reach is rewritten back
            // through it rather than left to leave.
            browser = browser with { GatewayPathFor = gateway.PathFor };
            // An upgrade cannot go through the gateway at all — HttpClient cannot carry one — so it
            // gets its own relay, built only when upgrades are actually allowed. It connects through
            // the gateway's own handler configuration, so proxy, pins, roots and the certificate apply.
            relay = !allowUpgrade ? null
                : timeoutRaw is null ? new GatewayWebSocketRelay(gateway)
                : new GatewayWebSocketRelay(gateway) { ConnectBudget = TimeSpan.FromSeconds(timeoutSeconds) };
        }

        private void BuildVirtualHosts()
        {
            if (!vhost) return;
            string suffix = vhostSuffix ?? VirtualHosts.DefaultSuffix;
            if (Uri.CheckHostName(suffix.Trim().TrimStart('.')) == UriHostNameType.Unknown)
                throw new CliUsageException($"--vhost '{suffix}': give a DNS name such as gw.localhost.");
            try { vhosts = new VirtualHosts(routes, suffix, scheme, port); }
            catch (ArgumentException ex) { throw new CliUsageException("--vhost: " + ex.Message.Split(" (Parameter")[0]); }
        }

        private void BuildPolicy()
        {
            browser = browser with
            {
                SharedOrigin = vhosts is null,
                FrameAncestors = framingTyped ? (frameOrigins.Count == 0 ? BrowserOptions.LocalFrameAncestors : frameOrigins) : null
            };
            policy = new ServePolicy(token, forwarded, maxBody, $"127.0.0.1:{port}", scheme)
            {
                VirtualHosts = vhosts,
                // A loopback --listen is still loopback-only: --vhost binds the wildcard, and without
                // this a --listen 127.0.0.1 (which needs no --token) would answer the whole network.
                LoopbackOnly = IsLoopbackListen(listen),
                CookieJar = cookieJar ? LoadGatewayJar(cookieJarFile, stderr) : null,
                TokenState = autoToken ? trustState : null,
                RefererFallback = refererFallback
            };
        }

        // Replay answers from a recorded HAR and never contacts the upstream; record captures every
        // forwarded exchange and writes the HAR on shutdown. Both reuse the same format the rest of
        // the product reads and writes, so a session captured here replays here (or through `mock`).
        private void LoadReplay()
        {
            if (replayPath is null) return;
            if (!File.Exists(replayPath)) throw new CliDataException($"File not found: {replayPath}");
            Har replayHar;
            try { replayHar = HarReader.ParseFile(replayPath); }
            catch (HarFormatException ex) { throw new CliDataException(ex.Message); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new CliDataException($"Could not read HAR file '{replayPath}': {ex.Message}"); }
            replay = new HarReplaySource(replayHar);
        }

        // The table of sites and what the gateway does to all of them — the startup banner and the
        // whole output of --check, built once so the two can never disagree.
        private void Summarize()
        {
            summary = new List<string>
            {
                ServeSummary.Render(ServeSummary.Rows(routes, gateway, vhosts, allow, scheme, port)),
                ServeSummary.Gateway(new ServeSummary.GatewayFacts
                {
                    Certificate = cert, Insecure = insecure,
                    CaFiles = transport.ExtraRoots is { } roots ? string.Join(", ", roots.Sources.Select(Path.GetFileName)) : null,
                    Proxy = transport.Proxy switch
                    {
                        ProxyMode.None => "none",
                        ProxyMode.System => transport.PacUrl is { } pac ? "pac " + pac : null,
                        _ => transport.ProxyUrl is { } url ? MarkdownSecrets.RedactUrl(url) : null
                    },
                    Revocation = transport.Revocation,
                    BrowserBundle = browserBundle, Browser = BrowserParts(),
                    CookieJar = cookieJar ? cookieJarFile ?? "memory" : null, AutoToken = autoToken,
                    WindowsAuth = gateway.WindowsAuth, Token = token is not null, Listen = listen,
                    Forwarded = forwarded, MaxBody = maxBody,
                    HeaderRules = anyHeaderRule,
                    Tls = tls,
                    Retries = transport.Retries,
                    Http2 = transport.Version == HttpVersionMode.Http2,
                }),
            };
            if (vhosts is not null)
            {
                summary.Add($"  127.0.0.1:{port} answers in path form too (/<site>/…).");
                if (listen is null) summary.Add("  virtual hosts answer loopback callers only; add --listen (and --token) to reach them from elsewhere.");
                if (tls)
                {
                    VirtualHosts.CertificateNames(vhosts.Suffix, allow?.Entries, out bool uncovered);
                    summary.Add($"  the gateway certificate names {vhosts.Suffix}, every site under it" +
                                (allow is null ? "." : " and each allowed host on its default https port.") +
                                (uncovered || allow is not null ? " An allowed host on another port or over http (or under --allow *) warns once in the browser." : ""));
                }
            }
            if (allow is { AllowsAnyHost: true })
                summary.Add("  warning: --allow * makes this an open relay carrying your client certificate to any host a local caller names.");
            if (allow is not null && allow.Entries.Any(e => e.StartsWith("*.", StringComparison.Ordinal)) && (windowsAuth || winUser is not null))
                summary.Add("  warning: --windows-auth with a wildcard --allow entry answers a Windows sign-in challenge from any host under it that a caller names.");
            if (token is not null && token.Length < 16)
                summary.Add("  warning: the --token is shorter than 16 characters; use a long random value.");
            if (cookieJarFile is not null) summary.Add($"  the cookie jar is written to {cookieJarFile} (encrypted) at shutdown.");
            if (replay is not null)
                summary.Add($"  replay mode: answering from {replayPath} ({replay.Count} recorded exchange(s)) — the upstream is never contacted.");
            if (recorder is not null)
                summary.Add($"  recording every forwarded exchange to {recordPath}" + (recordIncludeSecrets ? " (secrets included)." : " (credential headers, credential query values — redirect addresses included — and credential fields in JSON and form bodies are redacted; other body content is kept; --record-include-secrets keeps everything)."));
        }

        private List<string> BrowserParts()
        {
            var browserParts = new List<string>();
            if (cors) browserParts.Add(corsOrigins is null ? "cors (pages on this machine)" : "cors (" + corsOrigins + ")");
            if (rewriteCookies) browserParts.Add("rewrite-cookies");
            if (rewriteLocation) browserParts.Add("rewrite-location");
            if (allowUpgrade) browserParts.Add("allow-upgrade");
            if (rewriteOrigin) browserParts.Add("rewrite-origin");
            if (stripCsp) browserParts.Add("strip-csp");
            if (refererFallback) browserParts.Add("referer-fallback");
            if (rewriteBody) browserParts.Add("rewrite-body");
            return browserParts;
        }

        private void ResolveShadowTarget()
        {
            if (shadowUri is null) return;
            shadowCert = shadowCertSel is null
                ? cert
                : ResolveShadowCert(shadowCertSel, shadowCertPassword, shadowKeyFile, store, services);
            string safeShadowUrl = HarWriter.RecordedUrl(shadowUri.AbsoluteUri, includeSecrets: false);
            summary.Add($"  shadowing {shadowRate * 100:0.#}% of forwarded requests to {safeShadowUrl} (max body {shadowMaxBody} B, timeout {shadowTimeoutSec} s" +
                (transport.Proxy == ProxyMode.Explicit || transport.PacUrl is not null ? ", connected directly and not through the proxy)" : ")") +
                (shadowDiffPath is not null ? $" · diff -> {shadowDiffPath}" : "") +
                (shadowExportSuitePath is not null ? $" · suite -> {shadowExportSuitePath}" : ""));
        }

        private int PrintPac()
        {
            stdout.WriteLine(BuildPacScript(routes, allow, port));
            // Also with -q: whoever installs the script without knowing this loses every site it names.
            stderr.WriteLine($"warning: serve is a gateway that callers address directly, not a proxy: it answers what a browser sends to a proxy with 404 or 400. " +
                             $"The script works only while a proxy listens on 127.0.0.1:{port}, for example `certapi mitm --port {port}`.");
            return ExitCodes.Ok;
        }

        // Written when the gateway stops, so made sure of now.
        private void MakeSureOf(string option, string? file)
            {
                if (file is null) return;
                try { GatewayRecorder.EnsureWritable(file, createFolder: !check); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
                { throw new CliDataException($"{option}: cannot write to {file}: {ex.Message}"); }
            }

        // --check stops here: every site, certificate, file and flag has been resolved and
        // validated, and nothing has been bound, installed or contacted.
        private int ReportCheck()
        {
            int siteCount = routes.All.Count;
            stdout.WriteLine($"serve configuration is valid: {siteCount} site{(siteCount == 1 ? "" : "s")}" +
                             (allow is null ? "" : $" and dynamic hosts ({string.Join(", ", allow.Entries)})") +
                             $" on {scheme}://127.0.0.1:{port}/" + (vhosts is null ? "" : $" and {scheme}://*.{vhosts.Suffix}:{port}/") + ".");
            foreach (var line in summary) stdout.WriteLine(line);
            if (tls) stdout.WriteLine("  --tls: the certificate binding for the port is checked when the gateway starts.");
            stdout.WriteLine("Nothing was bound or contacted. Run the same command without --check to start it.");
            return ExitCodes.Ok;
        }
    }
}
