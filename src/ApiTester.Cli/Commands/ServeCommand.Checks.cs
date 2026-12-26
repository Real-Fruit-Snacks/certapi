using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// The options against each other, and the numbers and lists read from them, before anything is opened.
public static partial class ServeCommand
{
    /// <summary>--allow: host names, not addresses.</summary>
    internal static UpstreamAllowlist AllowedHosts(string allowRaw)
    {
        var entries = allowRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (entries.Length == 0)
            throw new CliUsageException("--allow expects a comma-separated list of hosts (exact, *.suffix, or *).");
        foreach (var e in entries)
            if (e.Contains('/') || e.Contains(':') || e.Contains(' '))
                throw new CliUsageException($"--allow entries are host names, not URLs or host:port, got '{e}'.");
        return new UpstreamAllowlist(entries);
    }

    private sealed partial class Session
    {
        private void ReadShadowOptions()
        {
            bool anyShadowSecondary = shadowRateRaw is not null || shadowCertSel is not null || shadowCertPassword is not null ||
                shadowKeyFile is not null || shadowCaFiles.Count > 0 ||
                shadowInsecure || shadowTimeoutRaw is not null || shadowMaxBodyRaw is not null ||
                shadowIgnores.Count > 0 || shadowDiffPath is not null || shadowExportSuitePath is not null;
            if (anyShadowSecondary && string.IsNullOrWhiteSpace(shadowUrlRaw))
                throw new CliUsageException("--shadow-* options require --shadow <url>.");
            if (shadowCertSel is null && (shadowCertPassword is not null || shadowKeyFile is not null))
                throw new CliUsageException("--shadow-cert-password and --shadow-key-file belong to a certificate file: name it with --shadow-cert.");

            if (!string.IsNullOrWhiteSpace(shadowUrlRaw))
            {
                if (!Uri.TryCreate(shadowUrlRaw, UriKind.Absolute, out shadowUri) || shadowUri.Scheme is not ("http" or "https"))
                    throw new CliUsageException($"--shadow expects an absolute http(s) URL, got '{MarkdownSecrets.RedactUrl(shadowUrlRaw)}'.");
                RefuseCredentials(shadowUri, "--shadow");
                if (shadowRateRaw is not null &&
                    (!double.TryParse(shadowRateRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out shadowRate) ||
                     !double.IsFinite(shadowRate) || shadowRate < 0.0 || shadowRate > 1.0))
                    throw new CliUsageException($"--shadow-rate expects a finite number in 0.0–1.0, got '{shadowRateRaw}'.");
                if (shadowTimeoutRaw is not null && (!int.TryParse(shadowTimeoutRaw, out shadowTimeoutSec) || shadowTimeoutSec <= 0))
                    throw new CliUsageException($"--shadow-timeout expects a positive number of seconds, got '{shadowTimeoutRaw}'.");
                if (shadowMaxBodyRaw is not null && (!int.TryParse(shadowMaxBodyRaw, out shadowMaxBody) || shadowMaxBody < 0))
                    throw new CliUsageException($"--shadow-max-body expects a non-negative byte count, got '{shadowMaxBodyRaw}'.");
                if (shadowCaFiles.Count > 0)
                {
                    try { shadowExtraRoots = ExtraRootSet.Load(shadowCaFiles); }
                    catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
                }
            }
        }

        // Record captures what the upstream really said; replay answers WITHOUT an upstream. Doing
        // both at once has no meaning — you cannot record a session you are inventing.
        private void CheckRecordAndReplay()
        {
            if (recordPath is not null && replayPath is not null)
                throw new CliUsageException("--record and --replay are mutually exclusive: one captures the upstream, the other answers without it.");
            if (shadowUri is not null && replayPath is not null)
                throw new CliUsageException("--shadow and --replay are mutually exclusive: replay answers without forwarding upstream.");
            if (recordIncludeSecrets && recordPath is null)
                throw new CliUsageException("--record-include-secrets only applies with --record.");
        }

        private void CheckHttp2Listener()
        {
            if (replayPath is not null || recordPath is not null)
                throw new CliUsageException("--h2-listener cannot be combined with --replay or --record.");
            if (vhost || listen is not null || tlsTrust)
                throw new CliUsageException("--h2-listener does not support --vhost, --listen, or --tls-trust (it binds loopback directly without HTTP.sys).");
            if (cors || browserBundle || rewriteCookies || rewriteLocation || allowUpgrade || rewriteOrigin || stripCsp || framingTyped || rewriteBody || refererFallback || cookieJar || autoToken)
                throw new CliUsageException("--h2-listener cannot be combined with browser/CORS/cookie-jar/auto-token rewriting flags.");
            if (requestHeaderSets.Count > 0 || requestHeaderRemovals.Count > 0 || responseHeaderSets.Count > 0 || responseHeaderRemovals.Count > 0 || forwarded)
                throw new CliUsageException("--h2-listener does not support --request-header/--response-header/--forwarded rewriting flags.");
        }

        private void CheckSafeMode()
        {
            if (tls || tlsTrust || tlsUntrust)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("serve --tls/--tls-trust/--tls-untrust"));
            if (h2Listener)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("serve --h2-listener (forwards arbitrary HTTP/2 and gRPC writes)"));
            if (allowUpgrade || browserBundle)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("serve --allow-upgrade/--browser (permits WebSocket upgrade writes)"));
            if (shadowUri is not null)
                throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("serve --shadow"));
        }

        private void CheckListenAddress()
        {
            if (tlsTrust && !tls)
                throw new CliUsageException("--tls-trust only applies together with --tls.");
            if (listen is not null)
            {
                listen = listen.Trim();
                if (listen.Length == 0) throw new CliUsageException("--listen needs an address, 0.0.0.0, or +.");
                if (listen is not ("+" or "*" or "0.0.0.0" or "::" or "localhost") && !System.Net.IPAddress.TryParse(listen, out _))
                    throw new CliUsageException($"--listen expects an IP address, 0.0.0.0, or +, got '{listen}'.");
                if (!IsLoopbackListen(listen) && token is null)
                    throw new CliUsageException("--listen beyond loopback needs --token: anything that reaches the port reaches your client certificate.");
                if (tls && listen is not ("127.0.0.1" or "::1"))
                    throw new CliUsageException("--listen cannot be combined with --tls: the gateway certificate is bound to 127.0.0.1 only.");
            }
        }

        private void ReadPortAndLimits()
        {
            if (portRaw is null) throw new CliUsageException("serve needs --port <n> (or \"port\" in the profile's serve section).");
            if (!int.TryParse(portRaw, out port) || port is < 1 or > 65535)
                throw new CliUsageException($"--port expects 1-65535, got '{portRaw}'.");

            timeoutSeconds = 100;
            if (timeoutRaw is not null && (!int.TryParse(timeoutRaw, out timeoutSeconds) || timeoutSeconds <= 0))
                throw new CliUsageException($"--timeout expects a positive number of seconds, got '{timeoutRaw}'.");

            maxConnections = MtlsGateway.DefaultMaxConnectionsPerSite;
            if (maxConnectionsRaw is not null && (!int.TryParse(maxConnectionsRaw, out maxConnections) || maxConnections is < 1 or > 1000))
                throw new CliUsageException($"--max-connections expects 1-1000, got '{maxConnectionsRaw}'.");
            maxRequests = DefaultMaxRequests;
            if (maxRequestsRaw is not null && (!int.TryParse(maxRequestsRaw, out maxRequests) || maxRequests is < 1 or > 100_000))
                throw new CliUsageException($"--max-requests expects 1-100000, got '{maxRequestsRaw}'.");

            connectionLifetime = MtlsGateway.DefaultConnectionLifetime;
            if (lifetimeRaw is not null)
            {
                if (!int.TryParse(lifetimeRaw, out int lifetimeSeconds) || lifetimeSeconds is < 0 or > 86_400)
                    throw new CliUsageException($"--connection-lifetime expects 0-86400 seconds (0: keep a connection while it is in use), got '{lifetimeRaw}'.");
                connectionLifetime = lifetimeSeconds == 0 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(lifetimeSeconds);
            }

            if (maxBodyRaw is not null)
            {
                maxBody = ParseSize(maxBodyRaw)
                    ?? throw new CliUsageException($"--max-body expects a byte count (suffixes k/m/g allowed), got '{maxBodyRaw}'.");
            }
            // Said here, so the table, /_certapi/routes and the listener all name the same limit.
            if (h2Listener) maxBody = Math.Min(maxBody ?? Http2GatewayServer.DefaultMaxRequestBodyBytes, Http2GatewayServer.LargestRequestBodyBytes);
        }

        private void ReadAllowedHosts()
        {
            if (allowRaw is not null) allow = AllowedHosts(allowRaw);
            // The signed-in Windows account answers whatever Negotiate/NTLM challenge an upstream sends.
            // With --allow * a caller can name any host, and that host can ask for it.
            if (allow is { AllowsAnyHost: true } && (windowsAuth || winUser is not null))
                throw new CliUsageException("--windows-auth cannot be combined with --allow *: any host a caller names could ask for your Windows sign-in. List the hosts instead.");
        }

        private void ReadCorsShape()
        {
            static IReadOnlyList<string>? HeaderList(IReadOnlyList<string> specs) => specs.Count == 0 ? null :
                specs.SelectMany(v => v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            corsAllowHeaders = HeaderList(corsHeaderSpecs);
            corsExposeHeaders = HeaderList(corsExposeSpecs);
            corsAllowMethods = HeaderList(corsMethodSpecs)?.Select(m => m.ToUpperInvariant()).ToList();
            if ((corsAllowHeaders is not null || corsExposeHeaders is not null || corsAllowMethods is not null || corsNoCredentials) && !cors)
                throw new CliUsageException("--cors-headers, --cors-expose, --cors-methods and --cors-no-credentials shape the CORS answers, so they need --cors (or --browser).");
            foreach (var name in corsAllowMethods ?? new List<string>())
                if (name.Length == 0 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                    throw new CliUsageException($"'{name}' is not an HTTP method.");
            foreach (var name in (corsAllowHeaders ?? Array.Empty<string>()).Concat(corsExposeHeaders ?? Array.Empty<string>()))
                if (name != "*" && !name.All(c => c > 0x20 && c < 0x7F && !"()<>@,;:\\\"/[]?={}".Contains(c)))
                    throw new CliUsageException($"'{name}' is not a header name.");
            corsMaxAge = BrowserOptions.DefaultCorsMaxAgeSeconds;
            if (corsMaxAgeRaw is not null)
            {
                if (!int.TryParse(corsMaxAgeRaw, out corsMaxAge) || corsMaxAge < 0)
                    throw new CliUsageException(
                        $"--cors-max-age expects a whole number of seconds (0 or more), got '{corsMaxAgeRaw}'.");
                if (!cors)
                    throw new CliUsageException("--cors-max-age only applies together with --cors (or --browser).");
            }
        }

        // Built here, before the listener binds or the gateway is constructed, rather than lazily on
        // the first request that would need them: a refused header is a mistake in the command line,
        // and the operator should learn about it from a usage error, not by discovering it later from
        // traffic that already went through.
        private void ReadHeaderRules()
        {
            var requestSets = AsHeaderValues(ParseHeaderSets(requestHeaderSets, "--request-header"));
            var requestRemovals = ParseHeaderRemovals(requestHeaderRemovals, "--remove-request-header");
            var responseSets = AsHeaderValues(ParseHeaderSets(responseHeaderSets, "--response-header"));
            var responseRemovals = ParseHeaderRemovals(responseHeaderRemovals, "--remove-response-header");
            headerRules = HeaderRules.TryCreate(
                                  requestSets, requestRemovals, responseSets, responseRemovals,
                                  out var headerRuleProblem)
                              ?? throw new CliUsageException(headerRuleProblem!);
            anyHeaderRule = requestSets.Count + requestRemovals.Count + responseSets.Count + responseRemovals.Count > 0;
        }
    }
}
