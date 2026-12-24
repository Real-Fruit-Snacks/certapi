namespace ApiTester.Core;

/// <summary>A preflight answered by the gateway itself — never forwarded upstream.</summary>
public sealed record PreflightResponse(
    int StatusCode,
    IReadOnlyList<KeyValuePair<string, string>> Headers);

/// <summary>Which browser accommodations the gateway applies. The default relay is byte-faithful,
/// so every switch here is off unless the caller asked for it.</summary>
public sealed record BrowserOptions(
    bool Cors,
    IReadOnlyList<string>? AllowedOrigins,   // null = echo the request Origin when it is a page on this machine
    bool RewriteCookies,
    bool RewriteLocation,
    bool AllowUpgrade,
    Uri LocalOrigin)
{
    /// <summary>The gateway's own origin is https (serve --tls), so a cookie's Secure attribute and
    /// SameSite=None are valid as the upstream sent them and a __Host-/__Secure- prefix works.
    /// False — today's plaintext loopback behavior — unless the caller asks for it.</summary>
    public bool SecureOrigin { get; init; }

    /// <summary>Every site shares the gateway's one origin (path mounts, no --vhost). Then an
    /// upstream's <c>Service-Worker-Allowed</c> could let one site's service worker control every
    /// mount, and its <c>Clear-Site-Data</c> would wipe every site's cookies and storage, so both
    /// are dropped. With --vhost each site has an origin of its own and both are relayed.</summary>
    public bool SharedOrigin { get; init; } = true;

    /// <summary>--allow-framing: who may embed a page the gateway serves. Null (the default)
    /// leaves the upstream's X-Frame-Options and CSP frame-ancestors alone; a list replaces them
    /// with exactly <c>frame-ancestors 'self'</c> plus these sources.</summary>
    public IReadOnlyList<string>? FrameAncestors { get; init; }

    /// <summary>The frame-ancestors sources --allow-framing uses with no list: pages on this machine.</summary>
    public static readonly IReadOnlyList<string> LocalFrameAncestors = new[]
    {
        "http://localhost:*", "https://localhost:*", "http://127.0.0.1:*", "https://127.0.0.1:*",
        "http://[::1]:*", "https://[::1]:*", "http://*.localhost:*", "https://*.localhost:*"
    };

    /// <summary>What Access-Control-Max-Age has always been, so a gateway nobody has configured
    /// answers exactly as it did before. Stated once, here, because the `serve` command needs the
    /// same number to describe its own default.</summary>
    public const int DefaultCorsMaxAgeSeconds = 600;

    /// <summary>How long a browser may cache a preflight answer, in seconds — `serve --cors-max-age`.
    /// <see cref="DefaultCorsMaxAgeSeconds"/> unless the caller asked otherwise.</summary>
    public int CorsMaxAgeSeconds { get; init; } = DefaultCorsMaxAgeSeconds;

    /// <summary>`serve --cors-headers`: the request headers a preflight is told it may send. Null
    /// echoes whatever the preflight asked for, which allows every header.</summary>
    public IReadOnlyList<string>? CorsAllowHeaders { get; init; }

    /// <summary>`serve --cors-expose`: the response headers a script may read. Null exposes every
    /// header the upstream sent.</summary>
    public IReadOnlyList<string>? CorsExposeHeaders { get; init; }

    /// <summary>`serve --cors-methods`: the methods a preflight is told it may use. Null grants
    /// whichever method the preflight asked about.</summary>
    public IReadOnlyList<string>? CorsAllowMethods { get; init; }

    /// <summary>False under `serve --cors-no-credentials`: no Access-Control-Allow-Credentials, so a
    /// page's credentialed fetch fails the way it would against a server that does not allow them.</summary>
    public bool CorsCredentials { get; init; } = true;

    /// <summary>Rewrite the request's <c>Origin</c> and <c>Referer</c> from the gateway's origin to
    /// the upstream's — `serve --rewrite-origin`. A login form's CSRF check compares them with its
    /// own host, and a browser talking to the gateway sends the gateway's.</summary>
    public bool RewriteOrigin { get; init; }

    /// <summary>Drop <c>Content-Security-Policy</c> (and its report-only twin) from responses —
    /// `serve --strip-csp`. A policy written for the upstream's own origin names hosts the page
    /// can no longer reach through the gateway, so every fetch it makes is blocked by the browser.</summary>
    public bool StripCsp { get; init; }

    /// <summary>Where the gateway can serve an absolute upstream URL, as a gateway path — the
    /// other mounts, and any host on the dynamic allow list. Null means "nowhere but this route":
    /// a Location to another host then leaves the gateway, as before.</summary>
    public Func<Uri, string?>? GatewayPathFor { get; init; }

    /// <summary>Rewrite upstream URLs written into HTML, CSS, JavaScript, JSON and XML bodies so
    /// they point back through the gateway — `serve --rewrite-body`. Off by default, because it
    /// buffers and decompresses those bodies, which a faithful relay never does.</summary>
    public bool RewriteBody { get; init; }
}

/// <summary>The policy seam that makes an upstream usable from a browser through the gateway:
/// CORS, cookie attributes and redirect targets. Pure functions over header lists with no sockets,
/// so the fiddly parts are testable on their own and <see cref="MtlsGateway"/> stays a faithful
/// byte relay.</summary>
public static class BrowserRewriter
{
    /// <summary>The CORS-safelisted response headers, which a script may already read.</summary>
    private static readonly HashSet<string> Safelisted = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cache-Control", "Content-Language", "Content-Length", "Content-Type",
        "Expires", "Last-Modified", "Pragma"
    };

    /// <summary>The preflight answer, or null when this request is not a CORS preflight and must be
    /// forwarded upstream as usual.</summary>
    public static PreflightResponse? TryPreflight(GatewayRequest request, BrowserOptions options)
    {
        if (!options.Cors) return null;
        // A preflight is an OPTIONS that carries both CORS request headers. A plain OPTIONS — an
        // API advertising its allowed methods, say — is a real request and must reach the upstream.
        if (!request.Method.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase)) return null;
        if (Header(request.Headers, "Origin") is not { } origin) return null;
        if (Header(request.Headers, "Access-Control-Request-Method") is not { } method) return null;

        // Refused outright rather than forwarded: an origin the operator did not list has no
        // business reaching an upstream through someone else's client certificate, and a silent
        // forward would leave the browser to discover that from a missing response header.
        if (!IsAllowed(origin, options))
            return new PreflightResponse(403, Array.Empty<KeyValuePair<string, string>>());

        var headers = new List<KeyValuePair<string, string>>
        {
            // The exact origin, never "*": a wildcard is not valid alongside
            // Access-Control-Allow-Credentials: true, which the gateway always sends because the
            // whole point of the relay is carrying the caller's credentials.
            new("Access-Control-Allow-Origin", origin),
            new("Access-Control-Allow-Methods", options.CorsAllowMethods is { Count: > 0 } methods ? string.Join(", ", methods) : method)
        };
        // Echoed only when asked for: an empty Access-Control-Allow-Headers is not the same as no
        // header at all, and the browser only needs an answer to a question it posed.
        if (options.CorsAllowHeaders is { } allowList)
        {
            // A fixed list answers every preflight the same way, so a header outside it is refused
            // by the browser — the point of the option is testing exactly that.
            if (allowList.Count > 0) headers.Add(new("Access-Control-Allow-Headers", string.Join(", ", allowList)));
        }
        else if (Header(request.Headers, "Access-Control-Request-Headers") is { } requested)
            headers.Add(new("Access-Control-Allow-Headers", requested));
        if (options.CorsCredentials) headers.Add(new("Access-Control-Allow-Credentials", "true"));
        // Only ever the answer to a question an allowed origin actually asked: the allowlist check
        // above (or echo mode's implicit "any origin is allowed") has already run by this point, so
        // an origin the operator did not permit can never reach this line and receive it. Private
        // Network Access exists precisely to stop an arbitrary public page reaching a private or
        // loopback service; without that ordering this header would hand back the very permission
        // the feature is meant to withhold.
        if (Header(request.Headers, "Access-Control-Request-Private-Network") is { } pna &&
            pna.Trim().Equals("true", StringComparison.OrdinalIgnoreCase))
            headers.Add(new("Access-Control-Allow-Private-Network", "true"));
        headers.Add(new("Access-Control-Max-Age",
            options.CorsMaxAgeSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        headers.Add(new("Vary", "Origin"));
        return new PreflightResponse(204, headers);
    }

    /// <summary>The upstream response headers as the browser should see them, with any
    /// <paramref name="warnings"/> the caller ought to log. Never mutates the input list.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> RewriteResponseHeaders(
        IReadOnlyList<KeyValuePair<string, string>> headers,
        string? requestOrigin,
        GatewayRoute route,
        BrowserOptions options,
        out IReadOnlyList<string> warnings)
    {
        var notes = new List<string>();
        var result = new List<KeyValuePair<string, string>>(headers.Count);
        string? replacedCors = null;
        foreach (var h in headers)
        {
            // Headers that leave state in the browser for the gateway's own origin, which is not
            // the upstream's: HSTS ignores ports, so an upstream's includeSubDomains under --tls
            // would force every local http service to https; Alt-Svc points the browser at
            // 127.0.0.1:443 for HTTP/3; NEL and the reporting headers send reports about local pages
            // straight to the upstream's collector. Dropped whatever the options say.
            if (StickyHeaders.Contains(h.Key)) continue;
            if (options.SharedOrigin && SharedOriginHeaders.Contains(h.Key))
            {
                if (h.Key.Equals("Clear-Site-Data", StringComparison.OrdinalIgnoreCase))
                    notes.Add($"Clear-Site-Data from {route.Upstream.Host} was dropped: every site shares this gateway's " +
                              "origin, so it would clear the others too (--vhost gives each site its own).");
                continue;
            }
            if (options.FrameAncestors is not null && h.Key.Equals("X-Frame-Options", StringComparison.OrdinalIgnoreCase))
                continue;
            bool isCsp = h.Key.Equals("Content-Security-Policy", StringComparison.OrdinalIgnoreCase) ||
                         h.Key.Equals("Content-Security-Policy-Report-Only", StringComparison.OrdinalIgnoreCase);
            if (isCsp && !options.StripCsp)
            {
                // Over a plaintext gateway upgrade-insecure-requests sends every fetch to
                // https://127.0.0.1:port, where nothing listens; --allow-framing owns frame-ancestors.
                var drop = new List<string>();
                if (!options.SecureOrigin) { drop.Add("upgrade-insecure-requests"); drop.Add("block-all-mixed-content"); }
                if (options.FrameAncestors is not null) drop.Add("frame-ancestors");
                string policy = drop.Count == 0 ? h.Value : WithoutDirectives(h.Value, drop);
                if (policy.Length > 0) result.Add(new(h.Key, policy));
                continue;
            }
            // Every upstream Access-Control-* header goes, whatever it said: an upstream that
            // already answers CORS for its own origin would otherwise leave the browser holding two
            // Access-Control-Allow-Origin values, which it rejects outright.
            if (options.Cors && h.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase))
            {
                if (requestOrigin is not null && h.Key.Equals("Access-Control-Allow-Origin", StringComparison.OrdinalIgnoreCase))
                    replacedCors ??= h.Value;
                continue;
            }
            if (options.StripCsp && (h.Key.Equals("Content-Security-Policy", StringComparison.OrdinalIgnoreCase) ||
                                     h.Key.Equals("Content-Security-Policy-Report-Only", StringComparison.OrdinalIgnoreCase)))
                continue;
            if (options.RewriteCookies && h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
            {
                // Rewritten in place, so several Set-Cookie headers stay several headers in the
                // order the upstream set them.
                result.Add(new(h.Key, RewriteSetCookie(h.Value, route, options, notes)));
                continue;
            }
            if (options.RewriteLocation && h.Key.Equals("Location", StringComparison.OrdinalIgnoreCase))
            {
                result.Add(new(h.Key, RewriteLocation(h.Value, route, options, notes)));
                continue;
            }
            if (options.RewriteLocation && h.Key.Equals("Refresh", StringComparison.OrdinalIgnoreCase))
            {
                result.Add(new(h.Key, RewriteRefresh(h.Value, route, options, notes)));
                continue;
            }
            if (options.RewriteLocation && h.Key.Equals("Content-Location", StringComparison.OrdinalIgnoreCase))
            {
                result.Add(new(h.Key, RewriteUrlQuietly(h.Value, route, options)));
                continue;
            }
            if (options.RewriteLocation && h.Key.Equals("Link", StringComparison.OrdinalIgnoreCase))
            {
                // rel=next pagination, preload and preconnect: every <URL> on the upstream (or on
                // another host the gateway reaches) comes back through the gateway.
                result.Add(new(h.Key, System.Text.RegularExpressions.Regex.Replace(h.Value, "<([^>]*)>",
                    m => "<" + RewriteUrlQuietly(m.Groups[1].Value, route, options) + ">",
                    System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1))));
                continue;
            }
            result.Add(h);
        }

        if (options.FrameAncestors is { } ancestors)
            result.Add(new("Content-Security-Policy", "frame-ancestors " + string.Join(" ", new[] { "'self'" }.Concat(ancestors))));

        if (options.Cors && requestOrigin is not null)
        {
            if (!IsAllowed(requestOrigin, options))
                notes.Add($"Origin '{requestOrigin}' is not in the allowed list; no CORS headers " +
                          "were added and the browser will refuse to read this response.");
            else
            {
                // Computed over the upstream's own headers, before the gateway adds its own — the
                // browser needs to be told about the response it is reading, not about this policy.
                string exposed = options.CorsExposeHeaders is { } exposeList ? string.Join(", ", exposeList) : ExposedNames(result);
                // The exact origin rather than "*", for the same reason as on a preflight: a
                // wildcard is not valid alongside Allow-Credentials, and a relay carries credentials.
                result.Add(new("Access-Control-Allow-Origin", requestOrigin));
                if (options.CorsCredentials) result.Add(new("Access-Control-Allow-Credentials", "true"));
                result.Add(new("Vary", "Origin"));
                if (exposed.Length > 0) result.Add(new("Access-Control-Expose-Headers", exposed));
            }
        }

        if (replacedCors is not null)
            notes.Add($"{UpstreamCorsNote} {route.Upstream.Host} answers CORS itself (Access-Control-Allow-Origin: {replacedCors}); " +
                      "the gateway replaced its Access-Control-* headers with the --cors policy, so a page sees the gateway's answer, not the upstream's.");

        warnings = notes;
        return result;
    }

    /// <summary>How the note about an upstream's own CORS headers begins, so `serve` can show it
    /// once per site rather than on every response.</summary>
    public const string UpstreamCorsNote = "cors:";

    /// <summary>The request headers as the upstream should see them: Origin and Referer pointing at
    /// the upstream rather than at the gateway, when <see cref="BrowserOptions.RewriteOrigin"/> is
    /// on. <paramref name="upstreamFor"/> maps a gateway path to the upstream URL it forwards to, so
    /// a Referer of <c>http://127.0.0.1:8819/_/https://login.corp/form</c> becomes
    /// <c>https://login.corp/form</c>. Never mutates the input list.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> RewriteRequestHeaders(
        IReadOnlyList<KeyValuePair<string, string>> headers, GatewayRoute route, BrowserOptions options,
        Func<string, Uri?> upstreamFor)
    {
        if (!options.RewriteOrigin) return headers;
        string local = options.LocalOrigin.GetLeftPart(UriPartial.Authority);
        string upstreamOrigin = route.Upstream.GetLeftPart(UriPartial.Authority);
        var result = new List<KeyValuePair<string, string>>(headers.Count);
        foreach (var h in headers)
        {
            if (h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase) &&
                h.Value.TrimEnd('/').Equals(local, StringComparison.OrdinalIgnoreCase))
            {
                result.Add(new(h.Key, upstreamOrigin));
                continue;
            }
            if (h.Key.Equals("Referer", StringComparison.OrdinalIgnoreCase) &&
                h.Value.StartsWith(local, StringComparison.OrdinalIgnoreCase))
            {
                string path = MtlsGateway.EscapeBytes(h.Value[local.Length..]);
                if (path.Length == 0) path = "/";
                Uri? mapped = null;
                try { mapped = upstreamFor(path); } catch { /* a Referer that resolves nowhere is left alone */ }
                // AbsoluteUri keeps %C3%A9 as it is; ToString() would put the character there.
                result.Add(new(h.Key, mapped?.AbsoluteUri ?? h.Value));
                continue;
            }
            result.Add(h);
        }
        return result;
    }

    /// <summary>A Location that keeps the browser on the gateway. Applied to any Location handed
    /// over: the status code is not part of this seam, and a Location outside a 3xx is not something
    /// to second-guess.</summary>
    private static string RewriteLocation(
        string location, GatewayRoute route, BrowserOptions options, List<string> notes)
    {
        // A protocol-relative Location — "//host/path" — borrows only the scheme and brings an
        // authority of its own, so the browser resolves it into a destination off the gateway just
        // as an absolute URI would. Giving it the upstream's scheme lets it be judged as one:
        // written that way, this route's own upstream is the same destination and deserves the same
        // rewrite rather than a warning about a departure that is not happening. It is spelled back
        // out untouched in either case, so the browser sees exactly what the upstream wrote.
        string escaped = MtlsGateway.EscapeBytes(location);
        string absolute = escaped.StartsWith("//", StringComparison.Ordinal)
            ? route.Upstream.Scheme + ":" + escaped
            : escaped;

        if (RootedUnderMount(location, route) is { } mounted) return mounted;

        // A Location without a host stays on the gateway, so there is nothing to warn about.
        // "://" is the test, not Uri.TryCreate alone: on a Unix build "/orders/7" parses as an
        // absolute file URI, and a path-relative Location must never be mistaken for a departure.
        if (!absolute.Contains("://", StringComparison.Ordinal) ||
            !Uri.TryCreate(absolute, UriKind.Absolute, out var target)) return location;

        if (GatewayUrlFor(target, route, options) is { } through) return through + target.Fragment;
        notes.Add($"Redirect to '{escaped}' leaves the gateway; the browser will follow it " +
                  "directly and without the client certificate.");
        return location;
    }

    /// <summary>A path from the upstream's root ("/next") with the site's mount in front of it, or
    /// null for anything else. The browser resolves such a path against the gateway's root, where
    /// another site or none answers it; "next" and "../up" resolve against the address the browser
    /// asked for, which has the mount in it already.</summary>
    private static string? RootedUnderMount(string value, GatewayRoute route) =>
        route.PathPrefix != "/" && value.StartsWith('/') && !value.StartsWith("//", StringComparison.Ordinal)
            ? route.PathPrefix + value
            : null;

    /// <summary>Headers that leave per-origin state in the browser, or send reports about local
    /// pages to the upstream: never relayed to the gateway's origin.</summary>
    private static readonly HashSet<string> StickyHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Strict-Transport-Security", "Alt-Svc", "NEL", "Report-To", "Reporting-Endpoints",
        "Public-Key-Pins", "Public-Key-Pins-Report-Only", "Expect-CT"
    };

    /// <summary>Headers whose reach is the whole origin: dropped while every site shares one.</summary>
    private static readonly HashSet<string> SharedOriginHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Service-Worker-Allowed", "Clear-Site-Data"
    };

    /// <summary>A CSP with the named directives taken out; the rest, in order, as written.</summary>
    internal static string WithoutDirectives(string policy, IReadOnlyCollection<string> names)
    {
        // A header can hold several policies separated by commas; each is a list of directives.
        var policies = policy.Split(',').Select(p => string.Join("; ",
            p.Split(';').Select(d => d.Trim()).Where(d => d.Length > 0 &&
                !names.Contains(d.Split(' ', 2)[0], StringComparer.OrdinalIgnoreCase))))
            .Where(p => p.Length > 0);
        return string.Join(", ", policies);
    }

    /// <summary>A URL header rewritten like Location, but with no warning when it stays put:
    /// Link and Content-Location name resources, not departures.</summary>
    private static string RewriteUrlQuietly(string value, GatewayRoute route, BrowserOptions options)
    {
        if (RootedUnderMount(value, route) is { } mounted) return mounted;
        string escaped = MtlsGateway.EscapeBytes(value);
        string absolute = escaped.StartsWith("//", StringComparison.Ordinal) ? route.Upstream.Scheme + ":" + escaped : escaped;
        if (!absolute.Contains("://", StringComparison.Ordinal) || !Uri.TryCreate(absolute, UriKind.Absolute, out var target))
            return value;
        return GatewayUrlFor(target, route, options) is { } through ? through + target.Fragment : value;
    }

    /// <summary>The URL a browser should use for <paramref name="target"/>: this route's own
    /// upstream back through its mount, another host the gateway can reach — a second mount, or a
    /// host on the --allow list — through the gateway too, and null for anywhere else. Shared by
    /// Location, Refresh and body rewriting, so they can never disagree about where a URL goes.</summary>
    public static string? GatewayUrlFor(Uri target, GatewayRoute route, BrowserOptions options)
    {
        string local = options.LocalOrigin.GetLeftPart(UriPartial.Authority);
        if (!target.GetLeftPart(UriPartial.Authority).Equals(
                route.Upstream.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
        {
            // A gateway path under this origin, or — in virtual-host mode — a whole URL on another.
            if (options.GatewayPathFor?.Invoke(target) is { } elsewhere)
                return !elsewhere.StartsWith('/') ? elsewhere : local + elsewhere;
            return null;
        }

        // Back through the mount point the upstream is reached by, so the rewritten target routes
        // to the same upstream on the next request. The root prefix mounts everything, and adding
        // it would only double the path's leading slash.
        string prefix = route.PathPrefix == "/" ? "" : route.PathPrefix;
        return local + prefix + target.PathAndQuery;
    }

    /// <summary>A <c>Refresh: 5; url=…</c> header's URL, rewritten as a Location would be. The
    /// delay and the spelling around the URL are kept as the upstream wrote them.</summary>
    private static string RewriteRefresh(string refresh, GatewayRoute route, BrowserOptions options, List<string> notes)
    {
        var m = System.Text.RegularExpressions.Regex.Match(refresh, @"(?i)(url\s*=\s*)(['""]?)([^'""]+)\2\s*$");
        if (!m.Success) return refresh;
        string url = m.Groups[3].Value.Trim();
        string rewritten = RewriteLocation(url, route, options, notes);
        return refresh[..m.Groups[3].Index] + rewritten + refresh[(m.Groups[3].Index + m.Groups[3].Length)..];
    }

    /// <summary>One Set-Cookie value as the browser can actually store it. Over the default
    /// plaintext loopback origin, Secure and SameSite=None cannot survive as the upstream wrote
    /// them; over the gateway's own https origin (<see cref="BrowserOptions.SecureOrigin"/>, set by
    /// `serve --tls`) they are exactly what the upstream sent, so they are kept.</summary>
    private static string RewriteSetCookie(string setCookie, GatewayRoute route, BrowserOptions options, List<string> notes)
    {
        // Under a prefix mount the upstream's Path= is a path on the upstream, not on the gateway:
        // "Path=/" from login.internal mounted at /auth would be sent to every other mount too,
        // and "Path=/app" would never come back for /auth/app/… at all. Re-rooted under the mount
        // point, the same way a Location is; the root mount leaves it as written.
        string mount = route.PathPrefix == "/" ? "" : route.PathPrefix;
        bool sawPath = false;
        // Attributes are separated by ';' and no attribute value may contain one — an Expires date
        // carries a comma, not a semicolon — so this split is safe.
        var parts = setCookie.Split(';');
        // The cookie's value may itself contain '=', so the name/value pair is passed through whole
        // rather than re-joined from pieces.
        string pair = parts[0].Trim();

        var kept = new List<string>(parts.Length) { pair };
        for (int i = 1; i < parts.Length; i++)
        {
            string attribute = parts[i].Trim();
            if (attribute.Length == 0) continue;
            // An attribute is either a bare flag (Secure, HttpOnly) or name=value; the name is
            // matched case-insensitively, as the cookie specification requires.
            int eq = attribute.IndexOf('=');
            string attributeName = (eq < 0 ? attribute : attribute[..eq]).Trim();
            string attributeValue = eq < 0 ? "" : attribute[(eq + 1)..].Trim();

            // Domain= scopes the cookie to the upstream host, which is not the host the browser is
            // talking to; without it the cookie scopes to the gateway itself. True regardless of
            // scheme — the browser is still talking to a different host than the upstream.
            if (attributeName.Equals("Domain", StringComparison.OrdinalIgnoreCase)) continue;
            if (attributeName.Equals("Path", StringComparison.OrdinalIgnoreCase))
            {
                sawPath = true;
                if (mount.Length == 0) { kept.Add(attribute); continue; }
                string path = attributeValue.StartsWith('/') ? attributeValue : "/" + attributeValue;
                kept.Add("Path=" + mount + (path == "/" ? "" : path));
                continue;
            }
            // Partitioned (CHIPS) is only valid alongside Secure, so over a plaintext origin, where
            // Secure goes, it goes too: the browser would otherwise reject the whole cookie.
            if (attributeName.Equals("Partitioned", StringComparison.OrdinalIgnoreCase))
            {
                if (options.SecureOrigin) kept.Add(attribute);
                continue;
            }
            if (attributeName.Equals("Secure", StringComparison.OrdinalIgnoreCase))
            {
                // Secure over http://127.0.0.1 means the browser stores nothing at all, so it is
                // dropped there; over the gateway's own https origin (serve --tls) it is exactly
                // what the upstream sent, so it survives.
                if (options.SecureOrigin) kept.Add(attribute);
                continue;
            }
            if (attributeName.Equals("SameSite", StringComparison.OrdinalIgnoreCase) &&
                attributeValue.Equals("None", StringComparison.OrdinalIgnoreCase))
            {
                // SameSite=None is only legal alongside Secure. Over a plaintext origin Secure has
                // just gone above, so the browser would reject the cookie entirely and Lax is the
                // nearest thing that still works; over an https origin Secure survived above, so
                // None is kept exactly as the upstream wrote it.
                kept.Add(options.SecureOrigin ? "SameSite=None" : "SameSite=Lax");
                continue;
            }
            kept.Add(attribute);
        }

        // A __Host-/__Secure- cookie requires the Secure attribute by specification, so over a
        // plaintext loopback origin it cannot work however it is rewritten — it is still emitted and
        // said out loud rather than dropped behind the operator's back, and `serve --tls` is the
        // honest fix. Over the gateway's own https origin Secure survived above, so the prefix works
        // and there is nothing to warn about. The prefixes are case-sensitive, per the cookie prefix
        // specification.
        // No Path at all means the browser scopes the cookie to the request's own directory, which
        // under a mount is somewhere beneath the mount point; pin it to the mount instead so every
        // request to that upstream carries it.
        if (!sawPath && mount.Length > 0) kept.Add("Path=" + mount);

        string name = NameOf(pair);
        if (!options.SecureOrigin &&
            (name.StartsWith("__Host-", StringComparison.Ordinal) ||
             name.StartsWith("__Secure-", StringComparison.Ordinal)))
            notes.Add($"Cookie '{name}' uses a prefix that requires the Secure attribute, so the " +
                      "browser will reject it over the gateway's plaintext loopback origin.");

        return string.Join("; ", kept);
    }

    /// <summary>The cookie's name: everything before the first '=', because the value after it may
    /// contain more of them.</summary>
    private static string NameOf(string pair)
    {
        int eq = pair.IndexOf('=');
        return (eq < 0 ? pair : pair[..eq]).Trim();
    }

    /// <summary>The response header names a script cannot read without being told about them:
    /// everything outside the CORS-safelisted set, in the order the upstream sent them and one
    /// entry per name however often it repeats. Empty when there is nothing to expose.</summary>
    private static string ExposedNames(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in headers)
            if (!Safelisted.Contains(h.Key) && seen.Add(h.Key))
                names.Add(h.Key);
        return string.Join(", ", names);
    }

    /// <summary>Whether the gateway will speak CORS for this origin. A null allowlist means "echo
    /// pages on this machine": an origin whose host is loopback, <c>localhost</c> or a
    /// <c>*.localhost</c> name — never a public site. An explicit list is an exact,
    /// case-insensitive match on the whole origin string. The gateway's own origin is always
    /// allowed: a page it serves is same-origin with it.</summary>
    public static bool IsAllowed(string origin, BrowserOptions options)
    {
        if (IsOwnOrigin(origin, options)) return true;
        return options.AllowedOrigins is null
            ? IsLocalOrigin(origin)
            : options.AllowedOrigins.Any(o => o.Equals(origin, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The gateway's own origin, by any local spelling of it: http://localhost:8819 and
    /// http://127.0.0.1:8819 are the same listener.</summary>
    private static bool IsOwnOrigin(string origin, BrowserOptions options)
    {
        if (origin.TrimEnd('/').Equals(options.LocalOrigin.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
            return true;
        return Uri.TryCreate(origin, UriKind.Absolute, out var u) &&
               u.Scheme == options.LocalOrigin.Scheme && u.Port == options.LocalOrigin.Port &&
               IsLocalHostName(u.Host) && IsLocalHostName(options.LocalOrigin.Host);
    }

    /// <summary>True for an http(s) origin served from this machine: a loopback address,
    /// <c>localhost</c>, or a <c>*.localhost</c> name, which browsers resolve to loopback and DNS
    /// rebinding cannot produce. "null" (a sandboxed frame, a file) is not one.</summary>
    public static bool IsLocalOrigin(string origin)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https")) return false;
        return IsLocalHostName(u.Host);
    }

    /// <summary>Loopback address, <c>localhost</c> or <c>*.localhost</c>.</summary>
    public static bool IsLocalHostName(string host)
    {
        string h = host.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        if (h == "localhost" || h.EndsWith(".localhost", StringComparison.Ordinal)) return true;
        return System.Net.IPAddress.TryParse(h, out var ip) && System.Net.IPAddress.IsLoopback(ip);
    }

    /// <summary>Why a browser request must not be forwarded, or null. A preflight only protects
    /// requests that need one: a form <c>POST</c>, an image or a WebSocket from another site
    /// reaches the gateway without asking. So any request whose <c>Origin</c> is not allowed (see
    /// <see cref="IsAllowed"/>; with CORS off, only this machine's pages are) is refused, and so is
    /// one marked <c>Sec-Fetch-Site: cross-site</c> that is not a top-level navigation. Requests
    /// from programs, which send neither header, are untouched.</summary>
    public static string? RefuseCrossSite(string method, IReadOnlyList<KeyValuePair<string, string>> headers, BrowserOptions options)
    {
        var effective = options.Cors ? options : options with { AllowedOrigins = null };
        if (Header(headers, "Origin") is { } origin)
            return IsAllowed(origin.Trim(), effective) ? null : $"origin '{origin.Trim()}' is not allowed";
        if (Header(headers, "Sec-Fetch-Site") is { } site && site.Trim().Equals("cross-site", StringComparison.OrdinalIgnoreCase))
        {
            bool navigation = (Header(headers, "Sec-Fetch-Mode") ?? "").Trim().Equals("navigate", StringComparison.OrdinalIgnoreCase) &&
                              (method.Equals("GET", StringComparison.OrdinalIgnoreCase) || method.Equals("HEAD", StringComparison.OrdinalIgnoreCase));
            if (!navigation) return "a cross-site request from a browser is not forwarded";
        }
        return null;
    }

    /// <summary>The first value of a header, or null when the request did not send it. Header names
    /// are case-insensitive, and the request list may repeat a key.</summary>
    private static string? Header(IReadOnlyList<KeyValuePair<string, string>> headers, string name)
    {
        foreach (var h in headers)
            if (h.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
                return h.Value;
        return null;
    }
}
