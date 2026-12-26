using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

/// <summary>Thrown when a forwarded request's target resolves to a host other than the
/// configured upstream — refused so the client certificate can never reach an arbitrary host.</summary>
public sealed class GatewayTargetException(string target)
    : Exception($"Request target '{target}' resolves off the configured upstream host and was refused.");

/// <summary>Thrown when a forwarded request's path matches no configured route — nothing is
/// contacted, because there is no upstream to contact.</summary>
public sealed class GatewayRouteNotFoundException(string target)
    : Exception($"Request target '{target}' matches no configured upstream route.");

/// <summary>Thrown when a dynamic target (<c>/_/https://host/…</c>) names a host outside the
/// <c>--allow</c> list. Nothing is contacted: an allowlist that could be talked around would make
/// the gateway an open proxy carrying the user's client certificate.</summary>
public class GatewayHostNotAllowedException : Exception
{
    public GatewayHostNotAllowedException(string host)
        : base($"Upstream host '{host}' is not in the --allow list and was refused.") { }

    protected GatewayHostNotAllowedException(string message, bool _) : base(message) { }
}

/// <summary>A dynamic target names a host that several configured sites front with different
/// certificates or settings, so there is no one identity to connect as. Answered like any other
/// refused host (403).</summary>
public sealed class GatewaySiteAmbiguousException(string host)
    : GatewayHostNotAllowedException($"Upstream host '{host}' is configured as more than one site with different identities; use the site's own mount.", true);

/// <summary>Hop-by-hop headers that must never be forwarded through a proxy (RFC 7230 §6.1),
/// plus Host/Content-Length which the HTTP client manages itself.</summary>
public static class HopByHop
{
    private static readonly string[] AllNames =
    {
        "Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
        "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Host", "Content-Length"
    };

    private static readonly HashSet<string> Lookup = new(AllNames, StringComparer.OrdinalIgnoreCase);

    /// <summary>The same names <see cref="Is"/> matches, exposed read-only so a pinning test can
    /// assert every one of them is also a name <see cref="HeaderRules"/> refuses to let a user
    /// manage: <see cref="MtlsGateway"/>.ForwardAsync strips these names from the outgoing request
    /// only after HeaderRules has already applied its rules, so a name added here but not to
    /// HeaderRules' Refused set would be a rule `certapi serve` accepts on the command line and then
    /// silently discards.</summary>
    public static IReadOnlyCollection<string> Names { get; } = Array.AsReadOnly(AllNames);

    public static bool Is(string headerName) => Lookup.Contains(headerName);

    /// <summary>The headers of one message that end at this hop: the ones above, and those its own
    /// Connection header names (RFC 9110 section 7.6.1).</summary>
    internal static HashSet<string> Of(IEnumerable<KeyValuePair<string, string>> headers)
    {
        HashSet<string>? named = null;
        foreach (var h in headers)
            if (h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                foreach (string name in h.Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    if (!Lookup.Contains(name)) (named ??= new(Lookup, StringComparer.OrdinalIgnoreCase)).Add(name);
        return named ?? Lookup;
    }

    /// <summary>A caller's headers without those its Connection header names. They go before the gateway adds
    /// its own, or a caller could name one of those and take it off the request.</summary>
    internal static List<KeyValuePair<string, string>> FromCaller(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        var hop = Of(headers);
        return headers.Where(h => !h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) && (Is(h.Key) || !hop.Contains(h.Key))).ToList();
    }

    /// <summary>Whether the caller takes trailers. gRPC servers refuse a call that does not say so.</summary>
    internal static bool TakesTrailers(IEnumerable<KeyValuePair<string, string>> headers) =>
        headers.Any(h => h.Key.Equals("TE", StringComparison.OrdinalIgnoreCase) &&
            h.Value.Split(',', StringSplitOptions.TrimEntries).Contains("trailers", StringComparer.OrdinalIgnoreCase));
}

/// <summary>One incoming request to forward upstream.</summary>
/// <param name="ContentLength">The caller's declared body length, when it declared one. Carried
/// through so the upstream sees the same framing the caller used: a known length is forwarded as
/// Content-Length rather than re-framed as chunked, which strict servers (IIS, WAFs, signed-upload
/// endpoints) refuse with 411 or reject outright.</param>
public sealed record GatewayRequest(
    string Method,
    string PathAndQuery,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    Stream? Body,
    string? ContentType)
{
    public long? ContentLength { get; init; }

    /// <summary>The request arrived over HTTP/2. When it is gRPC (or <see cref="MtlsGateway.PlainHttp2"/>
    /// is set) and the upstream uses <see cref="HttpVersionMode.Http2"/> over plain HTTP, it is sent on with
    /// prior-knowledge HTTP/2 (<c>h2c</c>) so gRPC and trailing headers pass through intact.</summary>
    public bool PreferHttp2 { get; init; }
}

/// <summary>The upstream response. Copy <see cref="Body"/> to your output, then dispose
/// <see cref="Lifetime"/> (which releases the underlying HttpResponseMessage).</summary>
public sealed record GatewayResponse(
    int StatusCode,
    string? ReasonPhrase,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    Stream Body,
    IDisposable Lifetime)
{
    /// <summary>How many times the request was sent: more than 1 when --retry sent it again.</summary>
    public int Attempts { get; init; } = 1;

    /// <summary>The HTTP version the upstream answered with ("1.1", "2").</summary>
    public string? Version { get; init; }

    /// <summary>Reads HTTP/2 trailing headers (such as <c>grpc-status</c> / <c>grpc-message</c>)
    /// populated once <see cref="Body"/> has been read to completion.</summary>
    public Func<IReadOnlyList<KeyValuePair<string, string>>>? ReadTrailers { get; init; }
}

/// <summary>The hosts a dynamic target may name. An entry is an exact host or a <c>*.suffix</c>
/// / <c>.suffix</c> wildcard; <c>*</c> alone allows every host and is the caller's explicit choice to
/// run an open relay on loopback. Matching is case-insensitive and ignores the port.</summary>
public sealed class UpstreamAllowlist
{
    private readonly List<string> _exact = new();
    private readonly List<string> _suffixes = new();
    private readonly bool _any;

    public UpstreamAllowlist(IReadOnlyList<string> entries)
    {
        foreach (var raw in entries)
        {
            string e = raw.Trim().ToLowerInvariant();
            if (e.Length == 0) continue;
            if (e == "*") { _any = true; continue; }
            if (e.StartsWith("*.", StringComparison.Ordinal)) _suffixes.Add(e[1..]);
            else if (e.StartsWith('.')) _suffixes.Add(e);
            else _exact.Add(e);
        }
        Entries = entries.Select(e => e.Trim()).Where(e => e.Length > 0).ToList();
    }

    public IReadOnlyList<string> Entries { get; }
    public bool AllowsAnyHost => _any;

    public bool IsAllowed(string host)
    {
        if (_any) return true;
        string h = host.ToLowerInvariant();
        if (_exact.Contains(h)) return true;
        foreach (var s in _suffixes)
            if (h.EndsWith(s, StringComparison.Ordinal) && h.Length > s.Length) return true;
        return false;
    }
}

/// <summary>Forwards HTTP requests to the upstreams of a <see cref="GatewayRoutes"/> table over
/// mutual TLS with a client certificate. Long-lived: construct once, forward many requests
/// concurrently, dispose at shutdown. Redirects are not followed and bodies are relayed as raw
/// bytes.</summary>
public sealed class MtlsGateway : IDisposable
{
    /// <summary>The reserved mount point for dynamic targets: <c>/_/https://host[:port]/path</c>.
    /// Reserved whether or not dynamic mode is on, so a static route can never be shadowed by it.</summary>
    public const string DynamicPrefix = "/_/";

    /// <summary>Whether a request target names one of the gateway's own endpoints
    /// (<c>/_certapi/…</c>), which are answered here and never forwarded.</summary>
    internal static bool IsOwnEndpoint(string target) =>
        target.StartsWith("/_certapi/", StringComparison.OrdinalIgnoreCase) ||
        target.Equals("/_certapi", StringComparison.OrdinalIgnoreCase);

    /// <summary>How the gateway holds the bytes of a head it relays: one character for each byte.
    /// Which encoding a cookie or a file name is in is between the two ends, so nothing here
    /// interprets it, and every byte leaves as it came.</summary>
    internal static readonly System.Text.Encoding HeadBytes = System.Text.Encoding.Latin1;

    /// <summary>Text a user typed, as the gateway holds a header value (<see cref="HeadBytes"/>):
    /// the characters of its UTF-8 bytes.</summary>
    internal static string AsHeaderValue(string text) =>
        System.Text.Ascii.IsValid(text) ? text : HeadBytes.GetString(System.Text.Encoding.UTF8.GetBytes(text));

    /// <summary>A request target or address held as bytes (<see cref="HeadBytes"/>), with each byte
    /// outside ASCII percent-encoded. <see cref="Uri"/> would take the characters for text and
    /// encode them a second time.</summary>
    internal static string EscapeBytes(string target)
    {
        if (System.Text.Ascii.IsValid(target)) return target;
        var escaped = new System.Text.StringBuilder(target.Length + 16);
        foreach (char c in target)
        {
            if (c < 0x80) escaped.Append(c);
            else escaped.Append('%').Append(((int)c).ToString("X2", CultureInfo.InvariantCulture));
        }
        return escaped.ToString();
    }

    /// <summary>The lines of a response's head as the site sent them, less the ones that belong to the
    /// connection. For the first look at a response: once a header is asked for by name, the HTTP stack
    /// has only what it made of it, with lists split and dates and addresses written its own way.</summary>
    internal static List<KeyValuePair<string, string>> HeadersAsSent(HttpResponseMessage response)
    {
        var headers = new List<KeyValuePair<string, string>>();
        var hop = response.Headers.NonValidated.TryGetValues("Connection", out var named)
            ? HopByHop.Of(named.Select(v => new KeyValuePair<string, string>("Connection", v))) : HopByHop.Of([]);
        AddAsSent(headers, response.Headers, hop);
        AddAsSent(headers, response.Content.Headers, hop);
        return headers;
    }

    private static void AddAsSent(List<KeyValuePair<string, string>> lines, HttpHeaders headers, HashSet<string> hop)
    {
        foreach (var h in headers.NonValidated)
            // Content-Length is hop-by-hop for the forwarded *request* (HttpClient sets it), but on
            // the *response* it frames the body the caller receives, so relay it through.
            if (!hop.Contains(h.Key) || h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                foreach (var v in h.Value) lines.Add(new(h.Key, v));
    }

    private readonly GatewayRoutes _routes;
    private readonly X509Certificate2? _clientCertificate;
    private readonly bool _ignoreServerCertificateErrors;
    private readonly TimeSpan _timeout;

    /// <summary>How long a request may wait for the upstream's response headers (--timeout).</summary>
    public TimeSpan UpstreamTimeout => _timeout;
    private readonly TransportOptions? _transport;
    private readonly Func<string, Func<X509Certificate2?, bool>>? _trustForHost;

    /// <summary>One client per distinct upstream authority, so routes that share a host share a
    /// connection pool and a TLS session rather than opening a second one each. Concurrent because
    /// dynamic mode creates entries on demand from request threads.</summary>
    private readonly ConcurrentDictionary<string, Lazy<SiteClient>> _clients;

    private UpstreamAllowlist? _dynamic;
    private WindowsAuthOptions? _windowsAuth;

    /// <summary>Renewals: the thumbprint of a certificate the gateway was given, to the one it now
    /// presents instead (<see cref="Renew"/>). Every lookup of a site's certificate goes through
    /// <see cref="Current"/>, so the HTTP relay, the WebSocket relay and the descriptions agree.</summary>
    private readonly ConcurrentDictionary<string, X509Certificate2> _renewed = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Clients a renewal replaced. Nothing sends through them again; their connections close
    /// as they go idle, and they are disposed with the gateway (a response still streaming through
    /// one is not cut off).</summary>
    private readonly ConcurrentBag<Lazy<SiteClient>> _retired = new();
    private readonly GatewayConnectionGuard _guard = new();
    private readonly ProxyConfiguration.CachedSystemProxy? _systemProxy = ProxyConfiguration.CachedSystemProxy.ForThisMachine();

    /// <summary>How long the gateway waits for the name lookup, and for each address it tries, when it
    /// connects to an upstream or its proxy and --connect-timeout does not say: a connect that hangs
    /// holds a port, and whatever the security software under the network stack keeps for it, until
    /// it gives up (see GatewayConnectionGuard.ConnectSocketAsync). Only the TCP connect: a TLS
    /// handshake can wait on a smart card's PIN prompt.</summary>
    public static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(15);

    /// <summary>The most connections one site may have open at once for relayed requests. A request
    /// beyond it waits for one to come free (the wait counts toward --timeout) instead of opening
    /// another, so many requests at once — a busy page over HTTP/2 with --tls, several tabs, a
    /// script — cost at most this many TLS handshakes per site. A relayed WebSocket has a connection
    /// of its own, outside this number. Set before the first request.</summary>
    public int MaxConnectionsPerSite { get; set; } = DefaultMaxConnectionsPerSite;

    public const int DefaultMaxConnectionsPerSite = 16;

    /// <summary>How long one connection to a site is used before it is replaced by a new one, once
    /// the request on it is done (a request in flight is never cut off). Without a limit a site in
    /// steady use keeps its connections for as long as the gateway runs, so a site that moves — a DNS
    /// failover, a load balancer that changed its members — is not followed until a restart.
    /// <see cref="Timeout.InfiniteTimeSpan"/> keeps them while they are in use. Set before the first request.</summary>
    public TimeSpan ConnectionLifetime { get; set; } = DefaultConnectionLifetime;

    /// <summary>Optional asynchronous live traffic shadowing engine (<c>serve --shadow</c>). Runs
    /// non-blockingly for both <see cref="HttpListener"/> and <see cref="Http2GatewayServer"/>.</summary>
    public TrafficShadowEngine? ShadowEngine { get; set; }

    public static readonly TimeSpan DefaultConnectionLifetime = TimeSpan.FromMinutes(10);

    /// <summary>Counts the gateway's connections and pauses an endpoint that keeps failing.</summary>
    public GatewayConnectionGuard Guard => _guard;

    /// <summary>A single upstream mounted at the root — the shape the gateway had before it could
    /// carry several upstreams at once.</summary>
    public MtlsGateway(Uri upstreamBase, X509Certificate2? clientCertificate,
                       bool ignoreServerCertificateErrors, TimeSpan timeout)
        : this(new GatewayRoutes(new[] { new GatewayRoute("/", upstreamBase) }),
               clientCertificate, ignoreServerCertificateErrors, timeout)
    {
    }

    /// <param name="trustForHost">The per-host pinned-thumbprint predicate factory
    /// (<see cref="TrustPredicates.For"/>), so an upstream pinned with `certapi trust add` is
    /// reachable without --insecure — the same seam every other connection uses. Null keeps the
    /// pre-pin behavior.</param>
    public MtlsGateway(GatewayRoutes routes, X509Certificate2? clientCertificate,
                       bool ignoreServerCertificateErrors, TimeSpan timeout,
                       TransportOptions? transport = null,
                       Func<string, Func<X509Certificate2?, bool>>? trustForHost = null)
    {
        _routes = routes;
        _clientCertificate = clientCertificate;
        _ignoreServerCertificateErrors = ignoreServerCertificateErrors;
        _timeout = timeout;
        _transport = transport;
        _trustForHost = trustForHost;
        _clients = new ConcurrentDictionary<string, Lazy<SiteClient>>(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Answer the upstream's Negotiate/NTLM challenges with these credentials — `serve
    /// --windows-auth`. Set before the first request; the handler is built with them.</summary>
    public void UseWindowsAuth(WindowsAuthOptions options) => _windowsAuth = options;

    public WindowsAuthOptions? WindowsAuth => _windowsAuth;

    /// <summary>Turn on dynamic targets under <see cref="DynamicPrefix"/>, limited to
    /// <paramref name="allow"/>. Off unless called: a gateway nobody asked to be dynamic forwards
    /// only to the routes it was given.</summary>
    public void EnableDynamicUpstreams(UpstreamAllowlist allow) => _dynamic = allow;

    public UpstreamAllowlist? DynamicAllowlist => _dynamic;

    /// <summary>The static routes this gateway was built with.</summary>
    public IReadOnlyList<GatewayRoute> Routes => _routes.All;

    /// <summary>The static site that fronts this upstream's authority, if any. The WebSocket relay
    /// is handed a URL rather than a route, so this is how it connects as the right site.</summary>
    public GatewayRoute? SiteFor(Uri upstream)
    {
        // Sites are written as http(s):// upstreams; a ws(s):// address names the same authority.
        string authority = Authority(HttpForm(upstream));
        foreach (var r in _routes.All)
            if (Authority(r.Upstream).Equals(authority, StringComparison.OrdinalIgnoreCase))
                return r;
        return null;
    }

    /// <summary>The client certificate presented to <paramref name="upstream"/>: the site's own
    /// when a static mount to that authority names one, otherwise the gateway's default.</summary>
    public X509Certificate2? CertificateFor(Uri upstream) => Current(SiteFor(upstream)?.Certificate ?? _clientCertificate);

    /// <summary>The certificate presented in place of <paramref name="given"/>: its renewal when
    /// <see cref="Renew"/> named one (followed through later renewals), otherwise itself.</summary>
    public X509Certificate2? Current(X509Certificate2? given)
    {
        var cert = given;
        for (int hops = 0; cert is not null && hops < 16 && _renewed.TryGetValue(cert.Thumbprint, out var next); hops++)
            cert = next;
        return cert;
    }

    /// <summary>Present <paramref name="replacement"/> wherever <paramref name="old"/> (or a
    /// certificate it renewed) was presented. New connections use it at once; a request already on
    /// a connection finishes there. The caller keeps both certificates alive.</summary>
    public void Renew(X509Certificate2 old, X509Certificate2 replacement)
    {
        var current = Current(old)!;
        if (current.Thumbprint.Equals(replacement.Thumbprint, StringComparison.OrdinalIgnoreCase)) return;
        _renewed[current.Thumbprint] = replacement;
        // Pools are keyed by the certificate they present: those for the old one are retired, so the
        // next request to each site opens a connection that presents the new one.
        foreach (var key in _clients.Keys)
            if (key.Split('|') is [_, var thumb, ..] && thumb.Equals(current.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
                _clients.TryRemove(key, out var client))
                _retired.Add(client);
    }

    /// <summary>The certificates the gateway presents now, the default first, each once.</summary>
    public IReadOnlyList<X509Certificate2> PresentedCertificates()
    {
        var all = new List<X509Certificate2>();
        void Add(X509Certificate2? c)
        {
            if (Current(c) is { } now && !all.Any(a => a.Thumbprint.Equals(now.Thumbprint, StringComparison.OrdinalIgnoreCase))) all.Add(now);
        }
        Add(_clientCertificate);
        foreach (var r in _routes.All) Add(r.Certificate);
        return all;
    }

    /// <summary>The connection settings a site actually gets: its own where it has them, the
    /// gateway's flags everywhere else. Null <paramref name="site"/> (a dynamic target) gets the
    /// gateway's settings unchanged.</summary>
    public (X509Certificate2? Certificate, bool Insecure, TransportOptions? Transport, WindowsAuthOptions? WindowsAuth) Effective(GatewayRoute? site)
    {
        var s = site?.Settings;
        var cert = Current(site?.Certificate ?? _clientCertificate);
        bool insecure = s?.Insecure ?? _ignoreServerCertificateErrors;
        var transport = _transport;
        if (s is not null && (s.ExtraRoots is not null || s.Revocation is not null || s.Insecure is not null || s.Sni is not null))
        {
            var baseline = transport ?? new TransportOptions();
            transport = baseline with
            {
                ExtraRoots = s.ExtraRoots ?? baseline.ExtraRoots,
                Revocation = s.Revocation ?? baseline.Revocation,
                IgnoreServerCertificateErrors = insecure,
                Sni = s.Sni ?? baseline.Sni
            };
        }
        var windowsAuth = s is { WindowsAuthOff: true } ? null : s?.WindowsAuth ?? _windowsAuth;
        return (cert, insecure, transport, windowsAuth);
    }

    /// <summary>What the handshakes of a site's connections came to, where the exception that follows
    /// a failed one names only a .NET callback, or a connection that broke off.</summary>
    internal sealed class HandshakeNotes
    {
        /// <summary>Why the server's certificate was refused here, in words.</summary>
        public volatile string? Refused;

        /// <summary>The server asked for a client certificate and did not get one.</summary>
        public volatile bool CertificateWanted;
    }

    private sealed class SiteClient(HttpMessageHandler handler, HandshakeNotes notes) : HttpClient(handler, disposeHandler: true)
    {
        public HandshakeNotes Notes => notes;
    }

    /// <summary>A failed connection in the words the other commands have for it.</summary>
    /// <param name="given">The client certificate the connection was made with.</param>
    internal static string Explain(Exception ex, HandshakeNotes notes, X509Certificate2? given)
    {
        // A failure inside the handshake itself carries the platform's error; a refusal here has none.
        if (notes.Refused is { } refused && Find<AuthenticationException>(ex) is { InnerException: null }) return refused;
        if (notes.CertificateWanted && Find<HttpRequestException>(ex)?.HttpRequestError
                is HttpRequestError.SecureConnectionError or HttpRequestError.ResponseEnded or HttpRequestError.Unknown)
            return given is null ? ApiClient.CertificateWantedMessage
                : "The connection was closed: " + ApiClient.CertificateWithheldMessage(given.Subject);
        return ApiClient.WithCause(ex);
    }

    /// <summary>Settings that cannot work for a site are refused at the start; for a host that a
    /// caller names (--allow) that is known only once it is named, a proxy for it included.</summary>
    private static void RefuseUnusable(TransportOptions? transport, Uri upstream)
    {
        if (transport is not null && ApiClient.ValidateTransport(transport, upstream.AbsoluteUri) is { } problem)
            throw new HttpRequestException(problem);
    }

    private SiteClient ClientFor(GatewayRoute route)
    {
        var upstream = route.Upstream;
        var (cert, insecure, transport, windowsAuth) = Effective(route);
        // One pool per authority, per certificate and per site settings: two mounts to one host
        // presenting different identities or trusting different roots must not share a session.
        string key = Authority(upstream) + "|" + (cert?.Thumbprint ?? "") + "|" + (route.Settings?.PoolKey ?? "");
        string host = upstream.Host;
        if (_clients.TryGetValue(key, out var known)) return known.Value;
        RefuseUnusable(transport, upstream);
        return _clients.GetOrAdd(key, _ => new Lazy<SiteClient>(() =>
        {
            var notes = new HandshakeNotes();
            return new SiteClient(
                CreateHandler(cert, insecure, transport, _trustForHost?.Invoke(host), windowsAuth, upstream, _guard, MaxConnectionsPerSite, _systemProxy,
                    ConnectionLifetime, UsesHttp2(upstream, transport, windowsAuth), notes), notes)
            {
                // Infinite on the client: the per-request timeout below covers the wait for headers,
                // and a body that streams for longer than that (SSE, long polls, large downloads) is
                // exactly what a relay must not cut off in the middle.
                Timeout = Timeout.InfiniteTimeSpan
            };
        })).Value;
    }

    /// <summary>How much of a response nobody reads is still read to keep its connection. It has to
    /// cover the page a site or proxy sends with its 401 or 407: NTLM continues on the connection
    /// that carried the challenge, so a sign-in fails when that page is too large to read. More than
    /// this is not read: a caller that left (a page navigated away from) would otherwise hold one of
    /// the site's connections for the rest of a large response, and the next page would wait.</summary>
    internal const int MaxUnreadResponse = 512 * 1024;

    /// <summary>The handler every gateway connection uses — HTTP relay and WebSocket relay alike —
    /// so proxy, bypass list, --resolve pins, revocation and pinned thumbprints can never apply on
    /// one path and not the other.</summary>
    /// <param name="notes">Told what the handshakes came to, for <see cref="Explain"/>.</param>
    /// <param name="webSocket">The handler is for a WebSocket, which goes through a proxy in a tunnel
    /// even to a ws:// address.</param>
    internal static SocketsHttpHandler CreateHandler(X509Certificate2? clientCertificate,
        bool ignoreServerCertificateErrors, TransportOptions? transport,
        Func<X509Certificate2?, bool>? trustServerCertificate, WindowsAuthOptions? windowsAuth = null,
        Uri? destination = null, GatewayConnectionGuard? guard = null, int? maxConnectionsPerServer = null,
        ProxyConfiguration.CachedSystemProxy? systemProxy = null, TimeSpan? connectionLifetime = null, bool http2 = false,
        HandshakeNotes? notes = null, bool webSocket = false)
    {
        // A gateway built without transport options gets the defaults, which is RevocationMode.None —
        // exactly the behavior this gateway had before revocation checking existed.
        var options = (transport ?? new TransportOptions()) with { IgnoreServerCertificateErrors = ignoreServerCertificateErrors };

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,                       // the caller's app decides on 3xx
            AutomaticDecompression = DecompressionMethods.None, // relay bytes exactly as received
            DefaultProxyCredentials = ProxyConfiguration.SignedInUser,
            // Every caller of a site shares this handler. A container here would keep the cookies of
            // one and send them with the requests of all the others: only the caller's own Cookie
            // header is relayed, and what --cookie-jar holds is merged into it before the request
            // gets here.
            UseCookies = false,
            MaxResponseDrainSize = MaxUnreadResponse,
            RequestHeaderEncodingSelector = static (_, _) => HeadBytes,
            ResponseHeaderEncodingSelector = static (_, _) => HeadBytes,
            SslOptions = new SslClientAuthenticationOptions
            {
                // The judgement every other connection gets (--ca-file, --revocation, `certapi trust
                // add` pins, --pinnedpubkey), so none of it can hold on `send` and not here.
                RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
                {
                    string? host = TrustContext.HostOf(sender, options.Sni);
                    bool accepted = StreamTransport.Judge(options, host, (destination?.IdnHost ?? host ?? "<host>", destination?.Port ?? 443),
                        cert, chain, errors, trustServerCertificate, why => { if (notes is not null) notes.Refused = why; });
                    if (accepted && notes is not null) notes.Refused = null;
                    return accepted;
                }
            }
        };
        RevocationCheck.Apply(handler.SslOptions, options);
        // With certificate errors ignored, whatever the chain says is accepted (revocation included:
        // see RevocationCheck.Decide), so it is built from what this machine has: no download of a
        // missing intermediate, no Automatic Root Update, no revocation list. Each of those is a fetch
        // that, on a network without the internet, waits about 15 seconds per connection for an
        // answer the gateway then ignores.
        if (ignoreServerCertificateErrors)
            handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
            {
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            };
        TlsPolicy.Apply(handler.SslOptions, options with { Sni = null });
        if (clientCertificate is not null)
            handler.SslOptions.ClientCertificates = new X509CertificateCollection { clientCertificate };
        if (notes is not null)
            handler.SslOptions.LocalCertificateSelectionCallback = ApiClient.NoticeRequest(clientCertificate, (_, _) => notes.CertificateWanted = true);
        // --connect-timeout bounds the whole connection setup (TCP, a proxy tunnel, the TLS
        // handshake), as on every other command. Without it, only the TCP connect is bounded
        // (connectLimit below): a handshake may wait on a smart card's PIN prompt.
        if (options.ConnectTimeout is { } setupLimit) handler.ConnectTimeout = setupLimit;
        var connectLimit = options.ConnectTimeout ?? DefaultConnectTimeout;

        // Windows Integrated Auth to the upstream, on the browser's behalf: the gateway's own
        // connection answers the 401 Negotiate/NTLM challenge, exactly as `send --windows-auth`
        // does. Connection-bound, which is why it lives on the handler and not on a request.
        if (windowsAuth is { } wa)
        {
            handler.Credentials = new IntegratedOnlyCredentials(wa.UseDefaultCredentials
                ? CredentialCache.DefaultCredentials
                : new NetworkCredential(wa.Username, wa.Password, wa.Domain));
            handler.PreAuthenticate = true;
        }

        if (transport is not null) ApplyTransport(handler, transport, destination, connectLimit, webSocket);
        // The system proxy, asked once per site rather than before every request (see CachedSystemProxy).
        if (systemProxy is not null && destination is { Scheme: "http" or "https" } site &&
            handler.UseProxy && handler.Proxy is null && options.Proxy == ProxyMode.System &&
            options.PacUrl is null && systemProxy.Takes(site))
            handler.Proxy = systemProxy;
        if (maxConnectionsPerServer is > 0) handler.MaxConnectionsPerServer = maxConnectionsPerServer.Value;
        if (connectionLifetime is { } lifetime) handler.PooledConnectionLifetime = lifetime;
        // Over HTTP/2 many requests share a connection; when one is full (the server's limit on
        // streams at once) another is opened rather than requests queueing behind it.
        if (http2) handler.EnableMultipleHttp2Connections = true;
        // Around the TCP connect, whatever the steps above installed for it, and inside the --sni
        // handshake below: a TLS handshake that fails (or waits on a smart card's PIN prompt) is not
        // a connection failure, and must not hold a paused site's trial.
        guard?.Install(handler, connectLimit);
        if (options.Sni is { } sni && destination is { } dest && dest.Scheme is "https" or "wss")
            SendServerName(handler, sni, dest, connectLimit);

        Http10Connections.Install(handler);
        return handler;
    }

    /// <summary>Makes the handshake with <paramref name="destination"/> name <paramref name="sni"/>.
    /// The handler negotiates TLS from the URL's host and has no setting for another name, so the
    /// handshake is done here, on the connection the handler asked for, with the handler's own
    /// certificate, protocols and validation; a stream that is already TLS is used as it is. A
    /// connection to anything else — a proxy — is handed back untouched (the command line refuses
    /// --sni through a proxy; this is the belt to that brace).</summary>
    private static void SendServerName(SocketsHttpHandler handler, string sni, Uri destination, TimeSpan connectLimit)
    {
        var inner = handler.ConnectCallback;
        var tls = handler.SslOptions;
        int port = destination.IsDefaultPort ? 443 : destination.Port;
        handler.ConnectCallback = async (context, ct) =>
        {
            Stream network = inner is not null
                ? await inner(context, ct)
                : new NetworkStream(await GatewayConnectionGuard.ConnectSocketAsync(
                    context.DnsEndPoint.Host, context.DnsEndPoint.Port, connectLimit, null, ct), ownsSocket: true);
            if (!context.DnsEndPoint.Host.Trim('[', ']').Equals(destination.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                context.DnsEndPoint.Port != port)
                return network;
            return await StreamTransport.HandshakeAsync(network, sni, tls, ct);
        };
    }

    /// <summary>The transport controls that make sense for a relay: how to reach the upstream.
    /// Decompression and redirects are deliberately not among them — the gateway hands the browser
    /// the bytes and the 3xx the upstream sent.</summary>
    private static void ApplyTransport(SocketsHttpHandler handler, TransportOptions transport, Uri? destination, TimeSpan connectLimit, bool webSocket)
    {
        // One client per upstream authority, so the destination is known: the system proxy's
        // failover list survives for an upstream the bypass list does not match.
        ProxyConfiguration.Apply(handler, transport, destination);

        // A CONNECT with the user's own headers in it (--proxy-header) is written by the dialer. The
        // handler asks a proxy for a tunnel only to an https site, and for a WebSocket.
        bool ownTunnel = destination is not null && (webSocket || destination.Scheme == Uri.UriSchemeHttps) &&
                         ConnectionDialer.TunnelProxy(transport, destination) is not null;
        // No proxy stands in front of a pipe or a socket file, nor of a tunnel opened here.
        if (transport.NamedPipe is not null || transport.UnixSocket is not null || ownTunnel) handler.UseProxy = false;

        // Only install the callback when something is actually pinned, so the ordinary path stays
        // the handler's own connect logic. It replaces what is dialled and nothing else: the TLS
        // server name and the Host header still carry the hostname the route names, and the handler
        // applies its own SslOptions — the client certificate and the validation callback — on top.
        if (!ownTunnel && !transport.CustomDial && transport.Resolve.Count == 0 && transport.AddressFamily == AddressFamilyPreference.Any) return;
        handler.ConnectCallback = async (context, ct) => await ConnectionDialer.DialAsync(transport, context.DnsEndPoint, ct, connectLimit);
    }

    private static string Authority(Uri uri) => uri.GetLeftPart(UriPartial.Authority);

    /// <summary>The http(s) form of a ws(s) address, so a WebSocket upgrade is matched to the site
    /// that fronts the same authority.</summary>
    private static Uri HttpForm(Uri uri) => uri.Scheme switch
    {
        "wss" => new UriBuilder(uri) { Scheme = Uri.UriSchemeHttps, Port = uri.IsDefaultPort ? -1 : uri.Port }.Uri,
        "ws" => new UriBuilder(uri) { Scheme = Uri.UriSchemeHttp, Port = uri.IsDefaultPort ? -1 : uri.Port }.Uri,
        _ => uri
    };

    /// <summary>Where a request target goes: the static route that owns it, or — under
    /// <see cref="DynamicPrefix"/> with dynamic mode on — the upstream named in the path itself,
    /// presented as a synthetic route so Location and cookie rewriting work the same way. Null when
    /// nothing owns it. Shared by the HTTP relay and the WebSocket relay so the two can never
    /// disagree about what a path means.</summary>
    public GatewayRoute? ResolveTarget(string pathAndQuery, out Uri? target, out string forwardedPathAndQuery)
    {
        target = null;
        forwardedPathAndQuery = pathAndQuery;

        if (pathAndQuery.StartsWith(DynamicPrefix, StringComparison.Ordinal))
        {
            if (_dynamic is null) return null;
            // /_/https://host:port/path?q → upstream https://host:port, forwarded /path?q
            string rest = pathAndQuery[DynamicPrefix.Length..];
            int schemeEnd = rest.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd <= 0) return null;
            string scheme = rest[..schemeEnd].ToLowerInvariant();
            if (scheme != "http" && scheme != "https") return null;
            string afterScheme = rest[(schemeEnd + 3)..];
            int slash = afterScheme.IndexOfAny(new[] { '/', '?' });
            string authority = slash < 0 ? afterScheme : afterScheme[..slash];
            string path = slash < 0 ? "/" : afterScheme[slash..];
            if (path.StartsWith('?')) path = "/" + path;
            if (!Uri.TryCreate($"{scheme}://{authority}", UriKind.Absolute, out var upstream) ||
                upstream.Host.Length == 0 || upstream.UserInfo.Length > 0)
                return null;
            if (!_dynamic.IsAllowed(upstream.Host)) throw new GatewayHostNotAllowedException(upstream.Host);

            var baseUri = new Uri(upstream.GetLeftPart(UriPartial.Authority));
            var route = new GatewayRoute(DynamicPrefix + baseUri.GetLeftPart(UriPartial.Authority), baseUri);
            // A host that is also a configured site connects as that site — its certificate, trust
            // and sign-in — so the path a caller picks cannot choose a different identity for it.
            // Sites that front one host with different identities leave no single answer: refused.
            var sites = _routes.All.Where(r => Authority(r.Upstream).Equals(Authority(baseUri), StringComparison.OrdinalIgnoreCase)).ToList();
            if (sites.Count > 0)
            {
                var identities = sites.Select(r => (r.Certificate?.Thumbprint ?? "") + "|" + (r.Settings?.PoolKey ?? "")).Distinct().Count();
                if (identities > 1) throw new GatewaySiteAmbiguousException(upstream.Host);
                route = route with { Certificate = sites[0].Certificate, Settings = sites[0].Settings, Name = sites[0].Name };
            }
            forwardedPathAndQuery = path;
            target = Combine(baseUri, path);
            if (Authority(target) != Authority(baseUri)) throw new GatewayTargetException(pathAndQuery);
            return route;
        }

        var staticRoute = _routes.Resolve(pathAndQuery, out forwardedPathAndQuery);
        if (staticRoute is null) return null;
        target = Combine(staticRoute.Upstream, forwardedPathAndQuery);
        // Re-applied per route, and the reason a target like "//evil.com/x" cannot walk the client
        // certificate to a host the user never configured: it resolves off this route's upstream.
        if (Authority(target) != Authority(staticRoute.Upstream))
            throw new GatewayTargetException(pathAndQuery);
        return staticRoute;
    }

    private static Uri Combine(Uri upstream, string pathAndQuery) => new(upstream, pathAndQuery);

    /// <summary>Where a request that matches nothing probably meant to go: the mount (or dynamic
    /// host) its <c>Referer</c> came from. A page served from <c>/_/https://app.corp/</c> that
    /// references <c>/static/app.js</c> by absolute path makes the browser ask the gateway for
    /// <c>/static/app.js</c>, which no route owns; its Referer says which upstream the page was.
    /// Returns the gateway path that reaches the same resource on that upstream, or null when the
    /// path already resolves, the Referer is not the gateway's, or the Referer resolves nowhere.
    /// Only ever consulted for a path that resolves to nothing, so a real mount is never shadowed.</summary>
    public string? FallbackPathFor(string pathAndQuery, string? referer, Uri localOrigin)
    {
        if (string.IsNullOrEmpty(referer) || !pathAndQuery.StartsWith('/')) return null;
        try { if (ResolveTarget(pathAndQuery, out _, out _) is not null) return null; }
        catch (GatewayTargetException) { return null; }
        catch (GatewayHostNotAllowedException) { return null; }

        string local = localOrigin.GetLeftPart(UriPartial.Authority);
        if (!referer.StartsWith(local, StringComparison.OrdinalIgnoreCase)) return null;
        string refererPath = referer[local.Length..];
        if (refererPath.Length == 0) refererPath = "/";

        GatewayRoute? origin;
        try { origin = ResolveTarget(refererPath, out _, out _); }
        catch (GatewayTargetException) { return null; }
        catch (GatewayHostNotAllowedException) { return null; }
        if (origin is null || origin.PathPrefix == "/") return null;   // the root mount already owns everything
        return origin.PathPrefix + pathAndQuery;
    }

    /// <summary>The gateway path that reaches <paramref name="target"/>, or null when nothing the
    /// gateway serves does: the longest static mount whose upstream has that authority, else the
    /// dynamic prefix when the host is on the allow list. What Location rewriting uses to keep a
    /// cross-host redirect on the gateway.</summary>
    public string? PathFor(Uri target)
    {
        if (target.Scheme != Uri.UriSchemeHttp && target.Scheme != Uri.UriSchemeHttps) return null;
        string authority = Authority(target);
        GatewayRoute? best = null;
        foreach (var route in _routes.All)
            if (Authority(route.Upstream).Equals(authority, StringComparison.OrdinalIgnoreCase) &&
                (best is null || route.PathPrefix.Length > best.PathPrefix.Length))
                best = route;
        if (best is not null)
            return (best.PathPrefix == "/" ? "" : best.PathPrefix) + target.PathAndQuery;
        if (_dynamic is not null && _dynamic.IsAllowed(target.Host))
            return DynamicPrefix + authority + target.PathAndQuery;
        return null;
    }

    /// <summary>The handler the WebSocket relay should connect through to <paramref name="upstream"/>:
    /// identical configuration to the HTTP relay's, including the host's pin.</summary>
    public SocketsHttpHandler CreateHandlerFor(Uri upstream) => CreateHandlerFor(upstream, SiteFor(upstream));

    /// <summary>The handler for a WebSocket to <paramref name="upstream"/> through the route the
    /// request resolved to — the same route the HTTP relay would use, so two mounts on one host
    /// each keep their own certificate and trust.</summary>
    public SocketsHttpHandler CreateHandlerFor(Uri upstream, GatewayRoute? route) => CreateHandlerFor(upstream, route, null);

    internal SocketsHttpHandler CreateHandlerFor(Uri upstream, GatewayRoute? route, HandshakeNotes? notes)
    {
        var (cert, insecure, transport, windowsAuth) = Effective(route);
        RefuseUnusable(transport, HttpForm(upstream));
        return CreateHandler(cert, insecure, transport, _trustForHost?.Invoke(upstream.Host), windowsAuth, HttpForm(upstream), _guard,
            systemProxy: _systemProxy, notes: notes, webSocket: true);
    }

    /// <summary>Whether requests to <paramref name="upstream"/> are offered HTTP/2 (--http2): only
    /// over https, where the version is agreed in the handshake and a server without it answers in
    /// HTTP/1.1, and not with Windows sign-in, which belongs to an HTTP/1.1 connection.</summary>
    private static bool UsesHttp2(Uri upstream, TransportOptions? transport, WindowsAuthOptions? windowsAuth) =>
        transport?.Version == HttpVersionMode.Http2 && upstream.Scheme == Uri.UriSchemeHttps && windowsAuth is null;

    /// <summary>A site's own headers (<c>headers</c> in a --routes file), set (replace-or-add) after
    /// the gateway-wide rules, so the more specific setting wins.</summary>
    internal static IReadOnlyList<KeyValuePair<string, string>> WithSiteHeaders(
        IReadOnlyList<KeyValuePair<string, string>> headers, GatewayRoute? site)
    {
        if (site?.Settings is not { RequestHeaders.Count: > 0 } s) return headers;
        var result = new List<KeyValuePair<string, string>>(headers.Count + s.RequestHeaders.Count);
        foreach (var h in headers)
            if (!s.RequestHeaders.Any(set => set.Key.Equals(h.Key, StringComparison.OrdinalIgnoreCase))) result.Add(h);
        result.AddRange(s.RequestHeaders);
        return result;
    }

    /// <summary>When true, enforces corporate read-only mode on every forwarded request, refusing
    /// non-safe HTTP methods (anything other than GET, HEAD, OPTIONS) with HTTP 403 before
    /// contacting any upstream.</summary>
    public bool SafeMode { get; set; }

    /// <summary>The user asked for HTTP/2 (--http2): a request that arrived over HTTP/2 is forwarded
    /// to an http:// site in HTTP/2 as well, whatever it carries.</summary>
    public bool PlainHttp2 { get; set; }

    /// <summary>--http2-prior-knowledge: every request to an http:// site is forwarded in HTTP/2, however
    /// it arrived.</summary>
    public bool PriorKnowledgeHttp2 { get; set; }

    public async Task<GatewayResponse> ForwardAsync(GatewayRequest request, CancellationToken ct)
    {
        if (SafeMode && SafeModePolicy.DescribeHttpBlock(request.Method, request.Headers) is { } safeBlock)
        {
            byte[] errBytes = System.Text.Encoding.UTF8.GetBytes(safeBlock);
            var ms = new MemoryStream(errBytes);
            return new GatewayResponse(
                403,
                "Forbidden",
                new[] { new KeyValuePair<string, string>("Content-Type", "text/plain; charset=utf-8") },
                ms,
                ms);
        }
        var route = ResolveTarget(request.PathAndQuery, out var uri, out string forwardedPathAndQuery)
                    ?? throw new GatewayRouteNotFoundException(request.PathAndQuery);
        var http = ClientFor(route);
        var (siteCertificate, _, siteTransport, siteWindowsAuth) = Effective(route);
        bool http2 = UsesHttp2(route.Upstream, siteTransport, siteWindowsAuth);
        // Over http there is no handshake in which to agree on a version, and an ordinary HTTP/1.1
        // server answers prior-knowledge HTTP/2 with an error: only gRPC, which needs it, or a user
        // who asked for it.
        bool h2c = !http2 && (request.PreferHttp2 || PriorKnowledgeHttp2) && siteTransport?.Version == HttpVersionMode.Http2 &&
            route.Upstream.Scheme == Uri.UriSchemeHttp && siteWindowsAuth is null &&
            (PriorKnowledgeHttp2 || PlainHttp2 || request.ContentType?.StartsWith("application/grpc", StringComparison.OrdinalIgnoreCase) == true);

        string? contentType = request.ContentType;
        var forwarded = new List<KeyValuePair<string, string>>();
        var hop = HopByHop.Of(request.Headers);
        foreach (var h in request.Headers)
        {
            if (hop.Contains(h.Key)) continue;
            if (h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) { contentType ??= h.Value; continue; }
            forwarded.Add(h);
        }
        // The one value of TE that HTTP/2 has (RFC 9113 section 8.2.2).
        if ((http2 || h2c) && HopByHop.TakesTrailers(request.Headers)) forwarded.Add(new("TE", "trailers"));
        // An http:// site is asked for through the proxy without a CONNECT, so --proxy-header goes on
        // the request itself.
        if (siteTransport is not null && route.Upstream.Scheme == Uri.UriSchemeHttp &&
            ConnectionDialer.TunnelProxy(siteTransport, route.Upstream) is not null)
            forwarded.AddRange(siteTransport.ProxyHeaders);

        // --retry: a body held in memory (small ones are) is sent again from its start; a streamed
        // one only while none of it has been read, which is the case when the connection failed.
        var shadow = ShadowEngine;
        bool willShadow = shadow is not null && shadow.ShouldShadow(request.Headers, request.ContentLength);
        byte[]? shadowReqBody = null;
        bool shadowReqOversized = false;
        ShadowTeeStream? reqTee = null;
        Stream? effectiveBodyStream = request.Body;
        if (willShadow && request.Body is not null)
        {
            if (request.Body.CanSeek)
            {
                // Preserve seekability so ResendableBody.CanResend stays true for --retry and
                // NTLM/Negotiate 401 replays, while capturing up to MaxBodyBytes for shadowing.
                long startPos = request.Body.Position;
                long remaining = request.Body.Length - startPos;
                if (remaining > shadow!.MaxBodyBytes)
                {
                    shadowReqOversized = true;
                }
                else if (remaining > 0)
                {
                    byte[] copy = new byte[(int)remaining];
                    int readTotal = 0;
                    while (readTotal < copy.Length)
                    {
                        int r = request.Body.Read(copy, readTotal, copy.Length - readTotal);
                        if (r <= 0) break;
                        readTotal += r;
                    }
                    shadowReqBody = readTotal == copy.Length ? copy : copy[..readTotal];
                    request.Body.Position = startPos;
                }
                else
                {
                    shadowReqBody = Array.Empty<byte>();
                }
            }
            else
            {
                // Non-seekable stream: tee up to ShadowEngine.MaxBodyBytes forward-only into memory.
                reqTee = new ShadowTeeStream(request.Body, shadow!.MaxBodyBytes, (bytes, exceeded) =>
                {
                    shadowReqBody = bytes;
                    shadowReqOversized = exceeded;
                }, leaveInnerOpen: true);
                effectiveBodyStream = reqTee;
            }
        }
        var body = effectiveBodyStream is null ? null : new ResendableBody(effectiveBodyStream);
        int retries = Math.Max(0, siteTransport?.Retries ?? 0);
        bool idempotent = request.Method.ToUpperInvariant() is "GET" or "HEAD" or "OPTIONS" or "PUT" or "DELETE";
        if (!idempotent && siteTransport?.RetryUnsafeMethods != true) retries = 0;

        HttpRequestMessage Build()
        {
            var message = new HttpRequestMessage(new HttpMethod(request.Method), uri!);
            if (http2 || h2c)
            {
                message.Version = HttpVersion.Version20;
                message.VersionPolicy = h2c ? HttpVersionPolicy.RequestVersionExact : HttpVersionPolicy.RequestVersionOrLower;
            }
            // Content-Encoding, Content-Language, Content-Disposition … travel with the body.
            var bodyHeaders = ContentHeaders.AddRequestHeaders(message, forwarded);
            // A GET or HEAD has a body when the caller sent one (a search with its query in it), and
            // goes out without any framing when not, unless it has headers that need a content.
            if (UsuallyHasBody(request.Method) || (body is not null && request.ContentLength != 0) ||
                !string.IsNullOrEmpty(contentType) || ContentHeaders.NeedContent(bodyHeaders))
            {
                if (body is not null)
                {
                    message.Content = new StreamContent(body);
                    // The caller's own framing, forwarded as such — see GatewayRequest.ContentLength.
                    if (request.ContentLength is { } declared && declared >= 0)
                        message.Content.Headers.ContentLength = declared;
                }
                else
                {
                    // A POST/PUT with no body still needs a frame: without Content-Length: 0 a strict
                    // server answers 411 Length Required.
                    message.Content = new ByteArrayContent(Array.Empty<byte>());
                }
                if (!string.IsNullOrEmpty(contentType) && MediaTypeHeaderValue.TryParse(contentType, out var mt))
                    message.Content.Headers.ContentType = mt;
                else if (!string.IsNullOrEmpty(contentType))
                    message.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
                ContentHeaders.ApplyTo(message.Content, bodyHeaders, keepContentType: true);
            }
            return message;
        }

        // The per-request timeout covers the wait for the upstream's headers only — every attempt
        // and the waits between them together; the body streams under the caller's cancellation
        // alone (see ClientFor).
        using var headerTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        headerTimeout.CancelAfter(_timeout);
        var started = System.Diagnostics.Stopwatch.StartNew();
        for (int attempt = 1; ; attempt++)
        {
            bool mayRetry = attempt <= retries && (body is null || body.CanResend) && !ct.IsCancellationRequested;
            HttpResponseMessage response;
            var message = Build();
            try
            {
                // ResponseHeadersRead: return as soon as headers arrive; the body streams lazily.
                response = await http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, headerTimeout.Token);
                http.Notes.CertificateWanted = false;   // it answers without one
            }
            // A tunnel the proxy refused: its answer is passed on, and the refusal counted (see
            // GatewayConnectionGuard for why it is not paused).
            catch (HttpRequestException ex) when (RefusedTunnel(ex))
            {
                message.Dispose();
                _guard.CountRefusedTunnel();
                throw;
            }
            catch (HttpRequestException ex) when (Find<GatewayConnectTimeoutException>(ex) is not null)
            {
                message.Dispose();
                if (mayRetry && siteTransport!.RetryOnTransportError && await WaitToRetryAsync(attempt, null)) continue;
                // "The connection attempt got no answer within 15 s (app.corp:443)": a timeout, so 504.
                throw new TimeoutException(ex.Message + "." + Tried(attempt), ex);
            }
            catch (HttpRequestException ex)
            {
                message.Dispose();
                // Only what a second attempt could survive, as on send: a connection refused, reset or
                // ended early, or a name that did not resolve. A refused or untrusted certificate, or
                // an answer that is not HTTP, would fail the same way again. A site the guard has
                // paused fails at once every time until its pause is over: trying it again now would
                // only spend the attempts.
                bool transient = ex.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError
                    or HttpRequestError.ResponseEnded;
                if (mayRetry && transient && siteTransport!.RetryOnTransportError && Find<GatewayEndpointPausedException>(ex) is null &&
                    await WaitToRetryAsync(attempt, null)) continue;
                throw new HttpRequestException(ex.HttpRequestError, Explain(ex, http.Notes, siteCertificate) + Tried(attempt), ex.InnerException, ex.StatusCode);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                message.Dispose();
                if (headerTimeout.IsCancellationRequested)
                    throw new TimeoutException($"The upstream did not answer within {_timeout.TotalSeconds:0} s." + Tried(attempt));
                // Nothing else cancels a send: the handler's own connect timeout (--connect-timeout) ran
                // out, on the TCP connect, a proxy tunnel or the TLS handshake.
                if (mayRetry && siteTransport!.RetryOnTransportError && await WaitToRetryAsync(attempt, null)) continue;
                var limit = siteTransport?.ConnectTimeout;
                throw new TimeoutException($"No connection to {uri!.Authority} within " +
                    (limit is { } l ? $"{l.TotalSeconds:0.#} s (--connect-timeout)." : "the connect timeout.") + Tried(attempt));
            }
            catch
            {
                message.Dispose();
                throw;
            }

            var headers = HeadersAsSent(response);

            // A status the site asked to be retried on (--retry-on: 429, 502, 503, 504 by default):
            // this answer is let go and the request sent again, as long as there is time for it.
            if (mayRetry && siteTransport!.RetryOn.Contains((int)response.StatusCode) &&
                await WaitToRetryAsync(attempt, response.Headers.RetryAfter is { } ra ? ApiClient.RetryAfterValue(ra) : null, response))
            {
                message.Dispose();
                continue;
            }

            try
            {
                var bodyStream = await response.Content.ReadAsStreamAsync(ct);
                IDisposable lifetime = new Both(response, message);
                if (reqTee is not null)
                    lifetime = new Both(lifetime, reqTee);

                if (willShadow && shadow is not null && !TrafficShadowEngine.IsStreamingResponse(headers))
                {
                    int primaryStatus = (int)response.StatusCode;
                    string? primaryCt = response.Content.Headers.ContentType?.ToString();
                    var capturedHeaders = headers.ToList();
                    var reqHeadersSnap = request.Headers.ToList();
                    string methodSnap = request.Method;
                    string pathSnap = forwardedPathAndQuery;
                    string? reqCtSnap = contentType;
                    double primaryHeaderMs = started.Elapsed.TotalMilliseconds;
                    var capturedReqTee = reqTee;

                    void EnqueueShadow(byte[] respBytes, bool respExceeded)
                    {
                        byte[] finalReqBody = shadowReqBody ?? Array.Empty<byte>();
                        bool reqTooBig = shadowReqOversized;
                        if (capturedReqTee is not null)
                        {
                            var (teeBytes, teeExceeded) = capturedReqTee.GetSnapshot();
                            reqTooBig |= teeExceeded;
                            if (shadowReqBody is null) finalReqBody = teeBytes;
                        }
                        if (reqTooBig || respExceeded)
                        {
                            shadow.RecordSkippedOversized();
                            return;
                        }
                        var primarySnap = new ResponseSnapshot(primaryStatus, capturedHeaders, respBytes, primaryCt);
                        shadow.TryEnqueue(new ShadowJob(
                            methodSnap, pathSnap, reqHeadersSnap, reqCtSnap,
                            finalReqBody, primarySnap, primaryHeaderMs));
                    }

                    bool bodyless = methodSnap.Equals("HEAD", StringComparison.OrdinalIgnoreCase)
                        || primaryStatus is 204 or 304
                        || response.Content.Headers.ContentLength == 0;
                    if (bodyless)
                    {
                        EnqueueShadow(Array.Empty<byte>(), false);
                    }
                    else
                    {
                        var teeResp = new ShadowTeeStream(bodyStream, shadow.MaxBodyBytes, EnqueueShadow);
                        bodyStream = teeResp;
                        lifetime = new Both(lifetime, teeResp);
                    }
                }
                return new GatewayResponse(
                    (int)response.StatusCode, response.ReasonPhrase, headers, bodyStream, lifetime)
                {
                    Attempts = attempt,
                    Version = response.Version.Major >= 2 ? response.Version.Major.ToString(CultureInfo.InvariantCulture) : response.Version.ToString(2),
                    ReadTrailers = () =>
                    {
                        var trailers = new List<KeyValuePair<string, string>>();
                        AddAsSent(trailers, response.TrailingHeaders, HopByHop.Of([]));
                        return trailers;
                    }
                };
            }
            catch
            {
                response.Dispose();
                message.Dispose();
                throw;
            }
        }

        // Waits out the backoff before attempt + 1 and readies the body for it; false (send nothing
        // more) when the wait would outlast --timeout or the body cannot be sent again.
        async Task<bool> WaitToRetryAsync(int attempt, TimeSpan? retryAfter, HttpResponseMessage? answer = null)
        {
            var delay = ApiClient.BackoffDelay(siteTransport!, attempt, retryAfter);
            if (started.Elapsed + delay >= _timeout || body is { CanResend: false }) return false;
            // The answer being retried is kept until the wait is over: if the wait is cut short, it is
            // the answer the caller gets.
            try { await Task.Delay(delay, headerTimeout.Token); }
            catch (OperationCanceledException) { return false; }
            answer?.Dispose();
            body?.Rewind();
            return true;
        }
    }

    private static string Tried(int attempts) => attempts > 1 ? $" ({attempts} attempts)" : "";

    /// <summary>What a response's lifetime releases: the response, and the request message it answered.</summary>
    private sealed class Both(IDisposable first, IDisposable second) : IDisposable
    {
        public void Dispose() { first.Dispose(); second.Dispose(); }
    }

    /// <summary>A request body that may be sent more than once. One held in memory goes again from
    /// its start; a streamed one only while nothing of it has been read (a connection that failed
    /// before the body was sent). Not disposed with the request message that sent it, since the
    /// next attempt needs it; the caller owns the stream.</summary>
    private sealed class ResendableBody(Stream inner) : Stream
    {
        private readonly long _start = inner.CanSeek ? inner.Position : 0;
        private bool _read;

        public bool CanResend => inner.CanSeek || !_read;
        public void Rewind() { if (inner.CanSeek) inner.Position = _start; }

        public override bool CanRead => true;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) { _read = true; return inner.Read(buffer, offset, count); }
        public override int Read(Span<byte> buffer) { _read = true; return inner.Read(buffer); }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        { _read = true; return inner.ReadAsync(buffer, cancellationToken); }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        { _read = true; return inner.ReadAsync(buffer, offset, count, cancellationToken); }
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { /* the caller's stream: see the summary */ }
    }

    /// <summary>Whether a proxy refused to open the tunnel, asked by the handler or by the dialer
    /// (--proxy-header).</summary>
    internal static bool RefusedTunnel(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
            if (ex is HttpRequestException { HttpRequestError: HttpRequestError.ProxyTunnelError }) return true;
        return false;
    }

    private static T? Find<T>(Exception? ex) where T : Exception
    {
        for (; ex is not null; ex = ex.InnerException)
            if (ex is T found) return found;
        return null;
    }

    private static bool UsuallyHasBody(string method) =>
        !method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
        !method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);

    /// <summary>Which callers of this gateway have gone, for the listeners that relay to them.</summary>
    internal CallerWatch Callers { get; } = new();

    public void Dispose()
    {
        Callers.Dispose();
        foreach (var client in _clients.Values.Concat(_retired))
            if (client.IsValueCreated) client.Value.Dispose();
    }
}
