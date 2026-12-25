using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

public sealed class ApiClient : IDisposable
{
    // Instance-scoped, never static: two ApiClient instances must never be able to see — or ever
    // dispose — each other's pooled connections.
    private readonly HttpHandlerCache _handlerCache = new();
    private bool _disposed;

    /// <summary>Why <see cref="SendAsync"/> would not send this request, or null when it would.</summary>
    internal static ApiError? Refusal(ApiRequest request, TransportOptions transport)
    {
        // Refuse an unusable combination up front rather than opening a socket and quietly
        // ignoring whichever setting lost.
        if (ValidateTransport(transport, request.Url) is { } problem) return new ApiError(ApiErrorKind.Unknown, problem);
        foreach (var header in request.Headers)
        {
            // A header name the HTTP stack cannot send (a space, an accent) would be dropped without a
            // word, and the request would go out without it.
            if (header.Key.Length == 0 || header.Key.Any(c => !IsTokenChar(c)))
                return new ApiError(ApiErrorKind.Unknown,
                    $"Invalid request: '{header.Key}' is not a valid header name (letters, digits and !#$%&'*+-.^_`|~ only).");
            // A value carrying CR or LF would be written as further header lines, or as a second request
            // on the same connection: the stack sends values without validating them.
            if (HeaderValues.HasLineBreak(header.Value))
                return new ApiError(ApiErrorKind.Unknown,
                    $"Invalid request: the value of header '{header.Key}' contains a line break or NUL character.");
        }
        // A URL this client cannot send (htps://, data:, a browser HAR's chrome-extension:) is one
        // failed request, not an exception that ends a whole run.
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
            return new ApiError(ApiErrorKind.Unknown,
                $"Invalid request: only http:// and https:// URLs can be sent, got '{(request.Url.Length > 80 ? request.Url[..80] + "…" : request.Url)}'.");
        return null;
    }

    public async Task<ApiResponse> SendAsync(
        ApiRequest request,
        X509Certificate2? clientCertificate,
        TransportOptions? transport = null,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        System.Net.CookieContainer? cookies = null,
        WireLog? wireLog = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        transport ??= new TransportOptions();
        if (Refusal(request, transport) is { } refusal) return new ApiResponse { Error = refusal };
        request = AddressCredentials.Apply(request);

        int attempt = 0;
        while (true)
        {
            attempt++;
            bool canRetryMore = transport.Retries > 0 && attempt <= transport.Retries &&
                (IsIdempotentMethod(request.Method) || transport.RetryUnsafeMethods);
            var response = await SendOnceAsync(request, clientCertificate, transport,
                                               trustServerCertificate, cookies, wireLog, canRetryMore, cancellationToken);
            if (!ShouldRetry(response, transport, request.Method, attempt, cancellationToken))
                return response with { Attempts = attempt };

            var delay = RetryDelayFor(response, transport, attempt);
            // Waiting is where a retrying send spends nearly all of its time, so the wait — not just
            // the request — has to answer to the caller's cancellation.
            try { await Task.Delay(delay, cancellationToken); }
            catch (OperationCanceledException) { return response with { Attempts = attempt }; }
        }
    }

    /// <summary>Disposes every handler this client ever cached — including any pooled connections
    /// they still hold open — and refuses any further send with <see cref="ObjectDisposedException"/>.
    /// Safe to call more than once.</summary>
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _handlerCache.Dispose();
    }

    /// <summary>Closes the pooled connections and drops the client-certificate copies their handlers
    /// hold, keeping this client usable: the next send opens a new connection. A copy keeps the
    /// original certificate's key alive, so a caller about to dispose a certificate loaded from a
    /// file calls this first, and Windows can delete the key file the load created.</summary>
    public void ReleasePooledConnections() => _handlerCache.Clear();

    /// <summary>How many handlers the client keeps for reuse (for tests).</summary>
    internal int CachedHandlers => _handlerCache.Count;

    private static bool IsIdempotentMethod(HttpMethod method) =>
        method.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) ||
        method.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) ||
        method.Method.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase) ||
        method.Method.Equals("PUT", StringComparison.OrdinalIgnoreCase) ||
        method.Method.Equals("DELETE", StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether the result of one attempt earns another. Kept deterministic and free of the
    /// backoff's randomness so the decision itself is exactly what the observable behavior shows.</summary>
    private static bool ShouldRetry(
        ApiResponse response, TransportOptions transport, HttpMethod method, int attempt, CancellationToken ct)
    {
        if (response.SuppressRetry) return false;
        if (transport.Retries <= 0) return false;
        // Retries counts the *re*-tries, so Retries = 2 allows a third and last attempt.
        if (attempt > transport.Retries) return false;
        if (ct.IsCancellationRequested) return false;

        // The method the user asked for, not whatever a redirect rewrote it to along the way: their
        // intent is what decides whether sending it a second time is safe.
        if (!IsIdempotentMethod(method) && !transport.RetryUnsafeMethods) return false;

        if (response.Error is not null)
        {
            if (!transport.RetryOnTransportError) return false;
            // Only the failures a second attempt could plausibly survive. A refused, untrusted, or
            // revoked certificate will be refused again — retrying it just fails slower, and a
            // revoked one even more emphatically so, since it is the issuer's own permanent
            // withdrawal — a redirect loop is still a loop on the next pass, Unknown means the
            // request itself was malformed rather than the connection, and None is the cancelled
            // case, which must not be re-sent at all.
            return response.Error.Kind is ApiErrorKind.Network
                or ApiErrorKind.Timeout
                or ApiErrorKind.ConnectionRefused
                or ApiErrorKind.ConnectionReset
                or ApiErrorKind.NameResolution
                or ApiErrorKind.ProxyFailure;
        }

        return response.StatusCode is { } status && transport.RetryOn.Contains(status);
    }

    /// <summary>How long to wait before the next attempt: exponential backoff with jitter, unless the
    /// server said when to come back. Jitter keeps a fleet of clients that all failed at the same
    /// moment from returning in one synchronized wave.</summary>
    private static TimeSpan RetryDelayFor(ApiResponse response, TransportOptions transport, int attempt) =>
        BackoffDelay(transport, attempt, RetryAfterDelay(response));

    /// <summary>The wait before attempt <paramref name="attempt"/> + 1: what the server asked for in
    /// a Retry-After (when honoured), otherwise --retry-delay doubled per attempt with ±10% jitter,
    /// capped at 30 s. Shared by `send` and the gateway, so the two back off alike.</summary>
    internal static TimeSpan BackoffDelay(TransportOptions transport, int attempt, TimeSpan? retryAfter)
    {
        const double capMs = 30_000;

        // A server that bothers to say when to come back knows better than any computed guess.
        if (transport.HonorRetryAfter && retryAfter is { } asked)
            return TimeSpan.FromMilliseconds(Math.Clamp(asked.TotalMilliseconds, 0, capMs));

        // No delay asked for is no delay, however many times it is doubled — and taking this out
        // first keeps the multiplication below from being 0 * infinity, which is NaN rather than a
        // number any clamp can rescue.
        double baseMs = transport.RetryDelay.TotalMilliseconds;
        if (baseMs <= 0) return TimeSpan.Zero;

        // Computed in milliseconds as a double and clamped before it becomes a TimeSpan: doubling a
        // TimeSpan for a large retry count overflows long before the cap would have applied.
        double ms = baseMs * Math.Pow(2, attempt - 1);
        ms *= 0.9 + (Random.Shared.NextDouble() * 0.2);
        return TimeSpan.FromMilliseconds(Math.Clamp(ms, 0, capMs));
    }

    /// <summary>The wait a parsed Retry-After header asks for: its delta, or the time until its date
    /// (never negative).</summary>
    internal static TimeSpan? RetryAfterValue(System.Net.Http.Headers.RetryConditionHeaderValue value) =>
        value.Delta is { } delta ? (delta < TimeSpan.Zero ? TimeSpan.Zero : delta)
        : value.Date is { } date ? (date - DateTimeOffset.UtcNow is var wait && wait > TimeSpan.Zero ? wait : TimeSpan.Zero)
        : null;

    /// <summary>The wait a Retry-After header asks for, or null when there is none this client can make
    /// sense of — in which case the computed backoff stands rather than the send failing over a header.</summary>
    private static TimeSpan? RetryAfterDelay(ApiResponse response)
    {
        string? value = response.Headers
            .FirstOrDefault(h => h.Key.Equals("Retry-After", StringComparison.OrdinalIgnoreCase)).Value;
        if (string.IsNullOrWhiteSpace(value)) return null;
        value = value.Trim();

        // Delta-seconds is the common form; an HTTP-date is equally legal and some gateways send it.
        if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds))
            return seconds < 0 ? TimeSpan.Zero : TimeSpan.FromSeconds(seconds);

        if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var when))
        {
            var wait = when - DateTimeOffset.UtcNow;
            // A date that has already passed means "now", not a negative wait.
            return wait < TimeSpan.Zero ? TimeSpan.Zero : wait;
        }

        // The two older forms of an HTTP date.
        return RetryConditionHeaderValue.TryParse(value, out var condition) ? RetryAfterValue(condition) : null;
    }

    /// <summary>One attempt: build the transport, send, and follow any redirect chain to its end.
    /// Everything about a single send lives here so <see cref="SendAsync"/> can be about nothing but
    /// deciding whether to do it again.</summary>
    private async Task<ApiResponse> SendOnceAsync(
        ApiRequest request,
        X509Certificate2? clientCertificate,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trustServerCertificate,
        System.Net.CookieContainer? cookies,
        WireLog? wireLog,
        bool canRetryMore,
        CancellationToken cancellationToken)
    {
        // Set only by the proxied path's own Validate callback below. The shared direct-connection
        // handler has no per-call state a connect attempt could write into — see
        // ServerCertificateUntrustedException for how that path reports the identical fact instead.
        // Always false when this send turns out to be direct.
        bool serverUntrusted = false;
        bool pinRefused = false;

        // Also set only by the proxied path's own Validate callback: non-null exactly when
        // revocation itself is what refused the connection (a genuine revocation, or a strict-mode
        // unknown status), mirroring the direct path's own per-connection revocationRefusal local
        // inside ConnectCallback below. Always null when this send turns out to be direct.
        RevocationStatus? proxiedRefusal = null;

        // What the revocation check reported on the connection this send actually used, whether or
        // not it was accepted — set by the proxied path's own Validate callback on every validation,
        // clean or not (ruling 6). Always NotChecked when this send turns out to be direct, since
        // the direct path's per-connection state cannot write back into a field shared by every
        // connection a cached handler might ever open; BuildConnection falls back to the recorded
        // HandshakeInfo for that path instead.
        RevocationStatus revocationStatus = RevocationStatus.NotChecked;

        // Decided once, up front, from the initial URL. The handler this send ends up using also
        // carries the bypass list in its own IWebProxy (see ProxyConfiguration.Apply), so a redirect
        // hop that lands on a differently-dispositioned host is still routed correctly on the wire —
        // this decision only chooses which of the two send paths below runs and what gets reported.
        // A PAC script that cannot be fetched or run must fail the send, not quietly become DIRECT:
        // DecideProxy below swallows the error, and so does the handler when its proxy throws. The
        // script is evaluated once more for that.
        if (transport.Proxy != ProxyMode.None && transport.PacUrl is { } pacUrl &&
            Uri.TryCreate(request.Url, UriKind.Absolute, out var pacTarget) &&
            !ProxyBypass.IsBypassed(transport.NoProxy, pacTarget))
        {
            try { _ = PacProxyFor(pacUrl).GetProxy(pacTarget); }
            catch (Exception ex)
            {
                return new ApiResponse
                {
                    Error = new ApiError(ApiErrorKind.ProxyFailure, ex.Message)
                };
            }
        }

        if (request.Url.StartsWith("https:", StringComparison.OrdinalIgnoreCase)) WarmUp.Certificates(clientCertificate);
        WarmUp.Sockets();
        var (disposition, bypassRule) = DecideProxy(request.Url, transport);
        bool viaProxy = disposition == ProxyDisposition.Proxied;

        // HTTP/3 is QUIC over UDP: the direct path's hand-driven TLS-over-TCP ConnectCallback can
        // never carry it, so an H3 send takes the handler-driven construction below (the proxied
        // path's) with the proxy forced off — ValidateTransport has already refused any real
        // proxy + --http3 combination, so forcing it off here changes nothing a user asked for.
        // The cost, stated rather than hidden: an H3 send reports the server certificate (the
        // SslOptions callback still runs under QUIC) but not the cipher or negotiated protocol,
        // which only the hand-driven path can observe.
        // With --proxy-header a proxied send is dialled on the direct path, whose ConnectCallback can
        // write the CONNECT itself, for whichever hop of a redirect needs one.
        bool ownProxyHeaders = viaProxy && Uri.TryCreate(request.Url, UriKind.Absolute, out var asked) &&
                               ConnectionDialer.TunnelProxy(transport, asked) is not null;
        bool handlerDrivesTls = (viaProxy && !ownProxyHeaders) || transport.Version is HttpVersionMode.Http3;

        // The two paths differ only in which handler answers the send, whether this call owns it
        // outright, and where its handshake diagnostics can be found. Everything else below — the
        // send/redirect/response loop, cookies, retries-of-hops, error classification — is written
        // once and runs the same for both, via that one difference.
        SendTransport sendTransport;
        if (handlerDrivesTls)
        {
            // The handler negotiates TLS itself here — inside a proxy's CONNECT tunnel, or over
            // QUIC — so only its certificate callback can observe the handshake. That callback
            // records what it saw on the cached entry, per host (see CreateHandlerDrivenEntry),
            // which is what lets this handler be pooled like the direct one: a second request to
            // the same site through the same proxy reuses the tunnel instead of opening a new
            // CONNECT and handshake. Keyed by everything the direct path keys on, plus the
            // destination, because the proxy configuration can depend on it.
            Uri.TryCreate(request.Url, UriKind.Absolute, out var destination);
            bool typedHost = destination?.Scheme == Uri.UriSchemeHttps &&
                request.Headers.Any(h => h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase));
            var key = HandlerKey.For(clientCertificate, transport, trustServerCertificate, request.WindowsAuth) with
            {
                HandlerDriven = (viaProxy ? "proxy " : "direct ") + (destination is null ? "" : OriginKey(destination))
            };
            HandlerEntry Create() =>
                CreateHandlerDrivenEntry(clientCertificate, transport, trustServerCertificate, request.WindowsAuth, destination, viaProxy);
            // A typed Host is kept out of TLS by a handler that serves one request at a time, so such
            // a send has one of its own.
            var entry = typedHost ? Create() : _handlerCache.Rent(key, Create);
            sendTransport = new SendTransport(
                typedHost ? new TypedHostHandler(entry.Handler) : entry.Handler,
                disposeHandler: false,
                // The callback knows the host it validated, not the port, so the record is per host.
                lookupHandshake: origin => entry.Lookup(HostOfOriginKey(origin)) ?? entry.Lookup(AnyHost),
                release: typedHost ? entry.Dispose : () => _handlerCache.Return(entry))
            {
                LookupRefusal = origin => entry.LookupRefusal(HostOfOriginKey(origin)) ?? entry.LookupRefusal(AnyHost),
                Entry = entry,
                CertificateKey = HostOfOriginKey
            };
        }
        else if (wireLog is not null)
        {
            // A wire log belongs to ONE send, and the direct handler is cached and shared by every
            // send with the same key — so a tapped handler must never enter the cache, or one
            // request's bytes would appear in another's transcript. This send owns its handler
            // outright and disposes it, which also means it does not reuse a pooled connection:
            // stated in the documentation, because that is a real (and for this purpose welcome)
            // consequence — you see the handshake as well as the request.
            var entry = CreateDirectHandlerEntry(
                clientCertificate, transport, trustServerCertificate, request.WindowsAuth, wireLog);
            // The entry owns a copy of the client certificate as well as the handler, so it is the
            // entry that is disposed when the send is over — not only the handler inside it.
            sendTransport = new SendTransport(
                entry.Handler, disposeHandler: false, lookupHandshake: entry.Lookup, release: entry.Dispose) { Entry = entry };
        }
        else
        {
            var key = HandlerKey.For(clientCertificate, transport, trustServerCertificate, request.WindowsAuth);
            var entry = _handlerCache.Rent(key, () =>
                CreateDirectHandlerEntry(clientCertificate, transport, trustServerCertificate, request.WindowsAuth));
            sendTransport = new SendTransport(
                entry.Handler,
                disposeHandler: false,
                lookupHandshake: entry.Lookup,
                release: () => _handlerCache.Return(entry)) { Entry = entry };
        }

        // Declared outside the try so a failure part-way along a chain still reports the hops that
        // had already been taken — that is where the client certificate went.
        var hops = new List<RedirectHop>();
        // Every origin this send visited, in hop order, so BuildConnection can find the handshake
        // that established the connection actually used even when the very last hop opened none of
        // its own (an https -> http downgrade, say).
        var visitedOrigins = new List<string>();
        // A caller who supplies no jar gets a private one for this send only — precisely what the
        // handler's own fresh default cookie container gave every call before this, including
        // carrying a cookie across the hops of one redirect chain but never into a later SendAsync.
        var jar = cookies ?? CookieJarFile.NewContainer();

        // observed overrides what a completed handshake recorded — used by the HttpRequestException
        // catch below, where a server-certificate refusal means the handshake never completed and
        // so never reached RecordHandshake at all; every other caller leaves it null and gets
        // whatever the connection this response actually used recorded, or NotChecked if none did.
        ConnectionInfo BuildConnection(RevocationStatus? observed = null, string? httpVersion = null)
        {
            // Scan backwards: the most recent visited origin that has a recorded handshake is the
            // one that established the connection this response actually came back over. Never an
            // unrelated origin's data, because only origins this same send visited are ever
            // considered.
            HandshakeInfo? info = null;
            for (int i = visitedOrigins.Count - 1; i >= 0 && info is null; i--)
                info = sendTransport.LookupHandshake(visitedOrigins[i]);

            bool withheld = false;
            if (visitedOrigins.Count > 0)
            {
                string key = sendTransport.CertificateKey(visitedOrigins[^1]);
                if (clientCertificate is not null) withheld = sendTransport.Entry.CertificateWanted(key);
                else if (httpVersion is not null) sendTransport.Entry.CertificateNotNeeded(key);
            }

            return new()
            {
                ViaProxy = viaProxy,
                ProxyUri = viaProxy ? ProxyUriFor(request.Url, transport) : null,
                ProxyDisposition = disposition,
                ProxyBypassRule = bypassRule,
                TlsProtocol = info?.TlsProtocol,
                CipherSuite = info?.CipherSuite,
                HttpVersion = httpVersion,
                ClientCertificateSent = info?.ClientCertificateSent ?? false,
                ClientCertificateSubject = clientCertificate?.Subject,
                ClientCertificateWithheld = withheld,
                ServerCertificateSubject = info?.ServerCertificateSubject,
                ServerCertificateIssuer = info?.ServerCertificateIssuer,
                ServerCertificateThumbprint = info?.ServerCertificateThumbprint,
                ServerCertificateIssuerThumbprint = info?.ServerCertificateIssuerThumbprint,
                ServerCertificateSpkiSha256 = info?.ServerCertificateSpkiSha256,
                ServerCertificateNotAfter = info?.ServerCertificateNotAfter,
                ServerCertificateChain = info?.ServerCertificateChain ?? Array.Empty<string>(),
                RevocationMode = transport.Revocation,
                RevocationStatus = observed ?? info?.RevocationStatus ?? RevocationStatus.NotChecked
            };
        }

        // Disposed in this order at method exit: http first (harmless either way — the send it
        // wraps has already finished), then the lease this send holds on a cached handler (a no-op
        // for the proxied path, whose private handler http already owns via disposeHandler above).
        using var handlerLease = sendTransport;
        using var http = new HttpClient(sendTransport.Handler, sendTransport.DisposeHandler) { Timeout = request.Timeout };
        var stopwatch = Stopwatch.StartNew();
        // The response being read: its status and headers stay readable after it is disposed.
        HttpResponseMessage? answered = null;
        List<KeyValuePair<string, string>> answeredHeaders = [];
        TimeSpan headersIn = default;
        TimeSpan? BodyElapsed() => answered is null ? null : stopwatch.Elapsed - headersIn;
        try
        {
            string currentUrl = request.Url;
            OriginBoundCredentials.Origin.Value = Uri.TryCreate(request.Url, UriKind.Absolute, out var credentialOrigin)
                ? OriginKeyOf(credentialOrigin) : null;
            var currentMethod = request.Method;
            var sentHeaders = request.Headers.ToList();
            bool sendBody = true;

            while (true)
            {
                answered = null;
                var hopUri = new Uri(currentUrl);
                visitedOrigins.Add(OriginKey(hopUri));
                // Where THIS hop began, so a recorded redirect can carry its own duration rather
                // than the whole chain's. A HAR entry with a zero here reads as "instant" in every
                // viewer, which is a lie about a hop that took real time.
                var hopStarted = stopwatch.Elapsed;

                using var message = BuildMessage(
                    request, transport, currentUrl, currentMethod, sentHeaders, sendBody);

                // Composed by hand rather than left to the handler (see BuildCommonHandler's
                // UseCookies = false): added even if the caller set a Cookie header themselves,
                // because .NET's own cookie layer appends rather than replaces, and this has to match.
                string cookieHeader = HeaderText(CookieJarFile.HeaderFor(jar, hopUri));
                if (!string.IsNullOrEmpty(cookieHeader))
                    message.Headers.TryAddWithoutValidation("Cookie", cookieHeader);

                // Signed last, over exactly what goes out — and only for the origin the caller
                // named: a hop elsewhere gets no signature made with their key.
                if (request.AwsSigV4 is { } sigv4 && credentialOrigin is not null &&
                    string.Equals(OriginKeyOf(hopUri), OriginKeyOf(credentialOrigin), StringComparison.OrdinalIgnoreCase))
                    await AwsSigV4.SignAsync(message, sigv4, DateTimeOffset.UtcNow, cancellationToken);
                if (request.Hmac is { } hmac && credentialOrigin is not null &&
                    string.Equals(OriginKeyOf(hopUri), OriginKeyOf(credentialOrigin), StringComparison.OrdinalIgnoreCase))
                {
                    try { await HmacSigner.SignAsync(message, hmac, DateTimeOffset.UtcNow, cancellationToken); }
                    catch (HmacSigningException ex)
                    {
                        stopwatch.Stop();
                        return new ApiResponse
                        {
                            Elapsed = stopwatch.Elapsed,
                            Error = new ApiError(ApiErrorKind.Unknown, "Not sent: " + ex.Message),
                            Redirects = hops,
                            Connection = BuildConnection()
                        };
                    }
                }

                // An http URL is asked for at the proxy itself, without a CONNECT to put them in. Added
                // after the signatures, which are for the site: it never sees these.
                if (hopUri.Scheme == Uri.UriSchemeHttp && ConnectionDialer.TunnelProxy(transport, hopUri) is not null)
                    foreach (var h in transport.ProxyHeaders) message.Headers.TryAddWithoutValidation(h.Key, h.Value);

                // The body is read here rather than by HttpClient, which buffers it and then copies
                // it — twice its size in memory at the end of a large download. With a cap it is
                // also cut as it streams, so it is never buffered whole first.
                long hopSent = Stopwatch.GetTimestamp();
                using var response = await http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                headersIn = stopwatch.Elapsed;
                answered = response;
                // First of all, because the stack parses a header when it is asked for, and has only
                // the parsed form from then on.
                answeredHeaders = HeadersOf(response);
                // Read before anything else looks at the response, as HttpClient did: a redirect's
                // body too, so its connection goes back to the pool and its hop time includes it.
                bool willRedirect = transport.FollowRedirects && RedirectTarget(response, currentUrl) is not null;
                bool willRetryStatus = canRetryMore && !willRedirect && transport.RetryOn.Contains((int)response.StatusCode);
                bool streamToSink = request.ResponseStreamSink is not null && !willRedirect && !willRetryStatus;
                TimeSpan remainingBudget = request.Timeout == Timeout.InfiniteTimeSpan
                    ? Timeout.InfiniteTimeSpan
                    : request.Timeout - Stopwatch.GetElapsedTime(hopSent);
                long drainedBytes = 0;
                byte[]? body = null;
                if (request.DiscardBody || (request.ResponseStreamSink is not null && (willRedirect || willRetryStatus)))
                {
                    drainedBytes = await DrainBodyAsync(response.Content, remainingBudget, cancellationToken);
                    body = Array.Empty<byte>();
                }
                else if (!streamToSink && transport.MaxResponseBytes is null)
                {
                    body = await ReadBodyAsync(response.Content, remainingBudget, cancellationToken);
                }

                // Applied before the redirect decision below, so the next hop carries what this one
                // just set.
                if (response.Headers.TryGetValues("Set-Cookie", out var setCookieValues))
                {
                    foreach (var value in setCookieValues)
                    {
                        // A malformed cookie is ignored, exactly as the handler's own cookie layer does.
                        try { CookieJarFile.Take(jar, hopUri, value); }
                        catch (System.Net.CookieException) { /* ignored, as the handler's layer does */ }
                    }
                }

                if (transport.FollowRedirects && RedirectTarget(response, currentUrl) is { } target)
                {
                    // Refuse the hop rather than take it: a redirect loop would otherwise present
                    // the client certificate forever.
                    if (hops.Count >= transport.MaxRedirects)
                    {
                        stopwatch.Stop();
                        return new ApiResponse
                        {
                            Elapsed = stopwatch.Elapsed,
                            Error = new ApiError(ApiErrorKind.TooManyRedirects,
                                $"Stopped after {transport.MaxRedirects} redirect(s): {currentUrl} " +
                                $"redirected to {target.AbsoluteUri} (raise --max-redirs to follow more)."),
                            BodyElapsed = BodyElapsed(),
                            Redirects = hops,
                            Connection = BuildConnection()
                        };
                    }

                    // A different scheme, host, or port means the client certificate — and any
                    // credential still attached — is about to be presented somewhere the user
                    // never named, which is the fact this whole record exists to expose.
                    var from = new Uri(currentUrl);
                    bool crossOrigin = !CorsProbe.SameOrigin(from, target);
                    bool carriedAuthorization = sentHeaders.Any(h =>
                        h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase));
                    // https -> http takes the request off TLS entirely: no client certificate, and
                    // whatever is still in the headers travels in the clear.
                    bool schemeDowngrade =
                        string.Equals(from.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(target.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

                    hops.Add(new RedirectHop(
                        (int)response.StatusCode, currentUrl, target.AbsoluteUri,
                        crossOrigin && carriedAuthorization, schemeDowngrade)
                    {
                        Elapsed = stopwatch.Elapsed - hopStarted,
                        Headers = answeredHeaders,
                        Body = drainedBytes > 0 ? null : body,
                        ServerCertificateNotAfter = hopUri.Scheme == Uri.UriSchemeHttps
                            ? sendTransport.LookupHandshake(OriginKey(hopUri))?.ServerCertificateNotAfter : null
                    });

                    // .NET strips Authorization on its own cross-origin redirects; match that, but
                    // having recorded it, so a 401 from the new origin is explicable.
                    // Every other typed credential goes too (Cookie, X-Api-Key, …): the jar scopes its
                    // own cookies, a typed one is for the host it was typed for. So is a typed Host:
                    // with it the new server would answer for a site it does not have.
                    if (crossOrigin) LeaveCredentials(sentHeaders, from, target);

                    // Curl and every browser rewrite a redirected POST as a GET on a 301/302; the
                    // entity was for the resource that moved, not for the one it moved to. A 303
                    // says so for every method — it exists to turn a submission into a retrieval.
                    // 307/308 exist precisely to preserve both, so they touch nothing.
                    bool isPost = string.Equals(currentMethod.Method, "POST", StringComparison.OrdinalIgnoreCase);
                    bool isSafe = string.Equals(currentMethod.Method, "GET", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(currentMethod.Method, "HEAD", StringComparison.OrdinalIgnoreCase);
                    if (request.KeepMethodOnRedirect)
                        sendBody &= (int)response.StatusCode is 307 or 308 ||
                                    (int)response.StatusCode is 301 or 302 && request.KeepBodyOnRedirect;
                    else if (((int)response.StatusCode is 301 or 302 && isPost) ||
                        ((int)response.StatusCode is 303 && !isSafe))
                    {
                        currentMethod = HttpMethod.Get;
                        sendBody = false;
                    }

                    // Not ToString, which decodes: a space at the end would be gone when it is parsed again.
                    currentUrl = target.AbsoluteUri;
                    continue;
                }

                bool truncated = false;
                long streamedBytes = 0;
                byte[] bytes;
                if (request.DiscardBody)
                {
                    streamedBytes = drainedBytes;
                    bytes = Array.Empty<byte>();
                    stopwatch.Stop();
                }
                else if (streamToSink && request.ResponseStreamSink is { } sink)
                {
                    CancellationTokenSource? timeoutCts = null;
                    CancellationToken bodyCt = cancellationToken;
                    if (remainingBudget != Timeout.InfiniteTimeSpan)
                    {
                        if (remainingBudget <= TimeSpan.Zero)
                            throw new TaskCanceledException("The request timed out while reading the response body.");
                        timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        timeoutCts.CancelAfter(remainingBudget);
                        bodyCt = timeoutCts.Token;
                    }
                    bool sinkStarted = false;
                    var trackedSink = new SinkTrackingStream(sink);
                    try
                    {
                        await using var src = await response.Content.ReadAsStreamAsync(bodyCt).ConfigureAwait(false);
                        sinkStarted = true;
                        if (transport.MaxResponseBytes is long streamCap)
                            (streamedBytes, truncated) = await PooledPipeRelay.CopyCappedAsync(src, trackedSink, streamCap, bodyCt).ConfigureAwait(false);
                        else
                            streamedBytes = await PooledPipeRelay.CopyAsync(src, trackedSink, bodyCt).ConfigureAwait(false);
                        bytes = Array.Empty<byte>();
                        stopwatch.Stop();
                    }
                    catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
                    {
                        stopwatch.Stop();
                        return new ApiResponse
                        {
                            Elapsed = stopwatch.Elapsed,
                            BodyElapsed = BodyElapsed(),
                            Error = new ApiError(ApiErrorKind.Timeout, "The request timed out while streaming the response body.", Flatten(ex)),
                            Redirects = hops,
                            Connection = BuildConnection(),
                            SuppressRetry = sinkStarted
                        };
                    }
                    catch (IOException ex)
                    {
                        stopwatch.Stop();
                        if (trackedSink.WriteFailed)
                        {
                            return new ApiResponse
                            {
                                Elapsed = stopwatch.Elapsed,
                                BodyElapsed = BodyElapsed(),
                                Error = new ApiError(ApiErrorKind.Unknown, "Could not write response stream: " + ex.Message, Flatten(ex)),
                                Redirects = hops,
                                Connection = BuildConnection(),
                                SuppressRetry = true
                            };
                        }
                        var socketError = FirstInner<SocketException>(ex)?.SocketErrorCode;
                        var errKind = socketError == SocketError.ConnectionReset ? ApiErrorKind.ConnectionReset : ApiErrorKind.Network;
                        return new ApiResponse
                        {
                            Elapsed = stopwatch.Elapsed,
                            BodyElapsed = BodyElapsed(),
                            Error = new ApiError(errKind, ex.Message, Flatten(ex), socketError),
                            Redirects = hops,
                            Connection = BuildConnection(),
                            SuppressRetry = sinkStarted
                        };
                    }
                    finally
                    {
                        timeoutCts?.Dispose();
                    }
                }
                else if (request.ResponseStreamSink is not null && willRetryStatus)
                {
                    bytes = Array.Empty<byte>();
                    stopwatch.Stop();
                }
                else if (transport.MaxResponseBytes is long cap)
                {
                    (bytes, truncated) = await ReadCappedAsync(response.Content, cap, remainingBudget, cancellationToken);
                    stopwatch.Stop();
                }
                else
                {
                    // As before: the time reported includes the body, and the request's timeout
                    // covers it — HttpClient's own timeout stops at the headers now.
                    bytes = body!;
                    stopwatch.Stop();
                }
                return new ApiResponse
                {
                    StatusCode = (int)response.StatusCode,
                    ReasonPhrase = response.ReasonPhrase,
                    Headers = answeredHeaders,
                    Body = bytes,
                    StreamedBytes = streamedBytes,
                    BodyTruncated = truncated,
                    ContentType = response.Content.Headers.ContentType?.ToString(),
                    Elapsed = stopwatch.Elapsed,
                    BodyElapsed = BodyElapsed(),
                    Redirects = hops,
                    Connection = BuildConnection(httpVersion: response.Version?.ToString())
                };
            }
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                BodyElapsed = BodyElapsed(),
                Error = new ApiError(ApiErrorKind.Timeout, "The request timed out.", Flatten(ex)),
                Redirects = hops,
                Connection = BuildConnection()
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                Error = new ApiError(ApiErrorKind.None, "Request cancelled."),
                Redirects = hops
            };
        }
        catch (HttpRequestException ex)
        {
            stopwatch.Stop();
            var socketError = FirstSocketError(ex);
            string? untrustedReason = null;
            // A handler-driven handshake (proxy tunnel, QUIC) records its refusal on the shared
            // entry, per host: read back here for the hop that failed, and only for a failure that
            // is a TLS authentication failure, so an unrelated error is never reported as one.
            if (HasInner<AuthenticationException>(ex) && visitedOrigins.Count > 0 &&
                sendTransport.LookupRefusal?.Invoke(visitedOrigins[^1]) is { } recorded)
            {
                serverUntrusted = true;
                pinRefused = recorded.PinMismatch;
                untrustedReason = recorded.Reason?.Invoke(HostOfOriginKey(visitedOrigins[^1]), PortOfOriginKey(visitedOrigins[^1]));
                proxiedRefusal = recorded.RevocationRefusal;
                revocationStatus = recorded.Status;
            }
            // The shared direct-path handler has no per-request state to set a flag in, so it
            // reports a server-certificate refusal through an exception instead — refusal is how
            // that fact reaches this block. proxiedRefusal is the proxied path's own equivalent.
            var refusal = FirstInner<IServerCertificateRefusal>(ex);
            // Non-null exactly when revocation itself is what refused the connection (a genuine
            // revocation, or a strict-mode unknown status) — null for an ordinary trust refusal,
            // even one that also carries a (non-fatal) revocation status of its own.
            var refusedByRevocation = proxiedRefusal ?? (refusal as ServerCertificateRevokedException)?.RevocationStatus;
            // What to report on the failing response's Connection regardless of *why* it failed:
            // the proxied path's Validate already recorded this in revocationStatus even on an
            // ordinary trust refusal; the direct path's exception carries the same fact when there
            // is one, and NotChecked (revocationStatus's untouched default for that path) otherwise.
            var observedRevocation = refusal?.RevocationStatus ?? revocationStatus;
            // A server that has other HTTP versions than the pinned one may say so in the handshake.
            const int noCommonProtocol = unchecked((int)0x80090367);
            bool otherVersionsOnly = transport.Version != HttpVersionMode.Auto &&
                FirstInner<System.ComponentModel.Win32Exception>(ex)?.NativeErrorCode == noCommonProtocol;
            var kind =
                // Checked FIRST, before the ordinary server-certificate-refusal branch below: both
                // ServerCertificateRevokedException and ServerCertificateUntrustedException derive
                // from AuthenticationException on purpose (see their own remarks), so the
                // AuthenticationException branch further down would otherwise misclassify a
                // revocation refusal as a merely-refused client certificate — the same trap the
                // comment there already warns about for an ordinary trust refusal.
                refusedByRevocation == RevocationStatus.Revoked ? ApiErrorKind.ServerCertificateRevoked
                // serverUntrusted is the proxied path's own per-request flag (always false on the
                // direct path); refusal is how the shared direct-path handler reports either kind of
                // server-certificate refusal instead, including a strict-unknown refusal (ruling 2
                // asks for exactly one new error kind, not two).
                : serverUntrusted || refusal is not null ? ApiErrorKind.ServerCertificateUntrusted
                : otherVersionsOnly ? ApiErrorKind.Network
                : HasInner<AuthenticationException>(ex) ? ApiErrorKind.CertificateRefused
                : socketError switch
                {
                    SocketError.ConnectionRefused => ApiErrorKind.ConnectionRefused,
                    SocketError.ConnectionReset => ApiErrorKind.ConnectionReset,
                    SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData
                        => ApiErrorKind.NameResolution,
                    _ => ex.HttpRequestError == HttpRequestError.ProxyTunnelError
                        ? ApiErrorKind.ProxyFailure
                        : ApiErrorKind.Network
                };
            // The platform's wrapped text for a revocation refusal is not guaranteed to say
            // anything about revocation at all, let alone stay stable across releases (ruling 9),
            // so these two cases use the repo's own constants instead of ex.Message. Gated on kind
            // (not merely on the observed status) so an unrelated failure that happens to follow a
            // successful-but-Unknown/NotEnforced handshake on this same connection is never
            // misreported as a strict-unknown refusal.
            var message =
                kind == ApiErrorKind.ServerCertificateRevoked ? RevocationCheck.RevokedMessage
                : kind == ApiErrorKind.ServerCertificateUntrusted && refusedByRevocation == RevocationStatus.Unknown
                    ? RevocationCheck.StrictUnknownMessage
                : kind == ApiErrorKind.ServerCertificateUntrusted && pinRefused ? PinRefusedMessage
                : kind == ApiErrorKind.ServerCertificateUntrusted
                    ? untrustedReason ?? FirstInner<ServerCertificateUntrustedException>(ex)?.Message ?? ex.Message
                : otherVersionsOnly
                    ? $"The server does not speak {(transport.Version == HttpVersionMode.Http2 ? "HTTP/2" : "HTTP/1.1")}, which this request is limited to."
                // The kind stays what the failure was: a server that only offers to take a
                // certificate can drop a connection for reasons of its own. One that does not speak
                // the pinned HTTP version dropped nothing: this end gave up on it.
                : kind is ApiErrorKind.Network or ApiErrorKind.ConnectionReset or ApiErrorKind.CertificateRefused
                    ? ex.HttpRequestError != HttpRequestError.VersionNegotiationError && visitedOrigins.Count > 0 && sendTransport.Entry.CertificateWanted(sendTransport.CertificateKey(visitedOrigins[^1]))
                        ? clientCertificate is null
                            ? CertificateWantedMessage
                            : "The connection was closed: " + CertificateWithheldMessage(clientCertificate.Subject)
                        : WithCause(ex)
                : ex.Message;
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                BodyElapsed = BodyElapsed(),
                Error = new ApiError(kind, message, Flatten(ex), socketError),
                Redirects = hops,
                Connection = BuildConnection(observedRevocation)
            };
        }
        catch (IOException ex)   // a multipart file part that can't be read
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                Error = new ApiError(ApiErrorKind.Unknown, "Could not read a request file: " + ex.Message, Flatten(ex)),
                Redirects = hops
            };
        }
        // Corrupt gzip and deflate data is an InvalidDataException, corrupt Brotli an
        // InvalidOperationException. The server did answer, so its status is kept.
        catch (Exception ex) when (answered is not null && ex is InvalidDataException or InvalidOperationException)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                StatusCode = (int)answered!.StatusCode,
                ReasonPhrase = answered.ReasonPhrase,
                Headers = answeredHeaders,
                Elapsed = stopwatch.Elapsed,
                BodyElapsed = BodyElapsed(),
                Error = new ApiError(ApiErrorKind.Unknown,
                    "The server answered, but its body does not decompress: " + ex.Message.TrimEnd('.') +
                    ". Its Content-Encoding may be wrong; --no-decompress returns the bytes as they were sent.", Flatten(ex)),
                Redirects = hops,
                Connection = BuildConnection(httpVersion: answered.Version?.ToString())
            };
        }
        catch (Exception ex) when (ex is UriFormatException or FormatException or InvalidOperationException
                                       or NotSupportedException or ArgumentException)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                Error = new ApiError(ApiErrorKind.Unknown, "Invalid request: " + ex.Message, Flatten(ex)),
                Redirects = hops
            };
        }
    }

    /// <summary>A header's text goes out as UTF-8, as curl sends what was typed; .NET by itself refuses
    /// anything but ASCII.</summary>
    internal static readonly HeaderEncodingSelector<HttpRequestMessage> HeaderEncoding = static (_, _) => Encoding.UTF8;

    /// <summary>A header value that was read as Latin-1, one character for each byte, as the text it is in
    /// UTF-8; unchanged when it is not UTF-8. A cookie from the jar goes back in the bytes the server set.</summary>
    internal static string HeaderText(string value)
    {
        bool ascii = true;
        foreach (char c in value)
        {
            if (c > 0xFF) return value;
            ascii &= c < 0x80;
        }
        if (ascii) return value;
        byte[] bytes = Encoding.Latin1.GetBytes(value);
        return System.Text.Unicode.Utf8.IsValid(bytes) ? Encoding.UTF8.GetString(bytes) : value;
    }

    /// <summary>The header lines as the server sent them: a list in one line stays one line.</summary>
    private static List<KeyValuePair<string, string>> HeadersOf(HttpResponseMessage response)
    {
        var headers = new List<KeyValuePair<string, string>>();
        foreach (var h in response.Headers.NonValidated)
            foreach (var v in h.Value)
                if (!Http10Connections.IsAdded(h.Key, v)) headers.Add(new(h.Key, HeaderText(v)));
        foreach (var h in response.Content.Headers.NonValidated)
            foreach (var v in h.Value) headers.Add(new(h.Key, HeaderText(v)));
        return headers;
    }

    /// <summary>The one difference between the proxied and direct send paths: which handler answers
    /// the send, whether this call owns it outright (and so must dispose it when the send ends), and
    /// where its handshake diagnostics live. Isolating exactly that is what lets the
    /// send/redirect/response loop in <see cref="SendOnceAsync"/> be written once instead of forked
    /// into two near-identical copies.</summary>
    private sealed class SendTransport : IDisposable
    {
        public HttpMessageHandler Handler { get; }
        public bool DisposeHandler { get; }
        public Func<string, HandshakeInfo?> LookupHandshake { get; }
        /// <summary>The handler-driven path's record of a refused handshake, per origin.</summary>
        public Func<string, HandshakeRefusal?>? LookupRefusal { get; init; }
        /// <summary>Where the server's request for a client certificate nobody gave is recorded:
        /// asked about when a send fails, forgotten once one is answered.</summary>
        public required HandlerEntry Entry { get; init; }
        public Func<string, string> CertificateKey { get; init; } = origin => origin;
        private readonly Action? _release;

        public SendTransport(
            HttpMessageHandler handler, bool disposeHandler,
            Func<string, HandshakeInfo?> lookupHandshake, Action? release)
        {
            Handler = handler;
            DisposeHandler = disposeHandler;
            LookupHandshake = lookupHandshake;
            _release = release;
        }

        // Drops this send's lease on a cached handler; a no-op for a handler this send owns
        // outright (a wire log's), which the owning HttpClient disposes via DisposeHandler.
        public void Dispose() => _release?.Invoke();
    }

    /// <summary>The handler settings both send paths need, before either the proxied path's
    /// SslOptions or the direct path's ConnectCallback is layered on top of it.</summary>
    private static SocketsHttpHandler BuildCommonHandler(TransportOptions transport, WindowsAuthOptions? windowsAuth, Uri? destination = null)
    {
        var handler = new SocketsHttpHandler
        {
            // Use the machine's configured proxy — including "Automatically detect settings"
            // (WPAD) and a "Use automatic configuration script" (PAC) from Internet Options —
            // authenticating with the signed-in user's Windows credentials when required.
            DefaultProxyCredentials = ProxyConfiguration.SignedInUser
        };
        ProxyConfiguration.Apply(handler, transport, destination);
        // Never let the handler follow redirects: it does so internally, so the intermediate
        // responses — and with them every hop, its status, and where the client certificate was
        // presented — are unobservable. SendAsync runs the chain itself instead.
        handler.AllowAutoRedirect = false;
        handler.RequestHeaderEncodingSelector = HeaderEncoding;
        Http10Connections.Install(handler, transport.FailDropped);
        // Decoding is the default every other HTTP client uses; turning it off relays the bytes
        // exactly as the server framed them, which is what a byte-exact relay test needs.
        handler.AutomaticDecompression = transport.Decompress
            ? DecompressionMethods.All
            : DecompressionMethods.None;
        // A shared handler must never carry any one caller's cookie jar — see the per-send cookie
        // handling in SendOnceAsync, which reproduces the old per-handler-default-container behavior
        // by hand instead of leaving it to the handler.
        handler.UseCookies = false;
        // A separate connect budget when one was asked for: on a network that blackholes unknown
        // hosts, this is what turns a 100-second hang into "unreachable" in a few seconds.
        if (transport.ConnectTimeout is { } connect) handler.ConnectTimeout = connect;

        // Windows Integrated Auth (Negotiate/NTLM): set server credentials so the handler runs the
        // challenge/response handshake automatically. Connection-bound, so it needs the pooled
        // connection to persist across the handshake legs — which SocketsHttpHandler does.
        if (windowsAuth is { } wa)
        {
            // Bound to the origin the request was made to: redirects are followed by hand on this
            // same handler, so .NET's own rule (no credentials after a redirect) never applies, and
            // a 302 to any other host would otherwise be answered with the user's password.
            handler.Credentials = new OriginBoundCredentials(
                wa.Digest ? new NetworkCredential(wa.Username, wa.Password)
                : wa.UseDefaultCredentials ? CredentialCache.DefaultCredentials
                : new NetworkCredential(wa.Username, wa.Password, wa.Domain),
                digest: wa.Digest);
            handler.PreAuthenticate = true;
        }
        return handler;
    }

    /// <summary>The record key for a handshake whose host the callback could not see (QUIC).</summary>
    private const string AnyHost = "*";

    private static int PortOfOriginKey(string origin) =>
        int.Parse(origin.AsSpan(origin.LastIndexOf(':') + 1), System.Globalization.CultureInfo.InvariantCulture);

    private static string HostOfOriginKey(string origin)
    {
        int colon = origin.LastIndexOf(':');
        return colon > 0 ? origin[..colon] : origin;
    }

    /// <summary>Builds the shared handler for sends whose TLS the handler negotiates itself — through
    /// a proxy's CONNECT tunnel, or over QUIC — and the entry that owns it. The certificate callback
    /// is shared by every connection the handler opens, so what it observes is recorded on the entry
    /// per host, never in a variable of one send: a successful handshake as the host's
    /// <see cref="HandshakeInfo"/> (protocol, cipher and client-certificate facts are not observable
    /// on this path, so they stay null/false), a refusal as a <see cref="HandshakeRefusal"/> that the
    /// failing send reads back to say why.</summary>
    private static HandlerEntry CreateHandlerDrivenEntry(
        X509Certificate2? clientCertificate,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trustServerCertificate,
        WindowsAuthOptions? windowsAuth,
        Uri? destination,
        bool viaProxy)
    {
        var handler = BuildCommonHandler(transport, windowsAuth, destination);
        // The handler dials by itself here (to the proxy, or for HTTP/3 not over TCP at all): a
        // proxy on this machine (Fiddler, a local corporate agent) still fails fast when it is down.
        LoopbackConnect.Install(handler);
        // An H3-direct send must never consult a proxy the validation already ruled out:
        // QUIC cannot go through the TCP proxy protocols this product speaks.
        if (!viaProxy) handler.UseProxy = false;
        var certificateCopy = clientCertificate is null ? null : new X509Certificate2(clientCertificate);
        HandlerEntry? self = null;

        bool Validate(object sender, X509Certificate? cert, X509Chain? certChain, SslPolicyErrors errors)
        {
            // Locals, not captured state: this callback runs once per handshake, concurrently for
            // connections opening at the same time.
            string host = (sender as SslStream)?.TargetHostName is { Length: > 0 } h
                ? h.Trim('[', ']').ToLowerInvariant() : AnyHost;
            string? srvSubject = null, srvIssuer = null, srvThumb = null, srvSpki = null, srvIssuerThumb = null;
            DateTime? srvNotAfter = null;
            IReadOnlyList<string> chain = Array.Empty<string>();
            if (cert is not null)
            {
                using var c = new X509Certificate2(cert);
                srvSubject = c.Subject;
                srvIssuer = c.Issuer;
                srvThumb = c.Thumbprint;
                srvNotAfter = c.NotAfter;
                srvSpki = TrustService.SpkiSha256(c);
            }
            if (certChain is not null)
            {
                chain = certChain.ChainElements.Select(e => e.Certificate.Subject).ToList();
                srvIssuerThumb = IssuerThumbprintOf(certChain, srvThumb);
            }

            // The same table the direct path's callback uses, so the two can never drift on how a
            // certificate is judged; called on every validation, a clean chain included, so
            // Checked/NotEnforced are ever reported at all (ruling 6). The user's own roots
            // (--ca-file) get to vouch for the chain before the table judges it.
            var (judgedErrors, judgedFlags) = ExtraRoots.Reconsider(
                errors, RevocationCheck.ChainFlagsOf(certChain), cert, certChain, transport.ExtraRoots);
            var decision = RevocationCheck.Decide(
                transport.Revocation,
                transport.RevocationStrict,
                transport.IgnoreServerCertificateErrors,
                judgedErrors,
                judgedFlags,
                trustServerCertificate is null ? null : () => TrustContext.Run(certChain, judgedErrors, TrustContext.HostOf(sender, transport.Sni), () =>
                {
                    using var c = cert is null ? null : new X509Certificate2(cert);
                    return trustServerCertificate(c);
                }));
            if (decision.Accepted && PinAllows(transport, cert))
            {
                self!.RecordHandshake(host, new HandshakeInfo(
                    null, null, false, srvSubject, srvIssuer, srvThumb, srvNotAfter, chain, decision.Status)
                    { ServerCertificateSpkiSha256 = srvSpki, ServerCertificateIssuerThumbprint = srvIssuerThumb });
                self.ClearRefusal(host);
                return true;
            }
            self!.RecordRefusal(host, new HandshakeRefusal(
                PinMismatch: decision.Accepted,
                RevocationRefusal: decision.Accepted ? null : decision.RefusedByRevocation,
                Status: decision.Status)
                { Reason = UntrustedServer.Describe(cert, judgedFlags, judgedErrors, host == AnyHost ? null : host) });
            return false;
        }

        // Let the handler drive the tunnel/QUIC + TLS; the callback above observes it.
        handler.SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = Validate };
        RevocationCheck.Apply(handler.SslOptions, transport);
        TlsPolicy.Apply(handler.SslOptions, transport with { Sni = null });   // a tunnel's SNI is the handler's
        if (certificateCopy is not null)
            handler.SslOptions.ClientCertificates = new X509CertificateCollection { certificateCopy };
        handler.SslOptions.LocalCertificateSelectionCallback = NoticeRequest(certificateCopy, (_, target) =>
            self!.WantCertificate(target.Trim('[', ']').ToLowerInvariant()));

        self = new HandlerEntry(handler, certificateCopy);
        return self;
    }

    /// <summary>Builds the one handler an entire family of equivalent direct-connection requests will
    /// share, and the <see cref="HandlerEntry"/> that owns it. Everything captured here — the client
    /// certificate, the trust decision, the transport's TLS-relevant settings — is exactly what
    /// <see cref="HandlerKey"/> keys sharing on, so every call that ever reaches this handler already
    /// agrees on all of it.</summary>
    /// <param name="wireLog">When supplied, the plaintext above the TLS stream is copied into it.
    /// A handler built with one is never cached — see the call site — because a log belongs to a
    /// single send.</param>
    private static HandlerEntry CreateDirectHandlerEntry(
        X509Certificate2? clientCertificate,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trustServerCertificate,
        WindowsAuthOptions? windowsAuth,
        WireLog? wireLog = null)
    {
        var handler = BuildCommonHandler(transport, windowsAuth);
        // A named pipe or Unix socket has no proxy in front of it. With --proxy-header the dialler
        // opens the tunnels itself, so the stack's own proxy is left with the http requests.
        if (transport.NamedPipe is not null || transport.UnixSocket is not null)
            handler.UseProxy = false;
        else if (transport.ProxyHeaders.Count > 0)
            handler.Proxy = new PlainHttpProxy(transport, handler.Proxy?.Credentials);

        var certificateCopy = clientCertificate is null ? null : new X509Certificate2(clientCertificate);

        // Resolved before the callback below is ever invoked: the entry cannot exist until after the
        // handler it wraps does, but the callback needs to record into that same entry.
        HandlerEntry? self = null;

        // Establish the transport ourselves so we can read the negotiated TLS details. Unlike the
        // per-call handler it replaces, this callback runs once per *connection* this handler ever
        // opens — never once per request — because the handler itself is now shared across requests.
        handler.ConnectCallback = async (context, ct) =>
        {
            // A --resolve or --connect-to override replaces the address we dial and nothing else:
            // TargetHost (SNI) below and the Host header the handler wrote both keep the original
            // name, so the server sees an ordinary request for the hostname the user typed. A named
            // pipe, a Unix socket, --interface and a hand-made proxy tunnel are dialled here too.
            var target = context.InitialRequestMessage.RequestUri!;
            bool toProxy = target.Scheme == Uri.UriSchemeHttp && ConnectionDialer.TunnelProxy(transport, target) is not null;
            var network = toProxy
                ? new NetworkStream(await ConnectionDialer.ConnectTcpAsync(transport, context.DnsEndPoint.Host, context.DnsEndPoint.Port, null, ct), ownsSocket: true)
                : await ConnectionDialer.DialAsync(transport, context.DnsEndPoint, ct);
            if (target.Scheme != Uri.UriSchemeHttps)
                return wireLog is null ? network : new TappedStream(network, wireLog);

            // Declared inside the callback rather than in the method that builds the handler: this
            // callback runs once per connection, so these locals are per-connection even though the
            // handler — and this delegate instance — is shared by every request that reuses it. That
            // is what keeps a shared handler safe to call concurrently: two connections opening at
            // once never trample the same variables the way fields on the handler would.
            string? srvSubject = null, srvIssuer = null, srvThumb = null, srvSpki = null, srvIssuerThumb = null;
            DateTime? srvNotAfter = null;
            IReadOnlyList<string> chain = Array.Empty<string>();
            bool untrusted = false;
            bool pinMismatch = false;
            // What the revocation check reported on this one connection, recorded on every
            // validation (clean or not, ruling 6) so a successful handshake's HandshakeInfo is
            // truthful; and, separately, whether revocation itself is what refused it (non-null for
            // a genuine revocation or a strict-mode unknown status, null for an ordinary trust
            // refusal) — read by the catch below to decide which exception type to throw.
            RevocationStatus revocationStatus = RevocationStatus.NotChecked;
            RevocationStatus? revocationRefusal = null;
            string? untrustedReason = null;

            bool Validate(object sender, X509Certificate? cert, X509Chain? certChain, SslPolicyErrors errors)
            {
                if (cert is not null)
                {
                    using var c = new X509Certificate2(cert);
                    srvSubject = c.Subject;
                    srvIssuer = c.Issuer;
                    srvThumb = c.Thumbprint;
                    srvNotAfter = c.NotAfter;
                    srvSpki = TrustService.SpkiSha256(c);
                }
                if (certChain is not null)
                {
                    chain = certChain.ChainElements.Select(e => e.Certificate.Subject).ToList();
                    srvIssuerThumb = IssuerThumbprintOf(certChain, srvThumb);
                }

                // As on the proxied path above: the shared table replaces the hand-rolled trust
                // ladder that used to live here, so both callbacks can never drift on how a
                // certificate is judged. Called on every validation, including a clean chain, so
                // Checked/NotEnforced are ever reported at all (ruling 6).
                var (judgedErrors, judgedFlags) = ExtraRoots.Reconsider(
                    errors, RevocationCheck.ChainFlagsOf(certChain), cert, certChain, transport.ExtraRoots);
                var decision = RevocationCheck.Decide(
                    transport.Revocation,
                    transport.RevocationStrict,
                    transport.IgnoreServerCertificateErrors,
                    judgedErrors,
                    judgedFlags,
                    trustServerCertificate is null ? null : () => TrustContext.Run(certChain, judgedErrors, context.DnsEndPoint.Host, () =>
                    {
                        using var c = cert is null ? null : new X509Certificate2(cert);
                        return trustServerCertificate(c);
                    }));
                revocationStatus = decision.Status;
                if (decision.Accepted && PinAllows(transport, cert)) return true;
                pinMismatch = decision.Accepted;
                revocationRefusal = decision.Accepted ? null : decision.RefusedByRevocation;
                untrustedReason = UntrustedServer.Describe(cert, judgedFlags, judgedErrors, transport.Sni ?? context.DnsEndPoint.Host)
                    (context.DnsEndPoint.Host, context.DnsEndPoint.Port);
                untrusted = true;
                return false;
            }

            // A tapped stream when a byte transcript was asked for, an ordinary one otherwise —
            // and a SUBCLASS either way, because the handler decides whether to run its own TLS
            // handshake by checking whether this is an SslStream. See TappedSslStream's remarks.
            var ssl = wireLog is null
                ? new SslStream(network, leaveInnerStreamOpen: false, Validate)
                : new TappedSslStream(network, leaveInnerStreamOpen: false, Validate, wireLog);
            // TargetHost stays the requested hostname so SNI is unaffected by a --resolve override.
            var sslOptions = new SslClientAuthenticationOptions { TargetHost = context.DnsEndPoint.Host };
            RevocationCheck.Apply(sslOptions, transport);
            TlsPolicy.Apply(sslOptions, transport);   // the TLS floor, and --sni when one was named
            // Without ALPN a hand-driven TLS stream can never negotiate the pinned version.
            if (transport.Version is HttpVersionMode.Http2)
                sslOptions.ApplicationProtocols = [SslApplicationProtocol.Http2];
            else if (transport.Version is HttpVersionMode.Http11)
                sslOptions.ApplicationProtocols = [SslApplicationProtocol.Http11];
            // The entry-owned copy, never the caller's own object: this callback is shared by every
            // connection this handler ever opens, long after the SendAsync call that created the
            // handler has returned, so it must not depend on the caller's X509Certificate2 staying
            // alive or undisposed (see certificateCopy's own remarks above).
            if (certificateCopy is not null)
                sslOptions.ClientCertificates = new X509CertificateCollection { certificateCopy };
            string origin = OriginKey(context.InitialRequestMessage.RequestUri!);
            sslOptions.LocalCertificateSelectionCallback = NoticeRequest(certificateCopy, (_, _) => self!.WantCertificate(origin));

            try { await ssl.AuthenticateAsClientAsync(sslOptions, ct); }
            catch (Exception ex)
            {
                await ssl.DisposeAsync();
                // Checked before the ordinary untrusted case: a genuine revocation or a strict-mode
                // unknown status is revocation refusing the connection, not merely an untrusted
                // chain, and ruling 4 requires that refusal even when a pinned thumbprint would
                // otherwise have accepted it.
                if (revocationRefusal is { } refusal)
                    throw new ServerCertificateRevokedException(
                        refusal,
                        refusal == RevocationStatus.Revoked ? RevocationCheck.RevokedMessage : RevocationCheck.StrictUnknownMessage,
                        ex);
                // Only when *this* validation is what refused it: any other authentication failure
                // (protocol mismatch, no certificate presented, and so on) keeps its own
                // classification. The observed status travels with it either way, so a plain trust
                // failure under e.g. --revocation online still reports what revocation found.
                if (untrusted) throw new ServerCertificateUntrustedException(revocationStatus, pinMismatch ? PinRefusedMessage : untrustedReason ?? ex.Message, ex);
                throw;
            }

            var info = new HandshakeInfo(
                FormatProtocol(ssl.SslProtocol),
                CipherSuiteOf(ssl),
                ssl.LocalCertificate is not null,
                srvSubject, srvIssuer, srvThumb, srvNotAfter, chain, revocationStatus)
                { ServerCertificateSpkiSha256 = srvSpki, ServerCertificateIssuerThumbprint = srvIssuerThumb };
            self!.RecordHandshake(origin, info);

            return ssl;
        };

        // The handler's OWN TLS options, for the one case the callback above does not cover: a
        // redirect hop that leaves the direct disposition and goes through the proxy. The callback
        // is then invoked for the tunnel request — whose URI is the proxy's, plain http — and hands
        // back a plain socket, after which the handler negotiates TLS to the origin itself. Without
        // this, that hop would go out with no client certificate, OS trust only, and none of
        // --insecure / pins / revocation / --ca-file: a login redirect to an SSO host on the other
        // side of a PAC "DIRECT" rule is exactly that shape. Same certificate, same judgement.
        handler.SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (sender, cert, certChain, errors) =>
            {
                var (judgedErrors, judgedFlags) = ExtraRoots.Reconsider(
                    errors, RevocationCheck.ChainFlagsOf(certChain), cert, certChain, transport.ExtraRoots);
                return RevocationCheck.Decide(
                    transport.Revocation, transport.RevocationStrict, transport.IgnoreServerCertificateErrors,
                    judgedErrors, judgedFlags,
                    trustServerCertificate is null ? null : () => TrustContext.Run(certChain, judgedErrors, TrustContext.HostOf(sender, transport.Sni), () =>
                    {
                        using var c = cert is null ? null : new X509Certificate2(cert);
                        return trustServerCertificate(c);
                    })).Accepted && PinAllows(transport, cert);
            }
        };
        RevocationCheck.Apply(handler.SslOptions, transport);
        TlsPolicy.Apply(handler.SslOptions, transport with { Sni = null });
        if (certificateCopy is not null)
            handler.SslOptions.ClientCertificates = new X509CertificateCollection { certificateCopy };

        var entry = new HandlerEntry(handler, certificateCopy);
        self = entry;
        return entry;
    }

    /// <summary>The proxy of <c>--proxy-header</c> for http URLs. An https one looks direct to the
    /// handler, because <see cref="ConnectionDialer"/> opens its tunnel.</summary>
    private sealed class PlainHttpProxy(TransportOptions transport, ICredentials? credentials) : IWebProxy
    {
        public ICredentials? Credentials { get => credentials; set => credentials = value; }
        public Uri? GetProxy(Uri destination) =>
            destination.Scheme == Uri.UriSchemeHttp ? ConnectionDialer.TunnelProxy(transport, destination) : null;
        public bool IsBypassed(Uri host) => GetProxy(host) is null;
    }

    /// <summary>Sends the client certificate, or none, as without a callback, and reports the server
    /// asking for one it does not get. The platform also calls this before the handshake, when nothing
    /// has been asked yet: only a call that knows the server's certificate or its accepted issuers is
    /// the request. With a certificate that second call comes only when Windows did not find it to be
    /// from one of those issuers.</summary>
    internal static LocalCertificateSelectionCallback NoticeRequest(X509Certificate2? certificate, Action<object, string> notSent) =>
        (sender, target, _, remote, issuers) =>
        {
            if (certificate is not null && (issuers.Length == 0 || IsIssuedUnder(certificate, issuers))) return certificate;
            if (issuers.Length > 0 || remote is not null) notSent(sender, target);
            return null!;
        };

    /// <summary>The platform's own test for a certificate it was given without a callback: one of the
    /// issuers the server names is in the chain Windows builds.</summary>
    private static bool IsIssuedUnder(X509Certificate2 certificate, string[] issuers)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreInvalidName;
        chain.Build(certificate);
        return chain.ChainElements.Any(e => issuers.Contains(e.Certificate.Issuer));
    }

    /// <summary>Names a part of a form as curl and browsers do: UTF-8, with only what would end the
    /// value escaped, and quoted unless it is a plain word. The typed header offers mail encodings
    /// instead, which RFC 7578 rules out.</summary>
    private static HttpContent FormPart(HttpContent content, string name, string? fileName)
    {
        static string Quoted(string value) =>
            value.Length > 0 && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_') ? value
            : '"' + value.Replace("\"", "%22").Replace("\r", "%0D").Replace("\n", "%0A") + '"';
        content.Headers.TryAddWithoutValidation("Content-Disposition",
            "form-data; name=" + Quoted(name) + (fileName is null ? "" : "; filename=" + Quoted(fileName)));
        return content;
    }

    private static bool IsBase64Sha256(string value)
    {
        try { return Convert.FromBase64String(value).Length == 32; }
        catch (FormatException) { return false; }
    }

    internal const string CertificateWantedMessage =
        "The server asked for a client certificate, none was given, and it closed the connection. Use --cert or --cert-file to send one.";

    /// <summary>Why a certificate the user named stayed here.</summary>
    internal static string CertificateWithheldMessage(string subject) =>
        $"the server asked for a client certificate, and {subject} was not sent: no issuer the server accepts is in its chain. " +
        "Either it is from another issuer, or an intermediate certificate is missing from the Windows CA store.";

    /// <summary>The failure with what caused it: the outer text of a broken connection is often only
    /// "An error occurred while sending the request."</summary>
    internal static string WithCause(Exception ex)
    {
        var cause = ex;
        while (cause.InnerException is { } inner) cause = inner;
        return ex.Message.Contains(cause.Message, StringComparison.Ordinal)
            ? ex.Message
            : $"{ex.Message.TrimEnd('.')}: {cause.Message}";
    }

    internal const string PinRefusedMessage =
        "The server's public key is not one of the --pinnedpubkey pins (its chain was otherwise accepted). `certapi tls <host>` prints the key's pin.";

    /// <summary><c>--pinnedpubkey</c>: the server's key must be one of the pins, whatever else
    /// accepted it — a pin narrows trust, it never widens it.</summary>
    internal static bool PinAllows(TransportOptions transport, X509Certificate? cert)
    {
        if (transport.PinnedPublicKeys.Count == 0) return true;
        if (cert is null) return false;
        using var c = new X509Certificate2(cert);
        string spki = TrustService.SpkiSha256(c);
        return transport.PinnedPublicKeys.Any(p => p.Equals(spki, StringComparison.Ordinal));
    }

    /// <summary>The thumbprint of the certificate directly above the leaf in the presented chain —
    /// what `trust add --from-url --ca` pins. Null for a self-signed leaf or an unreadable chain.</summary>
    private static string? IssuerThumbprintOf(X509Chain chain, string? leafThumbprint)
    {
        try
        {
            foreach (var element in chain.ChainElements)
                if (!element.Certificate.Thumbprint.Equals(leafThumbprint, StringComparison.OrdinalIgnoreCase))
                    return element.Certificate.Thumbprint;
        }
        catch { }
        return null;
    }

    // host:port, lowercased, IPv6 brackets stripped, computed from a Uri on both the recording side
    // (inside the ConnectCallback above) and the lookup side (BuildConnection in SendOnceAsync) so
    // the two can never disagree about which origin a connection belongs to.
    /// <summary>The whole body, held once. With a declared length it is read into an array that
    /// grows towards that length as bytes arrive (doubling from 4 MB, then the rest of the length
    /// at once after 64 MB), so a body that arrives whole ends in an array of exactly its size with
    /// no final copy, and a length a server merely claims costs little until the bytes are there. Without one it goes into a growing buffer handed back without a further
    /// copy when it is already the right size. Failures read as HttpClient's own would have:
    /// running out of <paramref name="remaining"/> (infinite for no limit) is a timeout, and a
    /// connection that ends mid-body is an <see cref="HttpRequestException"/>.</summary>
    private sealed class SinkTrackingStream(Stream inner) : Stream
    {
        public bool WriteFailed { get; private set; }
        public override bool CanRead => false;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => true;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count)
        {
            try { inner.Write(buffer, offset, count); }
            catch (IOException) { WriteFailed = true; throw; }
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            try { await inner.WriteAsync(buffer, ct).ConfigureAwait(false); }
            catch (IOException) { WriteFailed = true; throw; }
        }
    }

    private static async Task<long> DrainBodyAsync(HttpContent content, TimeSpan remaining, CancellationToken ct)
    {
        using var cts = remaining == Timeout.InfiniteTimeSpan ? null : CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (cts is not null) cts.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.FromMilliseconds(1));
        var token = cts?.Token ?? ct;
        var buf = System.Buffers.ArrayPool<byte>.Shared.Rent(16 * 1024);
        long total = 0;
        try
        {
            await using var stream = await content.ReadAsStreamAsync(token).ConfigureAwait(false);
            int read;
            while ((read = await stream.ReadAsync(buf.AsMemory(), token).ConfigureAwait(false)) > 0)
                total += read;
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new TaskCanceledException("The request timed out.", ex);
        }
        catch (IOException ex)
        {
            throw new HttpRequestException(HttpRequestError.ResponseEnded, "Error while draining response body.", ex);
        }
        finally { System.Buffers.ArrayPool<byte>.Shared.Return(buf); }
        return total;
    }

    private static async Task<byte[]> ReadBodyAsync(HttpContent content, TimeSpan remaining, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (remaining != Timeout.InfiniteTimeSpan)
            deadline.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.FromMilliseconds(1));
        try
        {
            await using var stream = await content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            long? declared = content.Headers.ContentLength;
            // A length past what an array holds is only read as one: HEAD and 304 carry no body
            // whatever they declare, and a body that really is that long fails below as it passes.
            int length = declared is long n && n >= 0 && n <= Array.MaxLength ? (int)n : 0;
            byte[] exact = length == 0 ? Array.Empty<byte>() : new byte[Math.Min(length, FirstBodyBuffer)];
            int filled = 0;
            while (filled < length)
            {
                // Doubling while what has arrived is small; once this much of the body really came,
                // the declared length is believed and reserved whole, so a large body costs its own
                // size plus at most that much, not half again for the last doubling.
                if (filled == exact.Length)
                    Array.Resize(ref exact, filled >= TrustDeclaredAfter ? length : (int)Math.Min(length, exact.Length * 2L));
                int read = await stream.ReadAsync(exact.AsMemory(filled), deadline.Token).ConfigureAwait(false);
                if (read == 0) break;
                filled += read;
            }
            if (filled < length) return exact.AsSpan(0, filled).ToArray();

            // Without a length, or with more than it said (a decoded body): read on to the end.
            var chunk = new byte[81920];
            int more = declared is null ? 0 : await stream.ReadAsync(chunk, deadline.Token).ConfigureAwait(false);
            if (declared is not null && more == 0) return exact;
            using var rest = new MemoryStream(capacity: Math.Max(chunk.Length, (int)Math.Min(Array.MaxLength, exact.Length * 2L)));
            rest.Write(exact, 0, exact.Length);
            if (more > 0) rest.Write(chunk, 0, more);
            int got;
            while ((got = await stream.ReadAsync(chunk, deadline.Token).ConfigureAwait(false)) > 0)
            {
                if (rest.Length + got > Array.MaxLength) throw TooLarge(declared);
                rest.Write(chunk, 0, got);
            }
            return rest.Length == rest.Capacity ? rest.GetBuffer() : rest.ToArray();
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new TaskCanceledException("The request timed out.", ex);
        }
        catch (IOException ex)
        {
            throw new HttpRequestException(HttpRequestError.ResponseEnded, "Error while copying content to a stream.", ex);
        }
    }

    /// <summary>The most a body's declared length reserves before its bytes arrive: past this the
    /// buffer doubles as they come in.</summary>
    internal const int FirstBodyBuffer = 4 * 1024 * 1024;

    /// <summary>How much of a body has to arrive before the rest of its declared length is reserved
    /// in one step.</summary>
    internal const int TrustDeclaredAfter = 64 * 1024 * 1024;

    private static HttpRequestException TooLarge(long? declared) => new(HttpRequestError.Unknown,
        (declared is long n ? $"The response body is {n:N0} bytes, more" : "The response body is more") +
        $" than the {Array.MaxLength / (1024 * 1024 * 1024.0):0.#} GB that can be held in memory.", null);

    /// <summary>Reads at most <paramref name="cap"/> bytes of a body and reports whether more was
    /// there. When a small tail (&lt;= 64 KiB) remains on a finite non-SSE response, performs a
    /// short best-effort drain so the pooled HTTP/1.1/mTLS connection can be reused; larger or
    /// streaming tails are abandoned so huge/open streams are never buffered or stalled.</summary>
    private static async Task<(byte[] Bytes, bool Truncated)> ReadCappedAsync(
        HttpContent content, long cap, TimeSpan remainingBudget, CancellationToken ct)
    {
        const int MaxKeepAliveDrainBytes = 64 * 1024;
        const int TailDrainTimeoutMs = 250;

        CancellationTokenSource? timeoutCts = null;
        CancellationToken effectiveCt = ct;
        var started = Stopwatch.GetTimestamp();
        if (remainingBudget != Timeout.InfiniteTimeSpan)
        {
            if (remainingBudget <= TimeSpan.Zero)
                throw new TaskCanceledException("The request timed out.");
            timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(remainingBudget);
            effectiveCt = timeoutCts.Token;
        }

        var chunk = System.Buffers.ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            await using var stream = await content.ReadAsStreamAsync(effectiveCt).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            while (buffer.Length <= cap)
            {
                int toRead = (int)Math.Min(chunk.Length, cap + 1 - buffer.Length);
                int read = await stream.ReadAsync(chunk.AsMemory(0, toRead), effectiveCt).ConfigureAwait(false);
                if (read == 0) return (buffer.ToArray(), false);
                buffer.Write(chunk, 0, read);
            }

            // Capture the capped preview before the optional keep-alive tail drain.
            var preview = buffer.GetBuffer().AsSpan(0, (int)cap).ToArray();

            bool skipTailDrain =
                (content.Headers.ContentLength is long cl && cl - (cap + 1) > MaxKeepAliveDrainBytes) ||
                string.Equals(content.Headers.ContentType?.MediaType, "text/event-stream", StringComparison.OrdinalIgnoreCase);

            if (!skipTailDrain && !ct.IsCancellationRequested)
            {
                TimeSpan tailBudget = TimeSpan.FromMilliseconds(TailDrainTimeoutMs);
                if (remainingBudget != Timeout.InfiniteTimeSpan)
                {
                    var left = remainingBudget - Stopwatch.GetElapsedTime(started);
                    if (left <= TimeSpan.Zero) tailBudget = TimeSpan.Zero;
                    else if (left < tailBudget) tailBudget = left;
                }

                if (tailBudget > TimeSpan.Zero)
                {
                    using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    drainCts.CancelAfter(tailBudget);
                    try
                    {
                        int drained = 0;
                        while (drained < MaxKeepAliveDrainBytes)
                        {
                            int toRead = Math.Min(chunk.Length, MaxKeepAliveDrainBytes - drained);
                            int read = await stream.ReadAsync(chunk.AsMemory(0, toRead), drainCts.Token).ConfigureAwait(false);
                            if (read == 0) break;
                            drained += read;
                        }
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        // Best-effort tail drain timed out (e.g. trickling/open stream): abandon keep-alive and return preview.
                    }
                    catch (IOException)
                    {
                        // Best-effort tail drain reset: abandon keep-alive and return already-captured preview.
                    }
                }
            }

            return (preview, true);
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new TaskCanceledException("The request timed out.", ex);
        }
        catch (IOException ex)
        {
            throw new HttpRequestException(HttpRequestError.ResponseEnded, "Error while reading response body.", ex);
        }
        finally
        {
            timeoutCts?.Dispose();
            System.Buffers.ArrayPool<byte>.Shared.Return(chunk);
        }
    }

    private static string OriginKey(Uri uri) => uri.IdnHost.Trim('[', ']').ToLowerInvariant() + ":" + uri.Port;

    private static bool IsTokenChar(char c) =>
        c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' ||
        "!#$%&'*+-.^_`|~".IndexOf(c) >= 0;

    /// <summary>Scheme, host and port: what "the same origin" means for a credential.</summary>
    internal static string OriginKeyOf(Uri uri) => uri.Scheme.ToLowerInvariant() + "://" + OriginKey(uri);

    /// <summary>The message for one hop. A chain rebuilds it from the original <see cref="ApiRequest"/>
    /// every time rather than resending the previous message: an HttpContent can only be consumed
    /// once, and rebuilding is what re-reads a multipart file part from disk on a 307/308 replay.</summary>
    private static HttpRequestMessage BuildMessage(
        ApiRequest request, TransportOptions transport, string url, HttpMethod method,
        IEnumerable<KeyValuePair<string, string>> headers, bool sendBody)
    {
        var message = new HttpRequestMessage(method, url);
        // Pinning is exact: a server that cannot speak the chosen version must fail loudly
        // rather than quietly downgrade, which would defeat the point of asking.
        if (transport.Version is HttpVersionMode.Http11)
        {
            message.Version = HttpVersion.Version11;
            message.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        }
        else if (transport.Version is HttpVersionMode.Http2)
        {
            message.Version = HttpVersion.Version20;
            message.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        }
        else if (transport.Version is HttpVersionMode.Http3)
        {
            message.Version = HttpVersion.Version30;
            message.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        }

        var bodyHeaders = ContentHeaders.AddRequestHeaders(message, headers);

        // A redirect that drops the body drops the entity entirely — no content, and so no
        // Content-Type describing one.
        if (!sendBody) return SentOnce(message);

        if (request.Parts is { Count: > 0 } parts)
        {
            // The plain multipart class, told its subtype: the form-data one rewrites names it cannot
            // write in ASCII as mail headers do, and a form parser takes those for the name itself.
            var form = new MultipartContent("form-data") { HeaderEncodingSelector = static (_, _) => Encoding.UTF8 };
            try
            {
                foreach (var part in parts)
                {
                    if (part.FilePath is { Length: > 0 })
                    {
                        var fileStream = new FileStream(part.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read,
                            PooledPipeRelay.DefaultBufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
                        StreamContent? fileContent = null;
                        bool ownedByForm = false;
                        try
                        {
                            fileContent = new StreamContent(fileStream, PooledPipeRelay.DefaultBufferSize);
                            if (part.ContentType is { Length: > 0 })
                                fileContent.Headers.ContentType = MediaTypeHeaderValue.Parse(part.ContentType);
                            form.Add(FormPart(fileContent, part.Name,
                                part.FileName is "" ? null : part.FileName ?? Path.GetFileName(part.FilePath)));
                            ownedByForm = true;
                        }
                        finally
                        {
                            if (!ownedByForm)
                            {
                                fileContent?.Dispose();
                                fileStream.Dispose();
                            }
                        }
                    }
                    else
                    {
                        var text = new StringContent(part.Value ?? "", Encoding.UTF8);
                        if (part.ContentType is { Length: > 0 }) text.Headers.ContentType = MediaTypeHeaderValue.Parse(part.ContentType);
                        form.Add(FormPart(text, part.Name, part.FileName is { Length: > 0 } ? part.FileName : null));
                    }
                }
                message.Content = form;   // boundary + Content-Type are set by MultipartContent
            }
            catch
            {
                form.Dispose();
                throw;
            }
        }
        else if (request.RequestBodyFilePath is { Length: > 0 } bodyFile)
        {
            var fileStream = new FileStream(bodyFile, FileMode.Open, FileAccess.Read, FileShare.Read,
                PooledPipeRelay.DefaultBufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var streamContent = new StreamContent(fileStream, PooledPipeRelay.DefaultBufferSize);
            try
            {
                streamContent.Headers.ContentType = request.ContentType is ""
                    ? null : MediaTypeHeaderValue.Parse(request.ContentType ?? "application/octet-stream");
                message.Content = streamContent;
            }
            catch
            {
                streamContent.Dispose();
                throw;
            }
        }
        else if (request.BodyBytes is not null)
        {
            message.Content = new ByteArrayContent(request.BodyBytes);
            message.Content.Headers.ContentType = request.ContentType is ""
                ? null : MediaTypeHeaderValue.Parse(request.ContentType ?? "application/octet-stream");
        }
        else if (request.Body is not null)
        {
            message.Content = new StringContent(request.Body, Encoding.UTF8);
            if (request.ContentType is not null)
                message.Content.Headers.ContentType = request.ContentType is "" ? null : MediaTypeHeaderValue.Parse(request.ContentType);
        }

        // Without a body there is still something to say about one when the user typed it: the stack
        // sends these headers only with a content, so it gets an empty one.
        if (message.Content is null && ContentHeaders.NeedContent(bodyHeaders)) message.Content = new ByteArrayContent([]);

        // A typed Content-Type header names the body's type when nothing else did; a multipart
        // body's own type (it carries the boundary) is never replaced.
        ContentHeaders.ApplyTo(message.Content, bodyHeaders,
            keepContentType: !string.IsNullOrEmpty(request.ContentType) || request.Parts is { Count: > 0 });
        return SentOnce(message);
    }

    /// <summary>The HTTP stack sends a request again by itself, up to three times, when the connection
    /// ends before an answer and the request has no content. For a method that may change something
    /// that is not its decision, so such a request has an empty body.</summary>
    internal static HttpRequestMessage SentOnce(HttpRequestMessage message)
    {
        if (message.Content is null && message.Method.Method.ToUpperInvariant() is not ("GET" or "HEAD" or "OPTIONS" or "TRACE" or "CONNECT"))
            message.Content = new ByteArrayContent([]);
        return message;
    }

    /// <summary>Takes out what is only for the origin it was typed for when a redirect leads to another
    /// one: Host, and every header that carries a credential. A server that moves the caller from its
    /// http to its https address is still that server, so a key header such as X-Api-Key goes along;
    /// Authorization and Cookie do not, as in curl.</summary>
    internal static void LeaveCredentials(List<KeyValuePair<string, string>> headers, Uri from, Uri to)
    {
        bool upgraded = from.Scheme == Uri.UriSchemeHttp && to.Scheme == Uri.UriSchemeHttps &&
            from.IsDefaultPort && to.IsDefaultPort && from.IdnHost.Equals(to.IdnHost, StringComparison.OrdinalIgnoreCase);
        headers.RemoveAll(h =>
            h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
            h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ||
            h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
            h.Key.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
            (!upgraded && SecretHeaders.IsSecret(h.Key)));
    }

    /// <summary>Where a response redirects to, resolved against the URL that produced it, or null
    /// when it is not a redirect worth following. A 3xx without a Location is a final answer —
    /// there is nowhere to go.</summary>
    private static Uri? RedirectTarget(HttpResponseMessage response, string currentUrl)
    {
        if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308)) return null;
        if (!response.Headers.TryGetValues("Location", out var values)) return null;
        string? location = values.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(location)) return null;
        // Relative Locations are legal and common, so the current URL is the base.
        return Uri.TryCreate(new Uri(currentUrl), location, out var target) ? target : null;
    }

    /// <summary>Null when these options can be used for this URL; otherwise the reason they cannot.
    /// Callers that own a user interface (the CLI) turn a non-null result into a usage error before
    /// sending; SendAsync itself refuses the request rather than silently ignoring a setting.</summary>
    /// <summary>Whether QUIC can be used in this process (msquic loaded). Asked only on the
    /// platforms System.Net.Quic exists on.</summary>
    private static bool QuicAvailable() =>
        (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) &&
        System.Net.Quic.QuicConnection.IsSupported;

    /// <summary>Why a --http3 request cannot be sent here, or null when it can. A single-file
    /// Windows build loads msquic.dll from exactly one place, beside the exe, and the .NET runtime
    /// leaves it out of a single-file publish: the release ships it as a file of its own.</summary>
    internal static string? CheckHttp3Available() =>
        Http3Unavailable(QuicAvailable(), OperatingSystem.IsWindows(),
            singleFile: !File.Exists(Path.Combine(AppContext.BaseDirectory, "ApiTester.Core.dll")),
            AppContext.BaseDirectory, File.Exists);

    internal static string? Http3Unavailable(bool quicAvailable, bool isWindows, bool singleFile,
                                             string baseDirectory, Func<string, bool> fileExists)
    {
        if (quicAvailable) return null;
        if (isWindows && singleFile && !fileExists(Path.Combine(baseDirectory, "msquic.dll")))
            return $"--http3 needs msquic.dll beside this program, in {baseDirectory.TrimEnd('\\', '/')}. " +
                   "It is part of every release (certapi update and Scoop install it); download it from " +
                   "the release into that folder, or drop the pin.";
        return isWindows
            ? "--http3 is not available here: QUIC (msquic) could not be loaded. It needs Windows 11 or Windows Server 2022 or later."
            : "--http3 is not available here: QUIC needs libmsquic, which is not installed.";
    }

    public static string? ValidateTransport(TransportOptions transport, string url)
    {
        if (transport.MaxRedirects < 1)
            return "--max-redirs must be at least 1 (use --no-redirect to stop following redirects).";

        if (transport.Proxy is ProxyMode.Explicit &&
            (string.IsNullOrWhiteSpace(transport.ProxyUrl) ||
             !Uri.TryCreate(transport.ProxyUrl, UriKind.Absolute, out var proxyUri) ||
             // The four schemes the handler itself speaks: HTTP CONNECT proxies and SOCKS.
             // socks5 is what `ssh -D` provides, which is how an API behind a jump host is
             // reached; the handler resolves the hostname locally for socks4/5 and remotely
             // for socks4a/5 per its own rules.
             proxyUri.Scheme is not ("http" or "https" or "socks5" or "socks4" or "socks4a")))
            return $"--proxy must be an absolute http(s) or socks4/socks4a/socks5 URL, got '{MarkdownSecrets.RedactProxy(transport.ProxyUrl ?? "")}'.";

        foreach (var pin in transport.Resolve)
        {
            if (string.IsNullOrWhiteSpace(pin.Host) ||
                pin.Port is < 1 or > 65535 ||
                !IPAddress.TryParse(pin.Address, out _))
                return $"--resolve expects host:port:ip, got '{pin.Host}:{pin.Port}:{pin.Address}'.";
        }

        // There is no ConnectCallback on the proxied path, so a pinned address could only be
        // dropped on the floor — say so instead.
        if (transport.Version is HttpVersionMode.Http3 && ProxyWillBeUsed(url, transport))
            return "--http3 cannot go through a proxy: HTTP/3 is QUIC over UDP, and the proxy " +
                   "protocols here (HTTP CONNECT, SOCKS) are TCP. Use --no-proxy, or drop the pin.";

        if (transport.Version is HttpVersionMode.Http3 && transport.Resolve.Count > 0)
            return "--resolve cannot be used with --http3: QUIC connects inside the handler, so " +
                   "there is no dial this product could re-point.";

        if (transport.Version is HttpVersionMode.Http3 &&
            Http3Unavailable(QuicAvailable(), OperatingSystem.IsWindows(),
                             singleFile: !File.Exists(Path.Combine(AppContext.BaseDirectory, "ApiTester.Core.dll")),
                             AppContext.BaseDirectory, File.Exists) is { } noQuic)
            return noQuic;

        // The proxy path's TLS is negotiated by the HTTP stack from the URL, which has no setting for
        // another server name; refusing beats sending the URL's name while the user believes otherwise.
        if (transport.Sni is not null && url.StartsWith("https:", StringComparison.OrdinalIgnoreCase) && ProxyWillBeUsed(url, transport))
            return $"--sni cannot be used through a proxy ({ProxyUriFor(url, transport) ?? "one applies to this URL"}): the " +
                   "tunnel's TLS is negotiated from the URL's host. Use --no-proxy to send it direct.";

        foreach (var rule in transport.ConnectTo)
            if (rule.ToHost.Length == 0 && rule.ToPort is null)
                return $"--connect-to '{rule}' names nowhere to connect to.";
        if (transport.LocalAddress is { } local && !IPAddress.TryParse(local, out _))
            return $"--interface expects a local IP address or an adapter name, got '{local}'.";
        if (transport.NamedPipe is not null && transport.UnixSocket is not null)
            return "--named-pipe and --unix-socket both say where to connect: give one.";
        if ((transport.NamedPipe is not null || transport.UnixSocket is not null) &&
            (transport.ConnectTo.Count > 0 || transport.Resolve.Count > 0 || transport.LocalAddress is not null))
            return "--named-pipe and --unix-socket replace the network connection, so --connect-to, --resolve and --interface have nothing to change.";
        foreach (var pin in transport.PinnedPublicKeys)
            if (!IsBase64Sha256(pin))
                return $"--pinnedpubkey expects sha256//<base64 SHA-256 of the public key>, got '{pin}'.";
        if (transport.Version is HttpVersionMode.Http3 &&
            (transport.CustomDial || transport.ProxyHeaders.Count > 0))
            return "--http3 connects inside the HTTP stack, so --connect-to, --interface, --named-pipe, --unix-socket and --proxy-header cannot apply to it.";
        if (transport.ProxyHeaders.Count > 0 &&
            (transport.Proxy != ProxyMode.Explicit || !Uri.TryCreate(transport.ProxyUrl, UriKind.Absolute, out var headerProxy) || headerProxy.Scheme != Uri.UriSchemeHttp))
            return "--proxy-header needs an explicit http:// proxy (--proxy http://host:port): the headers are for that proxy alone.";
        if (transport.CustomDial && ProxyWillBeUsed(url, transport))
            return $"--connect-to and --interface choose the connection, which a proxy ({ProxyUriFor(url, transport) ?? "one applies to this URL"}) makes for you. Use --no-proxy to send it direct.";

        if (transport.Resolve.Count > 0 && ProxyWillBeUsed(url, transport))
            return $"--resolve cannot be used together with a proxy (the connection is tunnelled " +
                   $"through {ProxyUriFor(url, transport) ?? "a proxy"}, so the address cannot be " +
                   $"pinned). Use --no-proxy to bypass it.";

        // A bypass list narrows a proxy that is actually in play; with the proxy off entirely there
        // is nothing left for it to narrow, so the combination is a usage error rather than a
        // silently ignored flag. The command line reports this exact sentence too, off the same
        // shared constant, so the two can never drift apart.
        if (transport.Proxy is ProxyMode.None && transport.NoProxy.Count > 0)
            return ProxyBypass.NoProxyWithProxyOffMessage;

        // --revocation-strict with checking off has no unknown status to make fatal in the first
        // place, so the combination is a usage error rather than a silently ignored flag — the same
        // shape as the NoProxy check just above. Shares its message constant with the command line
        // (see RevocationCheck.StrictWithoutCheckingMessage's own remarks) so the two can never drift.
        if (transport.RevocationStrict && transport.Revocation is RevocationMode.None)
            return RevocationCheck.StrictWithoutCheckingMessage;

        return null;
    }

    /// <summary>Where this request will actually go, and why: whether it is tunnelled through a
    /// proxy, sent direct because no proxy applies, or sent direct because a bypass rule overrode a
    /// proxy that otherwise would have applied — and, in that last case, which rule. The disposition
    /// decides whether the ConnectCallback path (and with it the TLS diagnostics and --resolve) is
    /// available, and <see cref="BuildConnection"/>-style callers report it verbatim.</summary>
    public static (ProxyDisposition Disposition, string? BypassRule) DecideProxy(string url, TransportOptions transport)
    {
        try
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return (ProxyDisposition.Direct, null);
            if (uri.Scheme is not ("http" or "https")) return (ProxyDisposition.Direct, null);
            if (transport.Proxy is ProxyMode.None) return (ProxyDisposition.Direct, null);
            if (transport.NamedPipe is not null || transport.UnixSocket is not null) return (ProxyDisposition.Direct, null);

            bool wouldProxy;
            if (transport.PacUrl is { } pac)
            {
                wouldProxy = new ProxyConfiguration.PacWebProxy(pac).GetProxy(uri) is not null;
            }
            else if (transport.Proxy is ProxyMode.Explicit)
            {
                wouldProxy = !string.IsNullOrWhiteSpace(transport.ProxyUrl) &&
                             !new WebProxy(transport.ProxyUrl).IsBypassed(uri);
            }
            else
            {
                var proxy = HttpClient.DefaultProxy;
                wouldProxy = proxy is not null && !proxy.IsBypassed(uri) && proxy.GetProxy(uri) is not null;
            }
            if (!wouldProxy) return (ProxyDisposition.Direct, null);

            // Consulted only after establishing that a proxy would otherwise have been used:
            // BypassedByRule is a claim that a rule changed the outcome, and on a machine with no
            // proxy configured at all a matching rule changed nothing — the honest answer there is
            // Direct, not a bypass that was never in play.
            if (ProxyBypass.Match(transport.NoProxy, uri) is { } rule)
                return (ProxyDisposition.BypassedByRule, rule.Text);

            return (ProxyDisposition.Proxied, null);
        }
        catch { return (ProxyDisposition.Direct, null); }
    }

    // Per send, not cached for the process: a gateway runs for days, and a script edited in that
    // time must be read again.
    private static ProxyConfiguration.PacWebProxy PacProxyFor(string pac) => new(pac);

    /// <summary>Whether this request will actually be tunnelled through a proxy. The answer decides
    /// whether the ConnectCallback path (and with it the TLS diagnostics and --resolve) is available.</summary>
    public static bool ProxyWillBeUsed(string url, TransportOptions transport) =>
        DecideProxy(url, transport).Disposition == ProxyDisposition.Proxied;

    /// <summary>The proxy that was used, for the diagnostics panel. Only meaningful once
    /// <see cref="ProxyWillBeUsed"/> has said yes.</summary>
    private static string? ProxyUriFor(string url, TransportOptions transport)
    {
        try
        {
            // Never with credentials: this string ends up in diagnostics and logs.
            if (transport.Proxy is ProxyMode.Explicit)
                return transport.ProxyUrl is null ? null : MarkdownSecrets.RedactUrl(transport.ProxyUrl);
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return null;
            return HttpClient.DefaultProxy?.GetProxy(uri)?.ToString();
        }
        catch { return null; }
    }

    /// <summary>The exception chain, outermost first. For a refused client certificate the useful
    /// facts — the AuthenticationException and the SChannel status code — are several links down,
    /// and the outer message says nothing about them. Capped so a cyclic chain cannot run away.</summary>
    private static IReadOnlyList<ErrorDetail> Flatten(Exception exception)
    {
        var details = new List<ErrorDetail>();
        for (Exception? ex = exception; ex is not null && details.Count < 8; ex = ex.InnerException)
        {
            int? native = ex switch
            {
                SocketException se => se.ErrorCode,
                System.ComponentModel.Win32Exception w => w.NativeErrorCode,
                _ => null
            };
            details.Add(new ErrorDetail(ex.GetType().Name, ex.Message, native));
        }
        return details;
    }

    private static SocketError? FirstSocketError(Exception exception)
    {
        for (Exception? ex = exception; ex is not null; ex = ex.InnerException)
            if (ex is SocketException se) return se.SocketErrorCode;
        return null;
    }

    private static bool HasInner<T>(Exception exception) where T : Exception
    {
        for (Exception? ex = exception; ex is not null; ex = ex.InnerException)
            if (ex is T) return true;
        return false;
    }

    /// <summary>The first exception in the chain implementing <typeparamref name="T"/>, or null.
    /// Mirrors <see cref="HasInner{T}"/> but hands back the instance itself — used to read
    /// <see cref="IServerCertificateRefusal.RevocationStatus"/> off whichever server-certificate
    /// refusal, if any, is in this chain.</summary>
    private static T? FirstInner<T>(Exception exception) where T : class
    {
        for (Exception? ex = exception; ex is not null; ex = ex.InnerException)
            if (ex is T match) return match;
        return null;
    }

    private static string? FormatProtocol(SslProtocols p) => p switch
    {
        SslProtocols.Tls13 => "TLS 1.3",
        SslProtocols.Tls12 => "TLS 1.2",
        SslProtocols.None => null,
        _ => p.ToString()
    };

    /// <summary>The negotiated cipher suite, or null when the platform cannot report one ("default"
    /// means unavailable, not a real negotiated value) — its own helper so the direct-connection
    /// handshake applies exactly the same rule the per-call closure used to.</summary>
    private static string? CipherSuiteOf(SslStream ssl)
    {
        TlsCipherSuite cipher = default;
        try { cipher = ssl.NegotiatedCipherSuite; } catch { /* not available on all platforms */ }
        return cipher == default ? null : cipher.ToString();
    }
}

/// <summary>Windows credentials that answer only the origin the request was sent to. The origin
/// is set per send (an async-local, so concurrent sends sharing one handler each see their own);
/// a hop to any other scheme, host or port gets no credential at all.</summary>
internal sealed class OriginBoundCredentials(ICredentials inner, bool digest = false) : ICredentials
{
    public static readonly AsyncLocal<string?> Origin = new();

    /// <summary>Digest credentials answer Digest alone; Windows credentials answer Negotiate/NTLM
    /// alone. Neither is ever given to a Basic challenge, which would send the password as it is.</summary>
    public NetworkCredential? GetCredential(Uri uri, string authType) =>
        (digest ? authType.Equals("Digest", StringComparison.OrdinalIgnoreCase) : IntegratedOnlyCredentials.IsIntegrated(authType)) &&
        Origin.Value is { } origin && string.Equals(origin, ApiClient.OriginKeyOf(uri), StringComparison.OrdinalIgnoreCase)
            ? inner.GetCredential(uri, authType)
            : null;
}

/// <summary>Windows credentials that answer only Windows integrated authentication. A Basic (or
/// Digest) challenge would otherwise be answered with the domain password — base64 in the clear on
/// http — by whichever server asked for it.</summary>
internal sealed class IntegratedOnlyCredentials(ICredentials inner) : ICredentials
{
    private static readonly HashSet<string> IntegratedSchemes = new(StringComparer.OrdinalIgnoreCase) { "Negotiate", "NTLM", "Kerberos" };

    public static bool IsIntegrated(string authType) => IntegratedSchemes.Contains(authType);

    public NetworkCredential? GetCredential(Uri uri, string authType) =>
        IsIntegrated(authType) ? inner.GetCredential(uri, authType) : null;
}
