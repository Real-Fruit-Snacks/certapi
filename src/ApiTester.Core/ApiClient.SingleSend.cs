using System.Diagnostics;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

public sealed partial class ApiClient
{
    /// <summary>One attempt at a request, from the choice of the connection to the end of its redirect
    /// chain. What goes wrong on the way is turned into an answer in ApiClient.Failures.cs.</summary>
    private sealed partial class SingleSend(
        ApiClient client,
        ApiRequest request,
        X509Certificate2? clientCertificate,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trustServerCertificate,
        System.Net.CookieContainer? cookies,
        WireLog? wireLog,
        bool canRetryMore,
        CancellationToken cancellationToken)
    {
        // The route, decided before anything is opened.
        private ProxyDisposition disposition;
        private string? bypassRule;
        private bool viaProxy;
        private SendTransport sendTransport = null!;

        // Declared outside the try so a failure part-way along a chain still reports the hops that
        // had already been taken — that is where the client certificate went.
        private readonly List<RedirectHop> hops = [];
        // Every origin this send visited, in hop order, so BuildConnection can find the handshake
        // that established the connection actually used even when the very last hop opened none of
        // its own (an https -> http downgrade, say).
        private readonly List<string> visitedOrigins = [];
        // A caller who supplies no jar gets a private one for this send only — precisely what the
        // handler's own fresh default cookie container gave every call before this, including
        // carrying a cookie across the hops of one redirect chain but never into a later SendAsync.
        private readonly System.Net.CookieContainer jar = cookies ?? CookieJarFile.NewContainer();

        private Stopwatch stopwatch = null!;
        // The response being read: its status and headers stay readable after it is disposed.
        private HttpResponseMessage? answered;
        private List<KeyValuePair<string, string>> answeredHeaders = [];
        private TimeSpan headersIn;

        // What the next hop asks for; a redirect changes it.
        private Uri? credentialOrigin;
        private string currentUrl = request.Url;
        private HttpMethod currentMethod = request.Method;
        private readonly List<KeyValuePair<string, string>> sentHeaders = request.Headers.ToList();
        private bool sendBody = true;

        private TimeSpan? BodyElapsed() => answered is null ? null : stopwatch.Elapsed - headersIn;

        public async Task<ApiResponse> RunAsync()
        {
            if (PacProblem() is { } problem) return problem;

            if (request.Url.StartsWith("https:", StringComparison.OrdinalIgnoreCase)) WarmUp.Certificates(clientCertificate);
            WarmUp.Sockets();
            (disposition, bypassRule) = DecideProxy(request.Url, transport);
            viaProxy = disposition == ProxyDisposition.Proxied;
            sendTransport = OpenTransport();

            // Disposed in this order at method exit: http first (harmless either way — the send it
            // wraps has already finished), then the lease this send holds on a cached handler (a no-op
            // for the proxied path, whose private handler http already owns via disposeHandler above).
            using var handlerLease = sendTransport;
            using var http = new HttpClient(sendTransport.Handler, sendTransport.DisposeHandler) { Timeout = request.Timeout };
            stopwatch = Stopwatch.StartNew();
            try
            {
                // Set here and not in a method of its own: what an async method sets ends with it.
                OriginBoundCredentials.Origin.Value = Uri.TryCreate(request.Url, UriKind.Absolute, out credentialOrigin)
                    ? OriginKeyOf(credentialOrigin) : null;
                while (true)
                    if (await SendHopAsync(http) is { } response) return response;
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested) { return TimedOut(ex); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return Cancelled(); }
            catch (HttpRequestException ex) { return NotDelivered(ex); }
            // A folder, or a file that belongs to somebody else, is an UnauthorizedAccessException.
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return UnreadableFile(ex); }
            // Corrupt gzip and deflate data is an InvalidDataException, corrupt Brotli an
            // InvalidOperationException. The server did answer, so its status is kept.
            catch (Exception ex) when (answered is not null && ex is InvalidDataException or InvalidOperationException) { return NotUnpacked(ex, answered!); }
            catch (Exception ex) when (ex is UriFormatException or FormatException or InvalidOperationException
                                           or NotSupportedException or ArgumentException)
            { return InvalidRequest(ex); }
        }

        // A PAC script that cannot be fetched or run must fail the send, not quietly become DIRECT:
        // DecideProxy below swallows the error, and so does the handler when its proxy throws. The
        // script is evaluated once more for that.
        private ApiResponse? PacProblem()
        {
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
            return null;
        }

        // Decided once, up front, from the initial URL. The handler this send ends up using also
        // carries the bypass list in its own IWebProxy (see ProxyConfiguration.Apply), so a redirect
        // hop that lands on a differently-dispositioned host is still routed correctly on the wire —
        // this decision only chooses which of the two send paths below runs and what gets reported.
        private SendTransport OpenTransport()
        {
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
            if (handlerDrivesTls) return HandlerDriven();
            return wireLog is not null ? Tapped(wireLog) : Pooled();
        }

        private SendTransport HandlerDriven()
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
            var entry = typedHost ? Create() : client._handlerCache.Rent(key, Create);
            return new SendTransport(
                typedHost ? new TypedHostHandler(entry.Handler) : entry.Handler,
                disposeHandler: false,
                // The callback knows the host it validated, not the port, so the record is per host.
                lookupHandshake: origin => entry.Lookup(HostOfOriginKey(origin)) ?? entry.Lookup(AnyHost),
                release: typedHost ? entry.Dispose : () => client._handlerCache.Return(entry))
            {
                LookupRefusal = origin => entry.LookupRefusal(HostOfOriginKey(origin)) ?? entry.LookupRefusal(AnyHost),
                Entry = entry,
                CertificateKey = HostOfOriginKey
            };
        }

        private SendTransport Tapped(WireLog wireLog)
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
            return new SendTransport(
                entry.Handler, disposeHandler: false, lookupHandshake: entry.Lookup, release: entry.Dispose) { Entry = entry };
        }

        private SendTransport Pooled()
        {
            var key = HandlerKey.For(clientCertificate, transport, trustServerCertificate, request.WindowsAuth);
            var entry = client._handlerCache.Rent(key, () =>
                CreateDirectHandlerEntry(clientCertificate, transport, trustServerCertificate, request.WindowsAuth));
            return new SendTransport(
                entry.Handler,
                disposeHandler: false,
                lookupHandshake: entry.Lookup,
                release: () => client._handlerCache.Return(entry)) { Entry = entry };
        }

        /// <summary>One hop: the message, its answer, and what the answer asks for next. Null when that is
        /// a redirect to follow.</summary>
        private async Task<ApiResponse?> SendHopAsync(HttpClient http)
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

            if (await SignAsync(message, hopUri) is { } notSigned) return notSigned;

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

            TakeCookies(response, hopUri);
            if (transport.FollowRedirects && RedirectTarget(response, currentUrl) is { } target)
                return Follow(response, target, hopUri, hopStarted, drainedBytes > 0 ? null : body);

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
                (var failed, streamedBytes, truncated) = await StreamAsync(response, sink, remainingBudget);
                if (failed is not null) return failed;
                bytes = Array.Empty<byte>();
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

        // Signed last, over exactly what goes out — and only for the origin the caller
        // named: a hop elsewhere gets no signature made with their key.
        private async Task<ApiResponse?> SignAsync(HttpRequestMessage message, Uri hopUri)
        {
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
            return null;
        }

        // Applied before the redirect decision below, so the next hop carries what this one
        // just set.
        private void TakeCookies(HttpResponseMessage response, Uri hopUri)
        {
            if (!response.Headers.TryGetValues("Set-Cookie", out var setCookieValues)) return;
            foreach (var value in setCookieValues)
            {
                // A malformed cookie is ignored, exactly as the handler's own cookie layer does.
                try { CookieJarFile.Take(jar, hopUri, value); }
                catch (System.Net.CookieException) { /* ignored, as the handler's layer does */ }
            }
        }

        /// <summary>Records the redirect and turns the next hop to where it points. An answer when the
        /// chain is too long.</summary>
        private ApiResponse? Follow(HttpResponseMessage response, Uri target, Uri hopUri, TimeSpan hopStarted, byte[]? body)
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
                Body = body,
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
            return null;
        }

        /// <summary>The body into the caller's stream: how much of it arrived and whether a limit cut it
        /// off, or the answer that says why it stopped.</summary>
        private async Task<(ApiResponse? Failed, long Streamed, bool Truncated)> StreamAsync(HttpResponseMessage response, Stream sink, TimeSpan remainingBudget)
        {
            bool truncated = false;
            long streamedBytes = 0;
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
                stopwatch.Stop();
                return (null, streamedBytes, truncated);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                stopwatch.Stop();
                return (new ApiResponse
                {
                    Elapsed = stopwatch.Elapsed,
                    BodyElapsed = BodyElapsed(),
                    Error = new ApiError(ApiErrorKind.Timeout, "The request timed out while streaming the response body.", Flatten(ex)),
                    Redirects = hops,
                    Connection = BuildConnection(),
                    SuppressRetry = sinkStarted
                }, 0, false);
            }
            catch (IOException ex)
            {
                stopwatch.Stop();
                if (trackedSink.WriteFailed)
                {
                    return (new ApiResponse
                    {
                        Elapsed = stopwatch.Elapsed,
                        BodyElapsed = BodyElapsed(),
                        Error = new ApiError(ApiErrorKind.Unknown, "Could not write response stream: " + ex.Message, Flatten(ex)),
                        Redirects = hops,
                        Connection = BuildConnection(),
                        SuppressRetry = true
                    }, 0, false);
                }
                var socketError = FirstInner<SocketException>(ex)?.SocketErrorCode;
                var errKind = socketError == SocketError.ConnectionReset ? ApiErrorKind.ConnectionReset : ApiErrorKind.Network;
                return (new ApiResponse
                {
                    Elapsed = stopwatch.Elapsed,
                    BodyElapsed = BodyElapsed(),
                    Error = new ApiError(errKind, ex.Message, Flatten(ex), socketError),
                    Redirects = hops,
                    Connection = BuildConnection(),
                    SuppressRetry = sinkStarted
                }, 0, false);
            }
            finally
            {
                timeoutCts?.Dispose();
            }
        }
    }
}
