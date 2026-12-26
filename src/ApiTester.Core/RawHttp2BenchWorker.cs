using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>Zero-dependency multiplexed HTTP/2 (<c>h2</c> ALPN over TLS or prior-knowledge <c>h2c</c>)
/// bench worker used by <c>certapi bench --raw-engine --http2 --streams &lt;n&gt;</c>. Reuses
/// <see cref="Http2GatewayServer.HpackEncoder"/> and <see cref="Http2GatewayServer.HpackDecoder"/>,
/// encapsulates per-connection state so GOAWAY rollover never clobbers in-flight or replacement
/// streams, and implements RFC 9113 §6.9 bidirectional connection &amp; stream flow control.</summary>
internal sealed class RawHttp2BenchWorker : IDisposable
{
    private static readonly byte[] ClientPreface =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();

    private const int InitialConnWindow = 1024 * 1024;   // 1 MiB inbound connection window
    private const int InitialStreamWindow = 256 * 1024;  // 256 KiB inbound stream window
    private const int DefaultPeerWindow = 65_535;        // RFC 9113 §6.9.2 default peer send window
    private const int DefaultMaxFrameSize = 16_384;
    private const int MaxInboundHeaderBlockBytes = 256 * 1024;

    private readonly ApiRequest _request;
    private readonly Uri _uri;
    private readonly X509Certificate2? _cert;
    private readonly TransportOptions _transport;
    private readonly Func<X509Certificate2?, bool>? _trust;
    private readonly byte[] _encodedHeaders;
    private readonly byte[] _bodyBytes;
    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private readonly ConcurrentBag<H2Connection> _retired = new();
    private readonly ConcurrentBag<PooledRequestCts> _ctsPool = new();
    private int _ctsPoolCount;

    private volatile H2Connection? _current;
    private int _disposed;

    private sealed class PooledRequestCts : IDisposable
    {
        public CancellationTokenSource Cts { get; } = new();
        public CancellationToken OuterCt { get; }
        public CancellationTokenRegistration Reg { get; }

        public PooledRequestCts(CancellationToken outerCt)
        {
            OuterCt = outerCt;
            Reg = outerCt.CanBeCanceled
                ? outerCt.UnsafeRegister(static s => ((CancellationTokenSource)s!).Cancel(), Cts)
                : default;
        }

        public void Dispose()
        {
            Reg.Dispose();
            Cts.Dispose();
        }
    }

    private (PooledRequestCts? Entry, CancellationToken Token) RentRequestCts(CancellationToken outerCt)
    {
        if (_request.Timeout <= TimeSpan.Zero || _request.Timeout == Timeout.InfiniteTimeSpan)
            return (null, outerCt);

        while (_ctsPool.TryTake(out var pooled))
        {
            Interlocked.Decrement(ref _ctsPoolCount);
            if (pooled.OuterCt.Equals(outerCt) && pooled.Cts.TryReset())
            {
                pooled.Cts.CancelAfter(_request.Timeout);
                return (pooled, pooled.Cts.Token);
            }
            pooled.Dispose();
        }

        var fresh = new PooledRequestCts(outerCt);
        fresh.Cts.CancelAfter(_request.Timeout);
        return (fresh, fresh.Cts.Token);
    }

    private void ReturnRequestCts(PooledRequestCts? entry)
    {
        if (entry is null) return;
        try { entry.Cts.CancelAfter(Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { entry.Dispose(); return; }

        if (Volatile.Read(ref _disposed) == 0 && entry.Cts.TryReset())
        {
            if (Interlocked.Increment(ref _ctsPoolCount) <= 256)
            {
                _ctsPool.Add(entry);
                Interlocked.MemoryBarrier();
                if (Volatile.Read(ref _disposed) != 0)
                    DrainCtsPool();
                return;
            }
            Interlocked.Decrement(ref _ctsPoolCount);
        }
        entry.Dispose();
    }

    private void DrainCtsPool()
    {
        while (_ctsPool.TryTake(out var pooled))
        {
            Interlocked.Decrement(ref _ctsPoolCount);
            pooled.Dispose();
        }
    }

    public RawHttp2BenchWorker(
        ApiRequest request,
        X509Certificate2? certificate,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trustServerCertificate)
    {
        _request = request;
        _uri = new Uri(request.Url);
        _cert = certificate;
        _transport = transport;
        _trust = trustServerCertificate;
        ValidateRequest(request, _uri);
        _bodyBytes = request.BodyBytes ?? (string.IsNullOrEmpty(request.Body)
            ? Array.Empty<byte>()
            : Encoding.UTF8.GetBytes(request.Body));
        _encodedHeaders = BuildEncodedHeaders(request, _uri, _bodyBytes.Length);
    }

    public static bool CanHandle(ApiRequest request, TransportOptions transport)
    {
        if (transport.Version != HttpVersionMode.Http2) return false;
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        if (request.Parts is { Count: > 0 } || request.RequestBodyFilePath is not null) return false;
        if (request.WindowsAuth is not null || request.AwsSigV4 is not null || request.Hmac is not null) return false;
        if (transport.FollowRedirects) return false;
        if (transport.Offline) return false;
        if (ApiClient.ProxyWillBeUsed(request.Url, transport)) return false;
        if (transport.ExtraRoots is { Count: > 0 }) return false;
        if (transport.PinnedPublicKeys is { Count: > 0 }) return false;
        if (transport.Revocation != RevocationMode.None) return false;
        if (transport.Resolve is { Count: > 0 } || transport.ConnectTo is { Count: > 0 }) return false;
        if (transport.UnixSocket is not null || transport.NamedPipe is not null) return false;
        if (!string.IsNullOrWhiteSpace(transport.LocalAddress)) return false;
        if (transport.Retries > 0) return false;
        if (!IsValidRequest(request, uri)) return false;
        return true;
    }

    private static bool IsValidRequest(ApiRequest request, Uri uri)
    {
        if (string.IsNullOrWhiteSpace(request.Method.Method) || !IsHttpToken(request.Method.Method)) return false;
        if (ContainsCtl(uri.PathAndQuery) || ContainsCtl(uri.Authority)) return false;
        if (!string.IsNullOrWhiteSpace(request.ContentType) && ContainsCtl(request.ContentType)) return false;
        foreach (var h in request.Headers)
        {
            if (string.IsNullOrWhiteSpace(h.Key) || !IsHttpToken(h.Key)) return false;
            if (ContainsCtl(h.Value)) return false;
        }
        return true;
    }

    private static void ValidateRequest(ApiRequest request, Uri uri)
    {
        if (string.IsNullOrWhiteSpace(request.Method.Method) || !IsHttpToken(request.Method.Method))
            throw new ArgumentException($"Invalid HTTP method '{request.Method.Method}'.");
        if (ContainsCtl(uri.PathAndQuery) || ContainsCtl(uri.Authority))
            throw new ArgumentException("Request URI contains invalid control characters.");
        if (!string.IsNullOrWhiteSpace(request.ContentType) && ContainsCtl(request.ContentType))
            throw new ArgumentException("Content-Type contains invalid control characters.");
        foreach (var h in request.Headers)
        {
            if (string.IsNullOrWhiteSpace(h.Key) || !IsHttpToken(h.Key))
                throw new ArgumentException($"Invalid HTTP header name '{h.Key}'.");
            if (ContainsCtl(h.Value))
                throw new ArgumentException($"Invalid HTTP header value for '{h.Key}'.");
        }
    }

    private static bool ContainsCtl(string s)
    {
        foreach (char c in s)
            if (c is '\r' or '\n' or '\0') return true;
        return false;
    }

    internal static bool IsHttpToken(string s)
    {
        if (s.Length == 0) return false;
        foreach (char c in s)
        {
            bool ok = (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~';
            if (!ok) return false;
        }
        return true;
    }

    private static byte[] BuildEncodedHeaders(ApiRequest request, Uri uri, int bodyLen)
    {
        string authorityHost = uri.IdnHost.Contains(':') && !uri.IdnHost.StartsWith('[')
            ? $"[{uri.IdnHost}]"
            : uri.IdnHost;
        var headers = new List<KeyValuePair<string, string>>(request.Headers.Count + 8)
        {
            new(":method", request.Method.Method.ToUpperInvariant()),
            new(":scheme", uri.Scheme),
            // A Host header names the site, as it does for the ordinary engine.
            new(":authority", request.Headers.FirstOrDefault(h => h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) && h.Value.Trim().Length > 0).Value?.Trim()
                ?? (uri.IsDefaultPort ? authorityHost : $"{authorityHost}:{uri.Port}")),
            new(":path", string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery)
        };

        bool hasUserAgent = false;
        bool hasContentType = false;
        foreach (var h in request.Headers)
        {
            string lower = h.Key.ToLowerInvariant();
            if (lower is "host" or "connection" or "keep-alive" or "proxy-connection"
                or "transfer-encoding" or "upgrade" or "content-length")
                continue;
            if (lower == "te" && !h.Value.Equals("trailers", StringComparison.OrdinalIgnoreCase))
                continue;
            if (lower == "user-agent") hasUserAgent = true;
            if (lower == "content-type") hasContentType = true;
            headers.Add(new(lower, h.Value));
        }

        if (!hasUserAgent)
            headers.Add(new("user-agent", "certapi-bench/2.0"));
        if (bodyLen > 0)
        {
            if (!hasContentType && !string.IsNullOrWhiteSpace(request.ContentType))
                headers.Add(new("content-type", request.ContentType));
            headers.Add(new("content-length", bodyLen.ToString()));
        }

        return Http2GatewayServer.HpackEncoder.Encode(headers);
    }

    /// <summary>Executes one HTTP/2 request as a multiplexed stream on this worker's active
    /// <see cref="H2Connection"/>. Safe to invoke concurrently from up to <c>--streams</c> tasks.</summary>
    public async Task<(double Ms, int? Status, string? ErrorKind, bool Ok, bool Closed)?> SendOnceAsync(CancellationToken ct)
    {
        long started = Stopwatch.GetTimestamp();
        var (pooledCts, effectiveCt) = RentRequestCts(ct);
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
        {
            H2Connection? conn = null;
            bool reusedExisting = false;
            bool slotAcquired = false;
            int streamId = 0;
            PendingStream? pending = null;
            try
            {
                (conn, reusedExisting) = await AcquireConnectionAsync(effectiveCt).ConfigureAwait(false);
                if (conn is null)
                    return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, nameof(ApiErrorKind.Network), false, false);

                // Respect peer SETTINGS_MAX_CONCURRENT_STREAMS outside WriteLock.
                await conn.AcquireStreamSlotAsync(effectiveCt).ConfigureAwait(false);
                slotAcquired = true;

                // Allocate stream ID and send HEADERS under conn.WriteLock so stream IDs ascend
                // monotonically on the wire (RFC 9113 §5.1.1).
                bool writeLockHeld = false;
                bool wrotePartialFrame = false;
                try
                {
                    await conn.WriteLock.WaitAsync(effectiveCt).ConfigureAwait(false);
                    writeLockHeld = true;

                    if (!conn.Connected || conn.Draining)
                    {
                        conn.WriteLock.Release();
                        writeLockHeld = false;
                        conn.ReleaseStreamSlot();
                        slotAcquired = false;
                        if (attempt == 0) continue;
                        return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, nameof(ApiErrorKind.Network), false, false);
                    }

                    streamId = conn.NextStreamId();
                    if (streamId < 0)
                    {
                        // Stream ID exhaustion (2^31 - 1): roll over to a fresh connection.
                        conn.Draining = true;
                        conn.WriteLock.Release();
                        writeLockHeld = false;
                        conn.ReleaseStreamSlot();
                        slotAcquired = false;
                        if (attempt == 0) continue;
                        return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, nameof(ApiErrorKind.Network), false, false);
                    }

                    pending = new PendingStream(streamId, conn.PeerInitialWindowSize);
                    conn.Pending[streamId] = pending;
                    // The reader may have ended the pending streams just before this one was among them.
                    if (!conn.Connected || streamId > conn.LastStreamTaken)
                        throw new GoAwayRejectedException();

                    bool hasBody = _bodyBytes.Length > 0;
                    int maxFrame = conn.PeerMaxFrameSize;
                    wrotePartialFrame = true;

                    // Send HEADERS (plus CONTINUATION if header block > maxFrame)
                    int offset = 0;
                    bool first = true;
                    while (offset < _encodedHeaders.Length || first)
                    {
                        int chunk = Math.Min(maxFrame, _encodedHeaders.Length - offset);
                        bool lastHeader = (offset + chunk) >= _encodedHeaders.Length;
                        byte type = first ? (byte)0x01 : (byte)0x09; // HEADERS / CONTINUATION
                        byte flags = 0;
                        if (lastHeader) flags |= 0x04; // END_HEADERS
                        if (first && !hasBody) flags |= 0x01; // END_STREAM
                        await WriteFrameLockedAsync(conn.Stream, type, flags, streamId, _encodedHeaders.AsMemory(offset, chunk), effectiveCt).ConfigureAwait(false);
                        offset += chunk;
                        first = false;
                    }
                    if (!hasBody)
                        await conn.Stream.FlushAsync(effectiveCt).ConfigureAwait(false);
                    wrotePartialFrame = false;
                }
                catch (Exception ex) when (wrotePartialFrame)
                {
                    // Mid-frame cancellation or I/O failure leaves corrupt framing / unterminated
                    // HPACK block on the wire; abort the connection so sibling streams don't hang.
                    conn.Abort(ex);
                    throw;
                }
                finally
                {
                    if (writeLockHeld)
                        try { conn.WriteLock.Release(); } catch (ObjectDisposedException) { }
                }

                // Send DATA frames obeying RFC 9113 §6.9 peer connection & stream send windows.
                // Window credit is acquired OUTSIDE conn.WriteLock so ReaderLoopAsync can always
                // send PING/SETTINGS ACKs and receive WINDOW_UPDATEs without deadlocking.
                if (_bodyBytes.Length > 0)
                {
                    int bodyOff = 0;
                    while (bodyOff < _bodyBytes.Length)
                    {
                        int remaining = _bodyBytes.Length - bodyOff;
                        int want = Math.Min(remaining, conn.PeerMaxFrameSize);

                        int connGranted = await conn.ConnSendWindow.AcquireAsync(want, effectiveCt).ConfigureAwait(false);
                        int streamGranted;
                        try
                        {
                            streamGranted = await pending.SendWindow.AcquireAsync(connGranted, effectiveCt).ConfigureAwait(false);
                        }
                        catch
                        {
                            conn.ConnSendWindow.Release(connGranted);
                            throw;
                        }
                        if (streamGranted < connGranted)
                            conn.ConnSendWindow.Release(connGranted - streamGranted);

                        bool dataLockHeld = false;
                        bool dataPartial = false;
                        bool dataWritten = false;
                        try
                        {
                            await conn.WriteLock.WaitAsync(effectiveCt).ConfigureAwait(false);
                            dataLockHeld = true;
                            if (!conn.Connected)
                                throw new IOException("HTTP/2 connection closed while sending request body.");
                            dataPartial = true;
                            bool lastData = (bodyOff + streamGranted) >= _bodyBytes.Length;
                            byte flags = lastData ? (byte)0x01 : (byte)0x00; // END_STREAM
                            await WriteFrameLockedAsync(conn.Stream, 0x00, flags, streamId, _bodyBytes.AsMemory(bodyOff, streamGranted), effectiveCt).ConfigureAwait(false);
                            if (lastData)
                                await conn.Stream.FlushAsync(effectiveCt).ConfigureAwait(false);
                            dataPartial = false;
                            dataWritten = true;
                            bodyOff += streamGranted;
                        }
                        catch (Exception ex) when (dataPartial)
                        {
                            conn.Abort(ex);
                            throw;
                        }
                        finally
                        {
                            if (!dataWritten && !dataPartial)
                            {
                                conn.ConnSendWindow.Release(streamGranted);
                                pending.SendWindow.Release(streamGranted);
                            }
                            if (dataLockHeld)
                                try { conn.WriteLock.Release(); } catch (ObjectDisposedException) { }
                        }
                    }
                }

                var result = await pending.Tcs.Task.WaitAsync(effectiveCt).ConfigureAwait(false);
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                bool ok = result.StatusCode is >= 200 and < 400;
                return (ms, result.StatusCode, null, ok, false);
            }
            catch (Exception ex) when (attempt == 0 && ex is not OperationCanceledException &&
                                       (ex is GoAwayRejectedException || conn is not null && streamId > conn.LastStreamTaken))
            {
                // RFC 9113 §6.8: a stream after the last one that the GOAWAY names was not processed by the
                // peer, however the attempt ended; safe to retry once.
                if (streamId > 0 && conn!.Pending.TryRemove(streamId, out var refused))
                    refused.SendWindow.Abort(ex);
                continue;
            }
            catch (OperationCanceledException)
            {
                if (conn is not null && streamId > 0 && conn.Pending.TryRemove(streamId, out var removed))
                    removed.SendWindow.Abort(new OperationCanceledException());
                if (ct.IsCancellationRequested)
                    return null;
                return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, nameof(ApiErrorKind.Timeout), false, false);
            }
            catch (Exception ex)
            {
                if (conn is not null && streamId > 0 && conn.Pending.TryRemove(streamId, out var removed))
                    removed.SendWindow.Abort(ex);
                // Safe single retry only when a reused connection failed before headers/data were processed.
                if (attempt == 0 && reusedExisting && pending is null && ex is IOException or SocketException)
                    continue;
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                string errKind = ClassifyError(ex, conn?.LastCertRejected ?? false);
                return (ms, null, errKind, false, false);
            }
            finally
            {
                if (conn is not null && slotAcquired)
                    conn.ReleaseStreamSlot();
            }
        }
        return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, nameof(ApiErrorKind.Network), false, false);
        }
        finally
        {
            ReturnRequestCts(pooledCts);
        }
    }

    private string ClassifyError(Exception ex, bool lastCertRejected)
    {
        if (ex is AuthenticationException)
            return lastCertRejected || ex is ServerCertRejectedAuthenticationException
                ? nameof(ApiErrorKind.ServerCertificateUntrusted)
                : (_cert is not null ? nameof(ApiErrorKind.CertificateRefused) : nameof(ApiErrorKind.Network));
        var sock = ex as SocketException ?? ex.InnerException as SocketException;
        if (sock is not null)
        {
            return sock.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => nameof(ApiErrorKind.ConnectionRefused),
                SocketError.ConnectionReset => nameof(ApiErrorKind.ConnectionReset),
                SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData => nameof(ApiErrorKind.NameResolution),
                _ => nameof(ApiErrorKind.Network)
            };
        }
        return nameof(ApiErrorKind.Network);
    }

    private async Task<(H2Connection? Conn, bool Reused)> AcquireConnectionAsync(CancellationToken ct)
    {
        var cur = _current;
        if (cur is not null && cur.Connected && !cur.Draining)
            return (cur, true);

        await _connectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            cur = _current;
            if (cur is not null && cur.Connected && !cur.Draining)
                return (cur, true);

            // Move the old connection to _retired WITHOUT killing its in-flight <= lastStream requests.
            if (cur is not null)
            {
                _retired.Add(cur);
                _current = null;
            }

            if (Volatile.Read(ref _disposed) != 0)
                return (null, false);

            var fresh = await DialNewConnectionAsync(ct).ConfigureAwait(false);
            _current = fresh;
            return (fresh, false);
        }
        finally
        {
            try { _connectLock.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task<H2Connection> DialNewConnectionAsync(CancellationToken ct)
    {
        using var connectCts = _transport.ConnectTimeout is { } cto && cto > TimeSpan.Zero
            ? CancellationTokenSource.CreateLinkedTokenSource(ct)
            : null;
        if (connectCts is not null) connectCts.CancelAfter(_transport.ConnectTimeout!.Value);
        CancellationToken dialCt = connectCts?.Token ?? ct;

        IPAddress[] addresses = await ResolveAddressesAsync(dialCt).ConfigureAwait(false);
        Socket? sock = null;
        Exception? lastErr = null;
        foreach (var addr in addresses)
        {
            var candidate = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await candidate.ConnectAsync(new IPEndPoint(addr, _uri.Port), dialCt).ConfigureAwait(false);
                sock = candidate;
                break;
            }
            catch (Exception ex)
            {
                candidate.Dispose();
                lastErr = ex;
                if (dialCt.IsCancellationRequested) throw;
            }
        }
        if (sock is null)
            throw lastErr ?? new SocketException((int)SocketError.HostNotFound);

        Stream? stream = null;
        bool certRejected = false;
        try
        {
            stream = new NetworkStream(sock, ownsSocket: false);
            if (_uri.Scheme == "https")
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false, (sender, certificate, chain, errors) =>
                {
                    if (_transport.IgnoreServerCertificateErrors || errors == SslPolicyErrors.None) return true;
                    bool trusted = false;
                    if (_trust is not null && certificate is not null)
                    {
                        trusted = TrustContext.Run(chain, errors, () =>
                        {
                            using var x2 = new X509Certificate2(certificate);
                            return _trust(x2);
                        });
                    }
                    if (!trusted) certRejected = true;
                    return trusted;
                });
                stream = ssl;
                var sslOpts = new SslClientAuthenticationOptions
                {
                    TargetHost = string.IsNullOrWhiteSpace(_transport.Sni) ? _uri.IdnHost : _transport.Sni,
                    ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http2 },
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };
                if (_cert is not null)
                    sslOpts.ClientCertificates = new X509CertificateCollection { _cert };
                TlsPolicy.Apply(sslOpts, _transport with { Sni = null });
                await ssl.AuthenticateAsClientAsync(sslOpts, dialCt).ConfigureAwait(false);
                if (ssl.NegotiatedApplicationProtocol != SslApplicationProtocol.Http2)
                    throw new IOException($"Server did not negotiate ALPN h2 (negotiated '{ssl.NegotiatedApplicationProtocol}').");
            }

            // Send HTTP/2 client connection preface + initial SETTINGS + connection WINDOW_UPDATE.
            await stream.WriteAsync(ClientPreface, dialCt).ConfigureAwait(false);
            byte[] settingsPayload = new byte[18];
            BinaryPrimitives.WriteUInt16BigEndian(settingsPayload.AsSpan(0, 2), 0x0001); // HEADER_TABLE_SIZE = 0
            BinaryPrimitives.WriteUInt32BigEndian(settingsPayload.AsSpan(2, 4), 0);
            BinaryPrimitives.WriteUInt16BigEndian(settingsPayload.AsSpan(6, 2), 0x0002); // ENABLE_PUSH = 0
            BinaryPrimitives.WriteUInt32BigEndian(settingsPayload.AsSpan(8, 4), 0);
            BinaryPrimitives.WriteUInt16BigEndian(settingsPayload.AsSpan(12, 2), 0x0004); // INITIAL_WINDOW_SIZE
            BinaryPrimitives.WriteUInt32BigEndian(settingsPayload.AsSpan(14, 4), (uint)InitialStreamWindow);
            await WriteFrameLockedAsync(stream, 0x04, 0x00, 0, settingsPayload, dialCt).ConfigureAwait(false);

            int connDelta = InitialConnWindow - DefaultPeerWindow;
            if (connDelta > 0)
            {
                byte[] wu = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(wu, (uint)connDelta);
                await WriteFrameLockedAsync(stream, 0x08, 0x00, 0, wu, dialCt).ConfigureAwait(false);
            }
            await stream.FlushAsync(dialCt).ConfigureAwait(false);

            var conn = new H2Connection(sock, stream, certRejected);
            conn.StartReader(ReaderLoopAsync);
            return conn;
        }
        catch (AuthenticationException) when (certRejected)
        {
            try { stream?.Dispose(); } catch { }
            sock.Dispose();
            // Surface certRejected cleanly via a dedicated inner marker or AuthenticationException;
            // keep a temporary holder so ClassifyError sees ServerCertificateUntrusted.
            throw new ServerCertRejectedAuthenticationException();
        }
        catch
        {
            try { stream?.Dispose(); } catch { }
            sock.Dispose();
            throw;
        }
    }

    private async Task<IPAddress[]> ResolveAddressesAsync(CancellationToken ct)
    {
        string host = _uri.IdnHost.Trim('[', ']');
        if (IPAddress.TryParse(host, out var ip))
        {
            if (_transport.AddressFamily == AddressFamilyPreference.IPv4 && ip.AddressFamily != AddressFamily.InterNetwork)
                throw new SocketException((int)SocketError.AddressFamilyNotSupported);
            if (_transport.AddressFamily == AddressFamilyPreference.IPv6 && ip.AddressFamily != AddressFamily.InterNetworkV6)
                throw new SocketException((int)SocketError.AddressFamilyNotSupported);
            return new[] { ip };
        }
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return _transport.AddressFamily switch
            {
                AddressFamilyPreference.IPv4 => new[] { IPAddress.Loopback },
                AddressFamilyPreference.IPv6 => new[] { IPAddress.IPv6Loopback },
                _ => new[] { IPAddress.Loopback, IPAddress.IPv6Loopback }
            };
        }
        IPAddress[] all = _transport.AddressFamily switch
        {
            AddressFamilyPreference.IPv4 => await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, ct).ConfigureAwait(false),
            AddressFamilyPreference.IPv6 => await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetworkV6, ct).ConfigureAwait(false),
            _ => await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false)
        };
        if (all.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
        return all;
    }

    private static async Task ReaderLoopAsync(H2Connection conn)
    {
        var hpack = new Http2GatewayServer.HpackDecoder(settingsMaxTableSize: 0);
        byte[] hdrBuf = new byte[9];
        int connRecvConsumed = 0;
        bool settled = false;
        var ct = conn.Cts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!await ReadExactAsync(conn.Stream, hdrBuf, ct).ConfigureAwait(false))
                    break;

                int len = (hdrBuf[0] << 16) | (hdrBuf[1] << 8) | hdrBuf[2];
                byte type = hdrBuf[3];
                byte flags = hdrBuf[4];
                int streamId = BinaryPrimitives.ReadInt32BigEndian(hdrBuf.AsSpan(5, 4)) & 0x7FFFFFFF;

                if (len > 16 * 1024 * 1024)
                    throw new IOException($"HTTP/2 frame payload too large ({len} B).");

                byte[] payload = len == 0 ? Array.Empty<byte>() : ArrayPool<byte>.Shared.Rent(len);
                try
                {
                    if (len > 0 && !await ReadExactAsync(conn.Stream, payload.AsMemory(0, len), ct).ConfigureAwait(false))
                        break;

                    switch (type)
                    {
                        case 0x04: // SETTINGS
                            if ((flags & 0x01) == 0)
                            {
                                if (len % 6 != 0)
                                    throw new IOException("Malformed HTTP/2 SETTINGS frame length.");
                                uint? limit = settled ? null : uint.MaxValue;
                                settled = true;
                                for (int i = 0; i + 6 <= len; i += 6)
                                {
                                    ushort id = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(i, 2));
                                    uint val = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(i + 2, 4));
                                    if (id == 0x0003) // MAX_CONCURRENT_STREAMS
                                        limit = val;
                                    else if (id == 0x0004) // INITIAL_WINDOW_SIZE
                                    {
                                        if (val > 0x7FFFFFFFu)
                                            throw new IOException("HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE overflow.");
                                        conn.UpdatePeerInitialWindowSize((int)val);
                                    }
                                    else if (id == 0x0005 && val >= 16_384 && val <= 16_777_215)
                                        conn.PeerMaxFrameSize = (int)val;
                                }
                                if (limit is { } streams) conn.UpdateMaxConcurrentStreams(streams);
                                await SendControlFrameAsync(conn, 0x04, 0x01, 0, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
                            }
                            break;

                        case 0x06: // PING
                            if (len != 8)
                                throw new IOException("Malformed HTTP/2 PING frame length.");
                            if ((flags & 0x01) == 0)
                                await SendControlFrameAsync(conn, 0x06, 0x01, 0, payload.AsMemory(0, 8), ct).ConfigureAwait(false);
                            break;

                        case 0x08: // WINDOW_UPDATE (RFC 9113 §6.9)
                            if (len != 4)
                                throw new IOException("Malformed HTTP/2 WINDOW_UPDATE frame length.");
                            int inc = BinaryPrimitives.ReadInt32BigEndian(payload.AsSpan(0, 4)) & 0x7FFFFFFF;
                            if (inc == 0)
                                throw new IOException("HTTP/2 PROTOCOL_ERROR: zero WINDOW_UPDATE increment.");
                            if (streamId == 0)
                            {
                                if (!conn.ConnSendWindow.Release(inc))
                                    throw new IOException("HTTP/2 FLOW_CONTROL_ERROR: connection send window overflow.");
                            }
                            else if (conn.Pending.TryGetValue(streamId, out var wuStream))
                            {
                                if (!wuStream.SendWindow.Release(inc))
                                    throw new IOException("HTTP/2 FLOW_CONTROL_ERROR: stream send window overflow.");
                            }
                            break;

                        case 0x07: // GOAWAY
                            int lastStream = len >= 4 ? (BinaryPrimitives.ReadInt32BigEndian(payload.AsSpan(0, 4)) & 0x7FFFFFFF) : 0;
                            conn.LastStreamTaken = lastStream;
                            conn.Draining = true;
                            foreach (var kv in conn.Pending)
                            {
                                if (kv.Key > lastStream && conn.Pending.TryRemove(kv.Key, out var rejected))
                                {
                                    rejected.SendWindow.Abort(new GoAwayRejectedException());
                                    rejected.Tcs.TrySetException(new GoAwayRejectedException());
                                }
                            }
                            if (conn.Pending.IsEmpty)
                                return;
                            break;

                        case 0x03: // RST_STREAM
                            if (streamId > 0 && conn.Pending.TryRemove(streamId, out var rst))
                            {
                                uint code = len >= 4 ? BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(0, 4)) : 0;
                                // REFUSED_STREAM says that the server did nothing with the request.
                                var err = code == 7 ? new GoAwayRejectedException()
                                    : new IOException($"HTTP/2 RST_STREAM (error code 0x{code:x}).");
                                rst.SendWindow.Abort(err);
                                rst.Tcs.TrySetException(err);
                            }
                            break;

                        case 0x01: // HEADERS
                            if (streamId == 0)
                                throw new IOException("HTTP/2 PROTOCOL_ERROR: HEADERS on stream 0.");
                            int off = 0;
                            int padLen = 0;
                            if ((flags & 0x08) != 0) // PADDED
                            {
                                if (len < 1) throw new IOException("HTTP/2 PROTOCOL_ERROR: truncated PADDED HEADERS.");
                                padLen = payload[off++];
                            }
                            if ((flags & 0x20) != 0) // PRIORITY
                            {
                                if (len - off < 5) throw new IOException("HTTP/2 PROTOCOL_ERROR: truncated PRIORITY HEADERS.");
                                off += 5;
                            }
                            if (padLen > len - off)
                                throw new IOException("HTTP/2 PROTOCOL_ERROR: HEADERS padding exceeds payload length.");
                            int fragLen = len - off - padLen;

                            using (var block = new MemoryStream(fragLen))
                            {
                                block.Write(payload, off, fragLen);
                                bool endHeaders = (flags & 0x04) != 0;
                                bool endStream = (flags & 0x01) != 0;

                                while (!endHeaders)
                                {
                                    if (!await ReadExactAsync(conn.Stream, hdrBuf, ct).ConfigureAwait(false))
                                        throw new IOException("Connection closed mid-CONTINUATION.");
                                    int cLen = (hdrBuf[0] << 16) | (hdrBuf[1] << 8) | hdrBuf[2];
                                    byte cType = hdrBuf[3];
                                    byte cFlags = hdrBuf[4];
                                    int cStreamId = BinaryPrimitives.ReadInt32BigEndian(hdrBuf.AsSpan(5, 4)) & 0x7FFFFFFF;
                                    if (cType != 0x09 || cStreamId != streamId)
                                        throw new IOException($"HTTP/2 PROTOCOL_ERROR: expected CONTINUATION on stream {streamId}, got type 0x{cType:x2} on stream {cStreamId}.");
                                    if (block.Length + cLen > MaxInboundHeaderBlockBytes)
                                        throw new IOException("HTTP/2 response header block exceeded 256 KiB limit.");
                                    byte[] cBuf = ArrayPool<byte>.Shared.Rent(cLen);
                                    try
                                    {
                                        if (cLen > 0 && !await ReadExactAsync(conn.Stream, cBuf.AsMemory(0, cLen), ct).ConfigureAwait(false))
                                            throw new IOException("Connection closed mid-CONTINUATION payload.");
                                        block.Write(cBuf, 0, cLen);
                                    }
                                    finally { ArrayPool<byte>.Shared.Return(cBuf); }
                                    endHeaders = (cFlags & 0x04) != 0;
                                }

                                var decoded = hpack.Decode(block.GetBuffer().AsSpan(0, (int)block.Length));
                                if (conn.Pending.TryGetValue(streamId, out var ps))
                                {
                                    foreach (var h in decoded)
                                    {
                                        if (h.Name == ":status" && int.TryParse(h.Value, out int st))
                                            ps.StatusCode = st;
                                    }
                                    if (endStream && conn.Pending.TryRemove(streamId, out var done))
                                    {
                                        done.SendWindow.Abort(new IOException("Stream completed."));
                                        done.Tcs.TrySetResult(new StreamResponse(done.StatusCode));
                                    }
                                }
                            }
                            if (conn.Draining && conn.Pending.IsEmpty)
                                return;
                            break;

                        case 0x00: // DATA
                            if (streamId == 0)
                                throw new IOException("HTTP/2 PROTOCOL_ERROR: DATA on stream 0.");
                            if ((flags & 0x08) != 0)
                            {
                                if (len < 1 || payload[0] >= len)
                                    throw new IOException("HTTP/2 PROTOCOL_ERROR: invalid DATA padding.");
                            }
                            bool dataEndStream = (flags & 0x01) != 0;
                            if (len > 0)
                            {
                                connRecvConsumed += len;
                                if (connRecvConsumed >= InitialConnWindow / 2)
                                {
                                    byte[] wu = new byte[4];
                                    BinaryPrimitives.WriteUInt32BigEndian(wu, (uint)connRecvConsumed);
                                    connRecvConsumed = 0;
                                    await SendControlFrameAsync(conn, 0x08, 0x00, 0, wu, ct).ConfigureAwait(false);
                                }
                                // Skip stream-level WINDOW_UPDATE when END_STREAM is set (stream is closing).
                                if (!dataEndStream && conn.Pending.TryGetValue(streamId, out var ds))
                                {
                                    ds.RecvConsumed += len;
                                    if (ds.RecvConsumed >= InitialStreamWindow / 2)
                                    {
                                        byte[] swu = new byte[4];
                                        BinaryPrimitives.WriteUInt32BigEndian(swu, (uint)ds.RecvConsumed);
                                        ds.RecvConsumed = 0;
                                        await SendControlFrameAsync(conn, 0x08, 0x00, streamId, swu, ct).ConfigureAwait(false);
                                    }
                                }
                            }
                            if (dataEndStream && conn.Pending.TryRemove(streamId, out var completed))
                            {
                                completed.SendWindow.Abort(new IOException("Stream completed."));
                                completed.Tcs.TrySetResult(new StreamResponse(completed.StatusCode));
                            }
                            if (conn.Draining && conn.Pending.IsEmpty)
                                return;
                            break;
                    }
                }
                finally
                {
                    if (len > 0) ArrayPool<byte>.Shared.Return(payload);
                }
            }
        }
        catch
        {
            // Connection closed or errored; fail only THIS connection's pending streams below.
        }
        finally
        {
            conn.Abort(new IOException("HTTP/2 connection closed."));
        }
    }

    private static async Task SendControlFrameAsync(H2Connection conn, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        bool held = false;
        try
        {
            await conn.WriteLock.WaitAsync(ct).ConfigureAwait(false);
            held = true;
            if (!conn.Connected) return;
            await WriteFrameLockedAsync(conn.Stream, type, flags, streamId, payload, ct).ConfigureAwait(false);
            await conn.Stream.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (ObjectDisposedException) { }
        finally
        {
            if (held)
                try { conn.WriteLock.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private static async Task WriteFrameLockedAsync(Stream stream, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        int len = payload.Length;
        int total = 9 + len;
        byte[] frame = ArrayPool<byte>.Shared.Rent(total);
        try
        {
            frame[0] = (byte)(len >> 16);
            frame[1] = (byte)(len >> 8);
            frame[2] = (byte)len;
            frame[3] = type;
            frame[4] = flags;
            BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5, 4), streamId & 0x7FFFFFFF);
            if (len > 0)
                payload.Span.CopyTo(frame.AsSpan(9, len));
            await stream.WriteAsync(frame.AsMemory(0, total), ct).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(frame);
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer[read..], ct).ConfigureAwait(false);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var cur = Interlocked.Exchange(ref _current, null);
        cur?.Dispose();
        while (_retired.TryTake(out var old))
            old.Dispose();
        DrainCtsPool();
        _connectLock.Dispose();
    }

    private sealed class ServerCertRejectedAuthenticationException : AuthenticationException
    {
        public ServerCertRejectedAuthenticationException() : base("The remote certificate is invalid according to the validation procedure.") { }
    }

    private sealed class GoAwayRejectedException : IOException
    {
        public GoAwayRejectedException() : base("The server refused the HTTP/2 stream.") { }
    }

    private readonly record struct StreamResponse(int? StatusCode);

    private sealed class PendingStream
    {
        public int StreamId { get; }
        public int? StatusCode { get; set; }
        public int RecvConsumed { get; set; }
        public SendWindow SendWindow { get; }
        public TaskCompletionSource<StreamResponse> Tcs { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public PendingStream(int streamId, int initialSendWindow)
        {
            StreamId = streamId;
            SendWindow = new SendWindow(initialSendWindow);
        }
    }

    /// <summary>RFC 9113 §6.9 outbound flow-control window supporting asynchronous credit acquisition,
    /// <c>WINDOW_UPDATE</c> replenishment, and <c>SETTINGS_INITIAL_WINDOW_SIZE</c> delta adjustments.</summary>
    private sealed class SendWindow
    {
        private readonly object _gate = new();
        private readonly Queue<(TaskCompletionSource<int> Tcs, int MaxGrant)> _waiters = new();
        private long _available;
        private Exception? _closed;

        public SendWindow(int initialBytes) => _available = initialBytes;

        public async Task<int> AcquireAsync(int maxBytes, CancellationToken ct)
        {
            if (maxBytes <= 0) return 0;
            TaskCompletionSource<int> tcs;
            lock (_gate)
            {
                if (_closed is not null) throw _closed;
                if (_available > 0 && _waiters.Count == 0)
                {
                    int grant = (int)Math.Min(_available, maxBytes);
                    _available -= grant;
                    return grant;
                }
                tcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
                _waiters.Enqueue((tcs, maxBytes));
            }
            using var reg = ct.CanBeCanceled
                ? ct.Register(static state => ((TaskCompletionSource<int>)state!).TrySetCanceled(), tcs)
                : default;
            return await tcs.Task.ConfigureAwait(false);
        }

        public bool Release(int increment)
        {
            List<(TaskCompletionSource<int> Tcs, int Grant)>? toWake = null;
            lock (_gate)
            {
                if (_closed is not null) return true;
                long next = _available + increment;
                if (next > 0x7FFFFFFFL) return false;
                _available = next;
                toWake = DrainWaitersLocked();
            }
            if (toWake is not null)
                foreach (var (tcs, grant) in toWake)
                    if (!tcs.TrySetResult(grant)) Release(grant);
            return true;
        }

        public bool AdjustInitialWindow(int delta)
        {
            List<(TaskCompletionSource<int> Tcs, int Grant)>? toWake = null;
            lock (_gate)
            {
                if (_closed is not null) return true;
                long next = _available + delta;
                if (next > 0x7FFFFFFFL) return false;
                _available = next;
                if (_available > 0)
                    toWake = DrainWaitersLocked();
            }
            if (toWake is not null)
                foreach (var (tcs, grant) in toWake)
                    if (!tcs.TrySetResult(grant)) Release(grant);
            return true;
        }

        public void Abort(Exception ex)
        {
            List<TaskCompletionSource<int>>? toFail = null;
            lock (_gate)
            {
                if (_closed is not null) return;
                _closed = ex;
                if (_waiters.Count > 0)
                {
                    toFail = new List<TaskCompletionSource<int>>(_waiters.Count);
                    while (_waiters.Count > 0)
                        toFail.Add(_waiters.Dequeue().Tcs);
                }
            }
            if (toFail is not null)
                foreach (var tcs in toFail)
                    tcs.TrySetException(ex);
        }

        private List<(TaskCompletionSource<int>, int)>? DrainWaitersLocked()
        {
            List<(TaskCompletionSource<int>, int)>? list = null;
            while (_available > 0 && _waiters.Count > 0)
            {
                var (tcs, maxGrant) = _waiters.Dequeue();
                if (tcs.Task.IsCompleted) continue; // canceled while waiting
                int grant = (int)Math.Min(_available, maxGrant);
                _available -= grant;
                list ??= new List<(TaskCompletionSource<int>, int)>();
                list.Add((tcs, grant));
            }
            return list;
        }
    }

    private sealed class H2Connection : IDisposable
    {
        private readonly Socket _socket;
        private int _nextStreamId = -1;
        private int _peerInitialWindowSize = DefaultPeerWindow;
        // One, until the server's first SETTINGS frame has said how many it takes at a time.
        private int _peerMaxConcurrentStreams = 1;
        private int _activeStreams;
        private readonly object _slotGate = new();
        private readonly Queue<TaskCompletionSource<bool>> _slotWaiters = new();
        private volatile bool _connected = true;
        private volatile bool _draining;
        private volatile int _lastStreamTaken = int.MaxValue;
        private int _aborted;
        private int _disposed;

        public Stream Stream { get; }
        public bool LastCertRejected { get; }
        public SemaphoreSlim WriteLock { get; } = new(1, 1);
        public CancellationTokenSource Cts { get; } = new();
        public ConcurrentDictionary<int, PendingStream> Pending { get; } = new();
        public SendWindow ConnSendWindow { get; } = new(DefaultPeerWindow);
        public int PeerMaxFrameSize { get; set; } = DefaultMaxFrameSize;
        public int PeerInitialWindowSize => Volatile.Read(ref _peerInitialWindowSize);
        public bool Connected => _connected;
        public bool Draining { get => _draining; set => _draining = value; }
        /// <summary>The last stream that the peer takes, once a GOAWAY has named it.</summary>
        public int LastStreamTaken { get => _lastStreamTaken; set => _lastStreamTaken = value; }
        public Task? ReaderTask { get; private set; }

        public H2Connection(Socket socket, Stream stream, bool lastCertRejected)
        {
            _socket = socket;
            Stream = stream;
            LastCertRejected = lastCertRejected;
        }

        public void StartReader(Func<H2Connection, Task> loop) =>
            ReaderTask = Task.Run(() => loop(this), CancellationToken.None);

        public int NextStreamId()
        {
            int next = _nextStreamId + 2;
            if (next < 0) return -1; // 31-bit overflow
            _nextStreamId = next;
            return next;
        }

        public void UpdatePeerInitialWindowSize(int newSize)
        {
            int oldSize = Interlocked.Exchange(ref _peerInitialWindowSize, newSize);
            int delta = newSize - oldSize;
            if (delta == 0) return;
            foreach (var kv in Pending)
            {
                if (!kv.Value.SendWindow.AdjustInitialWindow(delta))
                    throw new IOException("HTTP/2 FLOW_CONTROL_ERROR: stream send window overflow after SETTINGS.");
            }
        }

        public void UpdateMaxConcurrentStreams(uint peerLimit)
        {
            int limit = peerLimit > int.MaxValue ? int.MaxValue : (int)Math.Max(1u, peerLimit);
            List<TaskCompletionSource<bool>>? toWake = null;
            lock (_slotGate)
            {
                _peerMaxConcurrentStreams = limit;
                while (_activeStreams < _peerMaxConcurrentStreams && _slotWaiters.Count > 0)
                {
                    var waiter = _slotWaiters.Dequeue();
                    if (waiter.Task.IsCompleted) continue;
                    _activeStreams++;
                    toWake ??= new();
                    toWake.Add(waiter);
                }
            }
            if (toWake is not null)
                foreach (var w in toWake)
                    if (!w.TrySetResult(true)) ReleaseStreamSlot();
        }

        public async Task AcquireStreamSlotAsync(CancellationToken ct)
        {
            TaskCompletionSource<bool> tcs;
            lock (_slotGate)
            {
                if (!_connected)
                    throw new IOException("HTTP/2 connection closed.");
                if (_activeStreams < _peerMaxConcurrentStreams && _slotWaiters.Count == 0)
                {
                    _activeStreams++;
                    return;
                }
                tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                _slotWaiters.Enqueue(tcs);
            }
            using var reg = ct.CanBeCanceled
                ? ct.Register(static s => ((TaskCompletionSource<bool>)s!).TrySetCanceled(), tcs)
                : default;
            await tcs.Task.ConfigureAwait(false);
        }

        public void ReleaseStreamSlot()
        {
            TaskCompletionSource<bool>? wake = null;
            lock (_slotGate)
            {
                if (_activeStreams > 0) _activeStreams--;
                while (_activeStreams < _peerMaxConcurrentStreams && _slotWaiters.Count > 0)
                {
                    var candidate = _slotWaiters.Dequeue();
                    if (candidate.Task.IsCompleted) continue;
                    _activeStreams++;
                    wake = candidate;
                    break;
                }
            }
            if (wake is not null && !wake.TrySetResult(true))
                ReleaseStreamSlot();
        }

        public void Abort(Exception ex)
        {
            if (Interlocked.Exchange(ref _aborted, 1) != 0) return;
            _connected = false;
            _draining = true;
            ConnSendWindow.Abort(ex);
            List<TaskCompletionSource<bool>>? waiters = null;
            lock (_slotGate)
            {
                if (_slotWaiters.Count > 0)
                {
                    waiters = new List<TaskCompletionSource<bool>>(_slotWaiters.Count);
                    while (_slotWaiters.Count > 0) waiters.Add(_slotWaiters.Dequeue());
                }
            }
            if (waiters is not null)
                foreach (var w in waiters) w.TrySetException(ex);

            foreach (var kv in Pending)
            {
                if (Pending.TryRemove(kv.Key, out var ps))
                {
                    ps.SendWindow.Abort(ex);
                    ps.Tcs.TrySetException(ex);
                }
            }
            try { Cts.Cancel(); } catch { }
            try { Stream.Dispose(); } catch { }
            try { _socket.Dispose(); } catch { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Abort(new ObjectDisposedException(nameof(H2Connection)));
            try { ReaderTask?.Wait(TimeSpan.FromMilliseconds(500)); } catch { }
            try { Cts.Dispose(); } catch { }
            try { WriteLock.Dispose(); } catch { }
        }
    }
}
