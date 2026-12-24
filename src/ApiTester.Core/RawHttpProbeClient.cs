using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>Zero-allocation-per-probe HTTP/1.1 raw <see cref="Socket"/>/<see cref="SslStream"/>
/// pool keyed by origin <c>(Scheme, IdnHost, Port)</c>, built for <c>certapi fuzz --raw-engine</c>.
/// Preserves full Windows certificate-store mTLS and server-certificate pinning while draining
/// response bodies straight into a rented 64 KiB buffer and reporting exact decoded byte lengths
/// and HTTP reason phrases.</summary>
public sealed class RawHttpProbeClient : IDisposable
{
    /// <summary>How much of a compressed body a probe keeps to inflate, and how many decoded bytes it counts.</summary>
    internal const int MaxBufferedCompressedBytes = 32 * 1024 * 1024;
    internal const long MaxDecodedBytes = 256L * 1024 * 1024;

    private const int MaxChunkLineBytes = 1024;
    private const int MaxInterimResponses = 16;

    private static readonly SearchValues<char> TokenChars =
        SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&'*+-.^_`|~");

    private readonly X509Certificate2? _cert;
    private readonly TransportOptions _transport;
    private readonly Func<string, Func<X509Certificate2?, bool>?>? _trustForHost;
    private readonly string? _primaryHost;
    private readonly int _maxPoolPerOrigin;
    private readonly ConcurrentDictionary<OriginKey, OriginPool> _pools = new();
    private int _disposed;

    private readonly record struct OriginKey(string Scheme, string Host, int Port);

    private sealed class OriginPool
    {
        public readonly ConcurrentBag<RawProbeConn> Bag = new();
        public int Count;
    }

    public RawHttpProbeClient(
        X509Certificate2? cert,
        TransportOptions transport,
        Func<string, Func<X509Certificate2?, bool>?>? trustForHost,
        int concurrency,
        string? primaryHost = null)
    {
        _cert = cert;
        _transport = transport with { FollowRedirects = false };
        _trustForHost = trustForHost;
        _primaryHost = string.IsNullOrWhiteSpace(primaryHost) ? null : primaryHost.Trim();
        _maxPoolPerOrigin = Math.Clamp(concurrency * 2, 4, 128);
    }

    /// <summary>True when the transport configuration is compatible with the raw HTTP/1.1 probe
    /// engine for <paramref name="url"/>.</summary>
    public static bool CanHandleTransport(string url, TransportOptions transport)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        if (transport.Offline) return false;
        if (ApiClient.ProxyWillBeUsed(url, transport)) return false;
        if (transport.Version is HttpVersionMode.Http2 or HttpVersionMode.Http3) return false;
        if (transport.UnixSocket is not null || transport.NamedPipe is not null) return false;
        if (transport.ConnectTo is { Count: > 0 } || transport.Resolve is { Count: > 0 }) return false;
        if (transport.LocalAddress is not null || transport.PinnedPublicKeys is { Count: > 0 }) return false;
        if (transport.ExtraRoots is { Count: > 0 } || transport.Revocation != RevocationMode.None) return false;
        if (transport.MaxResponseBytes is not null) return false;
        if (transport.Retries > 0) return false;
        return true;
    }

    /// <summary>True when <paramref name="request"/> can be sent safely through this raw HTTP/1.1
    /// probe client (no body, no stream sink, no dynamic auth, valid RFC 9110 tokens &amp; header values,
    /// compatible transport and framing/compression settings).</summary>
    public bool CanHandleProbe(ApiRequest request)
    {
        if (!CanHandleTransport(request.Url, _transport)) return false;
        if (request.ResponseStreamSink is not null) return false;
        if (request.Parts is { Count: > 0 } || request.RequestBodyFilePath is not null) return false;
        if (request.Body is not null || request.BodyBytes is not null) return false;
        if (request.WindowsAuth is not null || request.AwsSigV4 is not null || request.Hmac is not null) return false;
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            return false;
        if (!string.IsNullOrWhiteSpace(_transport.Sni) && _primaryHost is not null &&
            !uri.IdnHost.Equals(_primaryHost, StringComparison.OrdinalIgnoreCase))
            return false;
        foreach (var h in request.Headers)
        {
            if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                return false;
            if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                !h.Value.Trim().Equals("0", StringComparison.Ordinal))
                return false;
            if (_transport.Decompress &&
                h.Key.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase) &&
                !h.Value.Trim().Equals("identity", StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return ValidateWireInputs(uri, request);
    }

    public async Task<ApiResponse> ProbeAsync(ApiRequest request, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            return new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, $"Invalid request URL: '{request.Url}'.") };
        if (!ValidateWireInputs(uri, request))
            return new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, "Invalid HTTP/1.1 method, target, or header characters.") };

        var key = new OriginKey(uri.Scheme.ToLowerInvariant(), uri.IdnHost.ToLowerInvariant(), uri.Port);
        var pool = _pools.GetOrAdd(key, _ => new OriginPool());

        RawProbeConn? conn = null;
        if (pool.Bag.TryTake(out var pooled))
        {
            Interlocked.Decrement(ref pool.Count);
            conn = pooled;
        }
        else
        {
            Func<X509Certificate2?, bool>? trust = _trustForHost?.Invoke(uri.Host);
            conn = new RawProbeConn(uri.Scheme, uri.IdnHost, uri.Port, _cert, _transport, trust);
        }

        bool reusable = false;
        try
        {
            var (resp, keepAlive) = await conn.SendProbeAsync(uri, request, ct).ConfigureAwait(false);
            reusable = keepAlive && resp.Error is null && Volatile.Read(ref _disposed) == 0;
            return resp;
        }
        finally
        {
            if (reusable && Interlocked.Increment(ref pool.Count) <= _maxPoolPerOrigin)
            {
                pool.Bag.Add(conn);
                Interlocked.MemoryBarrier();
                if (Volatile.Read(ref _disposed) != 0)
                    DrainPool(pool);
            }
            else
            {
                if (reusable) Interlocked.Decrement(ref pool.Count);
                conn.Dispose();
            }
        }
    }

    private static void DrainPool(OriginPool pool)
    {
        while (pool.Bag.TryTake(out var c))
        {
            Interlocked.Decrement(ref pool.Count);
            c.Dispose();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (var kv in _pools)
            DrainPool(kv.Value);
        _pools.Clear();
    }

    private static bool IsSafeToken(string token)
    {
        if (string.IsNullOrEmpty(token)) return false;
        return !token.AsSpan().ContainsAnyExcept(TokenChars);
    }

    private static bool IsSafeHeaderValue(string value)
    {
        foreach (char c in value)
        {
            if (c == '\t') continue;
            if (c < 0x20 || c > 0x7E) return false;
        }
        return true;
    }

    private static bool IsSafeTarget(string target)
    {
        if (string.IsNullOrEmpty(target)) return false;
        foreach (char c in target)
            if (c <= 0x20 || c > 0x7E) return false;
        return true;
    }

    private static bool ValidateWireInputs(Uri uri, ApiRequest request)
    {
        if (!IsSafeToken(request.Method.Method)) return false;
        if (!IsSafeTarget(uri.PathAndQuery)) return false;
        foreach (var h in request.Headers)
            if (!IsSafeToken(h.Key) || !IsSafeHeaderValue(h.Value)) return false;
        if (request.ContentType is { Length: > 0 } ct && !IsSafeHeaderValue(ct)) return false;
        return true;
    }

    private sealed class RawProbeConn : IDisposable
    {
        private readonly string _scheme;
        private readonly string _host;
        private readonly int _port;
        private readonly string _hostHeader;
        private readonly X509Certificate2? _cert;
        private readonly TransportOptions _transport;
        private readonly Func<X509Certificate2?, bool>? _trust;
        private readonly byte[] _buf = ArrayPool<byte>.Shared.Rent(65_536);

        private CancellationTokenSource? _timeoutCts;
        private CancellationToken _registeredOuterCt;
        private CancellationTokenRegistration _outerReg;
        private Socket? _socket;
        private Stream? _stream;
        private bool _lastCertRejected;
        private bool _sawResponseBytes;
        private int _bufPos;
        private int _bufLen;
        private bool _disposed;

        public RawProbeConn(string scheme, string host, int port, X509Certificate2? cert, TransportOptions transport, Func<X509Certificate2?, bool>? trust)
        {
            _scheme = scheme;
            _host = host;
            _port = port;
            bool isDefaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
            string h = host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host;
            _hostHeader = isDefaultPort ? h : $"{h}:{port}";
            _cert = cert;
            _transport = transport;
            _trust = trust;
        }

        private CancellationToken BeginTimeout(TimeSpan timeout, CancellationToken outerCt)
        {
            if (timeout <= TimeSpan.Zero || timeout == Timeout.InfiniteTimeSpan)
                return outerCt;

            if (_timeoutCts is null || !_timeoutCts.TryReset())
            {
                _outerReg.Dispose();
                _timeoutCts?.Dispose();
                _timeoutCts = new CancellationTokenSource();
                _registeredOuterCt = outerCt;
                _outerReg = outerCt.CanBeCanceled
                    ? outerCt.UnsafeRegister(static s => { try { ((CancellationTokenSource)s!).Cancel(); } catch (ObjectDisposedException) { } }, _timeoutCts)
                    : default;
            }
            else if (!outerCt.Equals(_registeredOuterCt))
            {
                _outerReg.Dispose();
                if (_timeoutCts.IsCancellationRequested || !_timeoutCts.TryReset())
                {
                    _timeoutCts.Dispose();
                    _timeoutCts = new CancellationTokenSource();
                }
                _registeredOuterCt = outerCt;
                _outerReg = outerCt.CanBeCanceled
                    ? outerCt.UnsafeRegister(static s => { try { ((CancellationTokenSource)s!).Cancel(); } catch (ObjectDisposedException) { } }, _timeoutCts)
                    : default;
            }

            _timeoutCts.CancelAfter(timeout);
            return _timeoutCts.Token;
        }

        private void EndTimeout()
        {
            if (_timeoutCts is not null)
            {
                try { _timeoutCts.CancelAfter(Timeout.InfiniteTimeSpan); }
                catch (ObjectDisposedException) { }
            }
        }

        public async ValueTask<(ApiResponse Response, bool KeepAlive)> SendProbeAsync(Uri uri, ApiRequest request, CancellationToken ct)
        {
            long started = Stopwatch.GetTimestamp();
            bool isHead = request.Method == HttpMethod.Head, mayRepeat = SafeModePolicy.IsSafeHttpMethod(request.Method.Method);
            var wireBuf = EncodeProbeRequest(uri, request, out int wireLen, out bool requestClosed);
            CancellationToken opCt = BeginTimeout(request.Timeout, ct);
            try
            {
                // A connection the server has closed in the meantime can be read from. A request that must
                // not go out twice takes a new one then.
                if (!mayRepeat && _socket is { } kept && kept.Poll(0, SelectMode.SelectRead)) CloseConnection();
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    bool reused = _stream is not null;
                    _sawResponseBytes = false;
                    try
                    {
                        if (_stream is null) await ConnectAsync(opCt).ConfigureAwait(false);
                        await _stream!.WriteAsync(wireBuf.AsMemory(0, wireLen), opCt).ConfigureAwait(false);
                        var (status, reason, bodyBytes, closed) = await ReadResponseAsync(isHead, requestClosed, opCt).ConfigureAwait(false);
                        if (closed) CloseConnection();
                        var elapsed = Stopwatch.GetElapsedTime(started);
                        var resp = new ApiResponse
                        {
                            StatusCode = status,
                            ReasonPhrase = reason,
                            StreamedBytes = bodyBytes,
                            Elapsed = elapsed
                        };
                        return (resp, !closed);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        CloseConnection();
                        return (new ApiResponse
                        {
                            Elapsed = Stopwatch.GetElapsedTime(started),
                            Error = new ApiError(ApiErrorKind.None, "Request cancelled.")
                        }, false);
                    }
                    catch (OperationCanceledException)
                    {
                        CloseConnection();
                        return (new ApiResponse
                        {
                            Elapsed = Stopwatch.GetElapsedTime(started),
                            Error = new ApiError(ApiErrorKind.Timeout, "The request timed out.")
                        }, false);
                    }
                    catch (Exception ex)
                    {
                        CloseConnection();
                        if (reused && mayRepeat && attempt == 0 && !_sawResponseBytes && ex is IOException or SocketException)
                            continue;
                        return (new ApiResponse
                        {
                            Elapsed = Stopwatch.GetElapsedTime(started),
                            Error = ClassifyError(ex)
                        }, false);
                    }
                }
                return (new ApiResponse
                {
                    Elapsed = Stopwatch.GetElapsedTime(started),
                    Error = new ApiError(ApiErrorKind.Network, "Probe connection failed.")
                }, false);
            }
            finally
            {
                EndTimeout();
                ArrayPool<byte>.Shared.Return(wireBuf);
            }
        }

        private byte[] EncodeProbeRequest(Uri uri, ApiRequest request, out int length, out bool requestClosed)
        {
            var sb = new StringBuilder(256);
            sb.Append(request.Method.Method).Append(' ').Append(uri.PathAndQuery).Append(" HTTP/1.1\r\n");
            bool hasHost = false, hasConn = false, hasUa = false, hasCl = false;
            requestClosed = false;
            foreach (var h in request.Headers)
            {
                if (h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
                else if (h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                {
                    hasConn = true;
                    if (ContainsTokenOrdinalIgnoreCase(h.Value, "close")) requestClosed = true;
                }
                else if (h.Key.Equals("User-Agent", StringComparison.OrdinalIgnoreCase)) hasUa = true;
                else if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) hasCl = true;
                sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
            }
            if (!hasHost) sb.Append("Host: ").Append(_hostHeader).Append("\r\n");
            if (!hasUa) sb.Append("User-Agent: certapi\r\n");
            if (!hasConn) sb.Append("Connection: keep-alive\r\n");
            if (!hasCl && (request.Method == HttpMethod.Post || request.Method == HttpMethod.Put || request.Method == HttpMethod.Patch))
                sb.Append("Content-Length: 0\r\n");
            sb.Append("\r\n");

            int maxBytes = Encoding.UTF8.GetMaxByteCount(sb.Length);
            byte[] buf = ArrayPool<byte>.Shared.Rent(maxBytes);
            length = Encoding.UTF8.GetBytes(sb.ToString(), buf);
            return buf;
        }

        private static bool ContainsTokenOrdinalIgnoreCase(string list, string token)
        {
            foreach (var part in list.Split(','))
                if (part.Trim().Equals(token, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private ApiError ClassifyError(Exception ex)
        {
            if (ex is AuthenticationException)
            {
                var kind = _lastCertRejected
                    ? ApiErrorKind.ServerCertificateUntrusted
                    : (_cert is not null ? ApiErrorKind.CertificateRefused : ApiErrorKind.Network);
                return new ApiError(kind, ex.Message);
            }
            var sock = ex as SocketException ?? ex.InnerException as SocketException;
            if (sock is not null)
            {
                var kind = sock.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => ApiErrorKind.ConnectionRefused,
                    SocketError.ConnectionReset => ApiErrorKind.ConnectionReset,
                    SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData => ApiErrorKind.NameResolution,
                    _ => ApiErrorKind.Network
                };
                return new ApiError(kind, ex.Message, null, sock.SocketErrorCode);
            }
            return new ApiError(ApiErrorKind.Network, ex.Message);
        }

        private async Task ConnectAsync(CancellationToken ct)
        {
            using var connectCts = _transport.ConnectTimeout is { } cto && cto > TimeSpan.Zero
                ? CancellationTokenSource.CreateLinkedTokenSource(ct)
                : null;
            if (connectCts is not null) connectCts.CancelAfter(_transport.ConnectTimeout!.Value);
            CancellationToken dialCt = connectCts?.Token ?? ct;

            IPAddress[] addresses = await ResolveAddressesAsync(dialCt).ConfigureAwait(false);
            Socket? socket = null;
            Exception? lastErr = null;
            foreach (var addr in addresses)
            {
                var candidate = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await candidate.ConnectAsync(new IPEndPoint(addr, _port), dialCt).ConfigureAwait(false);
                    socket = candidate;
                    break;
                }
                catch (Exception ex)
                {
                    candidate.Dispose();
                    lastErr = ex;
                    if (dialCt.IsCancellationRequested) throw;
                }
            }
            if (socket is null)
                throw lastErr ?? new SocketException((int)SocketError.HostNotFound);

            Stream? stream = null;
            try
            {
                _lastCertRejected = false;
                stream = new NetworkStream(socket, ownsSocket: false);
                if (_scheme == "https")
                {
                    var ssl = new SslStream(stream, leaveInnerStreamOpen: false,
                        userCertificateValidationCallback: (_, cert, chain, errors) =>
                        {
                            if (_transport.IgnoreServerCertificateErrors || errors == SslPolicyErrors.None) return true;
                            bool trusted = false;
                            if (_trust is not null && cert is not null)
                            {
                                trusted = TrustContext.Run(chain, errors, () =>
                                {
                                    using var x2 = new X509Certificate2(cert);
                                    return _trust(x2);
                                });
                            }
                            if (!trusted) _lastCertRejected = true;
                            return trusted;
                        });
                    stream = ssl;
                    var authOpts = new SslClientAuthenticationOptions
                    {
                        TargetHost = _host,
                        ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    };
                    TlsPolicy.Apply(authOpts, _transport);
                    if (_cert is not null)
                        authOpts.ClientCertificates = new X509CertificateCollection { _cert };
                    await ssl.AuthenticateAsClientAsync(authOpts, dialCt).ConfigureAwait(false);
                }
                _socket = socket;
                _stream = stream;
                _bufPos = 0;
                _bufLen = 0;
            }
            catch
            {
                try { stream?.Dispose(); } catch { }
                socket.Dispose();
                throw;
            }
        }

        private async Task<IPAddress[]> ResolveAddressesAsync(CancellationToken ct)
        {
            string host = _host.Trim('[', ']');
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

        private enum BodyCompression { None, Gzip, Deflate, Brotli }

        private async ValueTask<(int Status, string? Reason, long BodyBytes, bool Closed)> ReadResponseAsync(bool isHead, bool requestClosed, CancellationToken ct)
        {
            if (_bufPos < _bufLen) _sawResponseBytes = true;
            for (int interim = 0; interim < MaxInterimResponses; interim++)
            {
                int headerEnd;
                while (true)
                {
                    headerEnd = _buf.AsSpan(_bufPos, _bufLen - _bufPos).IndexOf("\r\n\r\n"u8);
                    if (headerEnd >= 0) break;
                    if (_bufPos > 0)
                    {
                        int rem = _bufLen - _bufPos;
                        if (rem > 0) Buffer.BlockCopy(_buf, _bufPos, _buf, 0, rem);
                        _bufPos = 0;
                        _bufLen = rem;
                    }
                    if (_bufLen == _buf.Length) throw new IOException("Response header exceeded 64 KB buffer");
                    int n = await _stream!.ReadAsync(_buf.AsMemory(_bufLen), ct).ConfigureAwait(false);
                    if (n == 0) throw new IOException("Connection closed before response headers");
                    _sawResponseBytes = true;
                    _bufLen += n;
                }

                var headSpan = _buf.AsSpan(_bufPos, headerEnd);
                int status = ParseStatusLine(headSpan, out string? reason, out bool isHttp10);
                ParseFraming(headSpan, isHttp10, out long contentLength, out bool chunked, out bool closed, out BodyCompression compression);
                _bufPos += headerEnd + 4;

                if (status is >= 100 and < 200 and not 101)
                    continue;

                if (status == 101 || requestClosed) closed = true;

                long bodyBytes = 0;
                bool noBody = isHead || status is 101 or 204 or 304;
                if (!noBody)
                {
                    bool decompress = _transport.Decompress && compression != BodyCompression.None;
                    if (decompress)
                    {
                        bodyBytes = await DrainDecompressedBodyAsync(chunked, contentLength, compression, () => closed = true, ct).ConfigureAwait(false);
                    }
                    else if (chunked)
                    {
                        bodyBytes = await DrainChunkedAsync(ct).ConfigureAwait(false);
                    }
                    else if (contentLength >= 0)
                    {
                        await DrainFixedAsync(contentLength, ct).ConfigureAwait(false);
                        bodyBytes = contentLength;
                    }
                    else
                    {
                        bodyBytes = _bufLen - _bufPos;
                        _bufPos = _bufLen;
                        int n;
                        while ((n = await FillAsync(ct).ConfigureAwait(false)) > 0)
                        {
                            bodyBytes += n;
                            _bufPos = _bufLen;
                        }
                        closed = true;
                    }
                }

                // Unsolicited trailing bytes on a non-pipelined socket must not poison the pool.
                if (_bufPos < _bufLen) closed = true;
                return (status, reason, bodyBytes, closed);
            }
            throw new IOException("Too many interim 1xx responses.");
        }

        private async ValueTask<long> DrainDecompressedBodyAsync(
            bool chunked, long contentLength, BodyCompression compression, Action markClosed, CancellationToken ct)
        {
            // A hostile server must not get to choose how much memory a probe holds or how long it
            // spends inflating: the compressed body is kept only up to a cap (beyond it the probe
            // reports the wire length, as for a mislabeled encoding), and the decoded count stops
            // at its own cap, checking for cancellation (the probe's timeout) as it goes.
            using var compressed = new CappedBuffer(MaxBufferedCompressedBytes);
            if (chunked)
            {
                while (true)
                {
                    long size = await ReadChunkSizeAsync(ct).ConfigureAwait(false);
                    if (size == 0)
                    {
                        while (await SkipLineAsync(ct).ConfigureAwait(false) != 0) { }
                        break;
                    }
                    await CopyFixedToStreamAsync(size, compressed, ct).ConfigureAwait(false);
                    byte cr = await ReadByteAsync(ct).ConfigureAwait(false);
                    byte lf = await ReadByteAsync(ct).ConfigureAwait(false);
                    if (cr != '\r' || lf != '\n')
                        throw new IOException("Malformed chunk terminator (expected CRLF).");
                }
            }
            else if (contentLength >= 0)
            {
                await CopyFixedToStreamAsync(contentLength, compressed, ct).ConfigureAwait(false);
            }
            else
            {
                int avail = _bufLen - _bufPos;
                if (avail > 0) { compressed.Write(_buf, _bufPos, avail); _bufPos = _bufLen; }
                int n;
                while ((n = await FillAsync(ct).ConfigureAwait(false)) > 0)
                {
                    compressed.Write(_buf, 0, n);
                    _bufPos = _bufLen;
                }
                markClosed();
            }

            if (compressed.Total == 0) return 0;
            if (compressed.Overflowed) return compressed.Total;
            var buffered = compressed.Inner;
            buffered.Position = 0;
            byte[] scratch = ArrayPool<byte>.Shared.Rent(16_384);
            try
            {
                Stream decoder = compression switch
                {
                    BodyCompression.Gzip => new GZipStream(buffered, CompressionMode.Decompress, leaveOpen: true),
                    BodyCompression.Deflate => new ZLibStream(buffered, CompressionMode.Decompress, leaveOpen: true),
                    BodyCompression.Brotli => new BrotliStream(buffered, CompressionMode.Decompress, leaveOpen: true),
                    _ => buffered
                };
                using (decoder)
                {
                    long decoded = 0;
                    int r;
                    while (decoded < MaxDecodedBytes && (r = decoder.Read(scratch, 0, scratch.Length)) > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        decoded += r;
                    }
                    return decoded;
                }
            }
            // Brotli reports corrupt data as an InvalidOperationException.
            catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
            {
                // Fallback to raw wire length if the server mislabeled Content-Encoding.
                return compressed.Total;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(scratch);
            }
        }

        /// <summary>A write-only sink that keeps the first <c>cap</c> bytes in memory and only
        /// counts the rest.</summary>
        private sealed class CappedBuffer : Stream
        {
            private readonly long _cap;
            public CappedBuffer(long cap) => _cap = cap;
            public MemoryStream Inner { get; } = new();
            public long Total { get; private set; }
            public bool Overflowed { get; private set; }
            public override void Write(byte[] buffer, int offset, int count)
            {
                Total += count;
                if (Overflowed) return;
                if (Inner.Length + count > _cap) { Overflowed = true; Inner.SetLength(0); Inner.Capacity = 0; return; }
                Inner.Write(buffer, offset, count);
            }
            protected override void Dispose(bool disposing) { if (disposing) Inner.Dispose(); base.Dispose(disposing); }
            public override bool CanRead => false;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => Total;
            public override long Position { get => Total; set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
        }

        private async ValueTask CopyFixedToStreamAsync(long remaining, Stream dst, CancellationToken ct)
        {
            while (remaining > 0)
            {
                int avail = _bufLen - _bufPos;
                if (avail > 0)
                {
                    int take = (int)Math.Min(avail, remaining);
                    dst.Write(_buf, _bufPos, take);
                    _bufPos += take;
                    remaining -= take;
                    continue;
                }
                if (await FillAsync(ct).ConfigureAwait(false) == 0)
                    throw new IOException("Unexpected EOF reading fixed body");
            }
        }

        private async ValueTask DrainFixedAsync(long remaining, CancellationToken ct)
        {
            while (remaining > 0)
            {
                int avail = _bufLen - _bufPos;
                if (avail > 0)
                {
                    int take = (int)Math.Min(avail, remaining);
                    _bufPos += take;
                    remaining -= take;
                    continue;
                }
                if (await FillAsync(ct).ConfigureAwait(false) == 0)
                    throw new IOException("Unexpected EOF draining fixed body");
            }
        }

        private async ValueTask<long> DrainChunkedAsync(CancellationToken ct)
        {
            long decodedBytes = 0;
            while (true)
            {
                long size = await ReadChunkSizeAsync(ct).ConfigureAwait(false);
                if (size == 0)
                {
                    while (true)
                    {
                        int lineLen = await SkipLineAsync(ct).ConfigureAwait(false);
                        if (lineLen == 0) return decodedBytes;
                    }
                }
                await DrainFixedAsync(size, ct).ConfigureAwait(false);
                decodedBytes += size;
                byte cr = await ReadByteAsync(ct).ConfigureAwait(false);
                byte lf = await ReadByteAsync(ct).ConfigureAwait(false);
                if (cr != '\r' || lf != '\n')
                    throw new IOException("Malformed chunk terminator (expected CRLF).");
            }
        }

        private async ValueTask<byte> ReadByteAsync(CancellationToken ct)
        {
            if (_bufPos >= _bufLen && await FillAsync(ct).ConfigureAwait(false) == 0)
                throw new IOException("Unexpected EOF in chunked body.");
            return _buf[_bufPos++];
        }

        private async ValueTask<long> ReadChunkSizeAsync(CancellationToken ct)
        {
            long size = 0;
            bool inExt = false, sawDigit = false, sawTrailingWs = false, sawCr = false;
            int lineBytes = 0;
            while (true)
            {
                if (_bufPos >= _bufLen && await FillAsync(ct).ConfigureAwait(false) == 0)
                    throw new IOException("Unexpected EOF in chunk size");
                byte b = _buf[_bufPos++];
                if (++lineBytes > MaxChunkLineBytes)
                    throw new IOException("Chunk size line exceeded maximum length.");
                if (b == '\n')
                {
                    if (!sawDigit) throw new IOException("Invalid chunk size (no hex digits).");
                    return size;
                }
                if (sawCr) throw new IOException("Bare CR inside chunk size line.");
                if (b == '\r') { sawCr = true; continue; }
                if (b == ';') { inExt = true; continue; }
                if (inExt) continue;
                if (b is (byte)' ' or (byte)'\t') { if (sawDigit) sawTrailingWs = true; continue; }
                if (sawTrailingWs) throw new IOException("Invalid whitespace in chunk size.");
                int hex = b switch
                {
                    >= (byte)'0' and <= (byte)'9' => b - '0',
                    >= (byte)'a' and <= (byte)'f' => b - 'a' + 10,
                    >= (byte)'A' and <= (byte)'F' => b - 'A' + 10,
                    _ => -1
                };
                if (hex < 0) throw new IOException("Invalid character in chunk size.");
                if (size > (long.MaxValue - hex) >> 4) throw new IOException("Chunk size overflow.");
                size = (size << 4) | (uint)hex;
                sawDigit = true;
            }
        }

        private async ValueTask<int> SkipLineAsync(CancellationToken ct)
        {
            int count = 0;
            bool sawCr = false;
            while (true)
            {
                if (_bufPos >= _bufLen && await FillAsync(ct).ConfigureAwait(false) == 0)
                    throw new IOException("Unexpected EOF in chunk trailer");
                byte b = _buf[_bufPos++];
                if (b == '\n') return count;
                if (sawCr) throw new IOException("Bare CR inside chunk trailer line.");
                if (b == '\r') { sawCr = true; continue; }
                if (++count > 16_384) throw new IOException("Chunk trailer line exceeded limit.");
            }
        }

        private async ValueTask<int> FillAsync(CancellationToken ct)
        {
            _bufPos = 0;
            _bufLen = await _stream!.ReadAsync(_buf.AsMemory(), ct).ConfigureAwait(false);
            return _bufLen;
        }

        private static int ParseStatusLine(ReadOnlySpan<byte> head, out string? reason, out bool isHttp10)
        {
            int lineEnd = head.IndexOf((byte)'\n');
            var line = lineEnd < 0 ? head : head[..lineEnd];
            if (line.Length > 0 && line[^1] == '\r') line = line[..^1];
            if (line.Length < 12 || !line.StartsWith("HTTP/1."u8) || line[8] != (byte)' ' ||
                (line.Length > 12 && line[12] != (byte)' '))
                throw new IOException("Malformed HTTP/1.x status line.");
            isHttp10 = line[7] == (byte)'0';
            if (line[7] is not ((byte)'0' or (byte)'1'))
                throw new IOException("Unsupported HTTP version in status line.");
            byte d1 = line[9], d2 = line[10], d3 = line[11];
            if (d1 is < (byte)'0' or > (byte)'9' || d2 is < (byte)'0' or > (byte)'9' || d3 is < (byte)'0' or > (byte)'9')
                throw new IOException("Malformed HTTP status code.");
            reason = line.Length > 13 ? Encoding.ASCII.GetString(line[13..]) : "";
            return (d1 - '0') * 100 + (d2 - '0') * 10 + (d3 - '0');
        }

        private static void ParseFraming(
            ReadOnlySpan<byte> head, bool isHttp10,
            out long contentLength, out bool chunked, out bool closed, out BodyCompression compression)
        {
            contentLength = -1;
            chunked = false;
            compression = BodyCompression.None;
            bool sawKeepAlive = false, sawClose = false;
            bool sawTransferEncoding = false;
            int chunkedCount = 0;
            bool lastTokenWasChunked = false;
            int pos = head.IndexOf((byte)'\n');
            if (pos < 0) { closed = isHttp10; return; }
            pos++;
            while (pos < head.Length)
            {
                int nl = head[pos..].IndexOf((byte)'\n');
                var line = nl < 0 ? head[pos..] : head.Slice(pos, nl);
                pos = nl < 0 ? head.Length : pos + nl + 1;
                if (line.Length > 0 && line[^1] == '\r') line = line[..^1];
                int colon = line.IndexOf((byte)':');
                if (colon <= 0) continue;
                var name = line[..colon];
                var val = TrimOws(line[(colon + 1)..]);
                if (AsciiEquals(name, "Content-Length"u8))
                {
                    long cl = ParseStrictContentLength(val);
                    if (contentLength >= 0 && contentLength != cl)
                        throw new IOException("Conflicting Content-Length headers.");
                    contentLength = cl;
                }
                else if (AsciiEquals(name, "Transfer-Encoding"u8))
                {
                    sawTransferEncoding = true;
                    int ti = 0;
                    while (ti < val.Length)
                    {
                        int comma = val[ti..].IndexOf((byte)',');
                        var tok = TrimOws(comma < 0 ? val[ti..] : val.Slice(ti, comma));
                        if (tok.Length > 0)
                        {
                            bool isChunk = AsciiEquals(tok, "chunked"u8);
                            if (isChunk) chunkedCount++;
                            lastTokenWasChunked = isChunk;
                        }
                        if (comma < 0) break;
                        ti += comma + 1;
                    }
                }
                else if (AsciiEquals(name, "Content-Encoding"u8))
                {
                    if (AsciiEquals(val, "gzip"u8) || AsciiEquals(val, "x-gzip"u8)) compression = BodyCompression.Gzip;
                    else if (AsciiEquals(val, "deflate"u8)) compression = BodyCompression.Deflate;
                    else if (AsciiEquals(val, "br"u8)) compression = BodyCompression.Brotli;
                }
                else if (AsciiEquals(name, "Connection"u8))
                {
                    if (AsciiContainsToken(val, "close"u8)) sawClose = true;
                    if (AsciiContainsToken(val, "keep-alive"u8)) sawKeepAlive = true;
                }
            }
            if (sawTransferEncoding)
            {
                if (contentLength >= 0) sawClose = true; // RFC 9112 §6.3: both TE and CL present
                contentLength = -1;
                chunked = chunkedCount == 1 && lastTokenWasChunked;
                if (!chunked) sawClose = true; // non-chunked TE drains to EOF
            }
            closed = sawClose || (isHttp10 && !sawKeepAlive);
        }

        private static ReadOnlySpan<byte> TrimOws(ReadOnlySpan<byte> s)
        {
            int start = 0, end = s.Length;
            while (start < end && (s[start] == ' ' || s[start] == '\t')) start++;
            while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) end--;
            return s.Slice(start, end - start);
        }

        private static long ParseStrictContentLength(ReadOnlySpan<byte> val)
        {
            if (val.Length == 0) throw new IOException("Empty Content-Length header.");
            long cl = 0;
            foreach (byte c in val)
            {
                if (c is < (byte)'0' or > (byte)'9') throw new IOException("Invalid Content-Length header.");
                int d = c - '0';
                if (cl > (long.MaxValue - d) / 10) throw new IOException("Content-Length overflow.");
                cl = cl * 10 + d;
            }
            return cl;
        }

        private static bool AsciiEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                byte ca = a[i] is >= (byte)'A' and <= (byte)'Z' ? (byte)(a[i] | 0x20) : a[i];
                byte cb = b[i] is >= (byte)'A' and <= (byte)'Z' ? (byte)(b[i] | 0x20) : b[i];
                if (ca != cb) return false;
            }
            return true;
        }

        private static bool AsciiContainsToken(ReadOnlySpan<byte> list, ReadOnlySpan<byte> token)
        {
            int i = 0;
            while (i < list.Length)
            {
                int comma = list[i..].IndexOf((byte)',');
                var part = TrimOws(comma < 0 ? list[i..] : list.Slice(i, comma));
                if (AsciiEquals(part, token)) return true;
                if (comma < 0) break;
                i += comma + 1;
            }
            return false;
        }

        private void CloseConnection()
        {
            try { _stream?.Dispose(); } catch { }
            try { _socket?.Dispose(); } catch { }
            _stream = null;
            _socket = null;
            _bufPos = 0;
            _bufLen = 0;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            CloseConnection();
            _outerReg.Dispose();
            _timeoutCts?.Dispose();
            _timeoutCts = null;
            ArrayPool<byte>.Shared.Return(_buf);
        }
    }
}
