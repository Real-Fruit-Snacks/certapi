using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>Zero-allocation-per-request pooled HTTP/1.1 bench worker over raw <see cref="Socket"/>
/// and <see cref="SslStream"/> (with full Windows certificate-store mTLS support). Pre-encodes the
/// request once and drains responses into a rented <see cref="ArrayPool{T}"/> buffer without
/// allocating <see cref="System.Net.Http.HttpRequestMessage"/> or header dictionaries per hit.</summary>
internal sealed class RawHttpBenchWorker : IDisposable
{
    private const int MaxChunkLineBytes = 1024;
    private const int MaxInterimResponses = 16;
    public const int MaxPipelineDepth = 64;
    private static readonly SearchValues<char> TokenChars =
        SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&'*+-.^_`|~");

    private readonly Uri _uri;
    private readonly byte[] _wireRequest;
    private readonly int _pipelineDepth;
    private readonly byte[]? _pipelinedWireRequest;
    private readonly X509Certificate2? _cert;
    private readonly TransportOptions _transport;
    private readonly Func<X509Certificate2?, bool>? _trust;
    private readonly bool _isHead;
    private readonly bool _mayRepeat;
    private readonly TimeSpan _requestTimeout;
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

    public static bool CanHandle(ApiRequest request, TransportOptions transport)
    {
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        if (request.Parts is { Count: > 0 } || request.RequestBodyFilePath is not null) return false;
        if (request.WindowsAuth is not null || request.AwsSigV4 is not null || request.Hmac is not null) return false;
        if (transport.FollowRedirects) return false;
        if (transport.Offline) return false;
        if (ApiClient.ProxyWillBeUsed(request.Url, transport)) return false;
        if (transport.Version is HttpVersionMode.Http2 or HttpVersionMode.Http3) return false;
        if (transport.UnixSocket is not null || transport.NamedPipe is not null) return false;
        if (transport.ConnectTo is { Count: > 0 } || transport.Resolve is { Count: > 0 }) return false;
        if (transport.LocalAddress is not null || transport.PinnedPublicKeys is { Count: > 0 }) return false;
        if (transport.ExtraRoots is { Count: > 0 } || transport.Revocation != RevocationMode.None) return false;
        if (transport.Retries > 0) return false;
        if (!ValidateWireInputs(uri, request)) return false;
        return true;
    }

    public RawHttpBenchWorker(ApiRequest request, X509Certificate2? cert, TransportOptions transport, Func<X509Certificate2?, bool>? trust, int pipelineDepth = 1)
    {
        _uri = new Uri(request.Url);
        _cert = cert;
        _transport = transport;
        _trust = trust;
        _isHead = request.Method == System.Net.Http.HttpMethod.Head;
        _mayRepeat = SafeModePolicy.IsSafeHttpMethod(request.Method.Method);
        _requestTimeout = request.Timeout;
        _wireRequest = BuildWireRequest(_uri, request);
        _pipelineDepth = Math.Clamp(pipelineDepth, 1, MaxPipelineDepth);
        if (_pipelineDepth > 1)
        {
            int totalBytes = checked(_wireRequest.Length * _pipelineDepth);
            _pipelinedWireRequest = new byte[totalBytes];
            for (int i = 0; i < _pipelineDepth; i++)
                Buffer.BlockCopy(_wireRequest, 0, _pipelinedWireRequest, i * _wireRequest.Length, _wireRequest.Length);
        }
    }

    private static bool IsTokenChar(char c) => TokenChars.Contains(c);

    private static bool IsSafeHeaderValue(string value)
    {
        foreach (char c in value)
        {
            if (c == '\t') continue;
            if (c < 0x20 || c > 0x7E) return false;
        }
        return true;
    }

    private static bool IsSafeToken(string token)
    {
        if (string.IsNullOrEmpty(token)) return false;
        foreach (char c in token)
            if (!IsTokenChar(c)) return false;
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
        {
            if (!IsSafeToken(h.Key) || !IsSafeHeaderValue(h.Value)) return false;
        }
        if (request.ContentType is { Length: > 0 } ct && !IsSafeHeaderValue(ct)) return false;
        return true;
    }

    private static byte[] BuildWireRequest(Uri uri, ApiRequest request)
    {
        if (!ValidateWireInputs(uri, request))
            throw new ArgumentException("Request contains invalid HTTP/1.1 header, method, or target characters.");

        byte[] bodyBytes = request.BodyBytes
            ?? (request.Body is not null ? Encoding.UTF8.GetBytes(request.Body) : Array.Empty<byte>());
        var sb = new StringBuilder(512);
        sb.Append(request.Method.Method).Append(' ').Append(uri.PathAndQuery).Append(" HTTP/1.1\r\n");
        bool hasHost = false, hasConn = false, hasContentType = false, hasContentLength = false, hasUserAgent = false;
        foreach (var h in request.Headers)
        {
            if (h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            else if (h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase)) hasConn = true;
            else if (h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) hasContentType = true;
            else if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) hasContentLength = true;
            else if (h.Key.Equals("User-Agent", StringComparison.OrdinalIgnoreCase)) hasUserAgent = true;
            sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        }
        if (!hasHost)
        {
            string host = uri.IdnHost.Contains(':') && !uri.IdnHost.StartsWith('[') ? $"[{uri.IdnHost}]" : uri.IdnHost;
            sb.Append("Host: ").Append(uri.IsDefaultPort ? host : $"{host}:{uri.Port}").Append("\r\n");
        }
        if (!hasUserAgent) sb.Append("User-Agent: certapi\r\n");
        if (!hasConn) sb.Append("Connection: keep-alive\r\n");
        if (bodyBytes.Length > 0)
        {
            if (!hasContentType && !string.IsNullOrEmpty(request.ContentType))
                sb.Append("Content-Type: ").Append(request.ContentType).Append("\r\n");
            if (!hasContentLength)
                sb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
        }
        else if (request.Method == System.Net.Http.HttpMethod.Post || request.Method == System.Net.Http.HttpMethod.Put)
        {
            if (!hasContentLength) sb.Append("Content-Length: 0\r\n");
        }
        sb.Append("\r\n");
        byte[] head = Encoding.UTF8.GetBytes(sb.ToString());
        if (bodyBytes.Length == 0) return head;
        byte[] full = new byte[head.Length + bodyBytes.Length];
        Buffer.BlockCopy(head, 0, full, 0, head.Length);
        Buffer.BlockCopy(bodyBytes, 0, full, head.Length, bodyBytes.Length);
        return full;
    }

    private CancellationToken BeginRequestTimeout(CancellationToken outerCt)
    {
        if (_requestTimeout <= TimeSpan.Zero || _requestTimeout == Timeout.InfiniteTimeSpan)
            return outerCt;

        if (_timeoutCts is null || !_timeoutCts.TryReset())
        {
            _outerReg.Dispose();
            _timeoutCts?.Dispose();
            _timeoutCts = new CancellationTokenSource();
            _registeredOuterCt = outerCt;
            _outerReg = outerCt.CanBeCanceled
                ? outerCt.UnsafeRegister(static s => ((CancellationTokenSource)s!).Cancel(), _timeoutCts)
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
                ? outerCt.UnsafeRegister(static s => ((CancellationTokenSource)s!).Cancel(), _timeoutCts)
                : default;
        }

        _timeoutCts.CancelAfter(_requestTimeout);
        return _timeoutCts.Token;
    }

    private void EndRequestTimeout()
    {
        if (_timeoutCts is not null)
        {
            try { _timeoutCts.CancelAfter(Timeout.InfiniteTimeSpan); }
            catch (ObjectDisposedException) { }
        }
    }

    public async ValueTask<(double Ms, int? Status, string? ErrorKind, bool Ok, bool Closed)?> SendOnceAsync(CancellationToken ct)
    {
        long started = Stopwatch.GetTimestamp();
        CancellationToken opCt = BeginRequestTimeout(ct);
        try
        {
            // A connection the server has closed in the meantime can be read from. A request that must
            // not go out twice takes a new one then.
            if (!_mayRepeat && _socket is { } kept && kept.Poll(0, SelectMode.SelectRead)) CloseConnection();
            for (int attempt = 0; attempt < 2; attempt++)
            {
                bool reused = _stream is not null;
                _sawResponseBytes = false;
                try
                {
                    if (_stream is null) await ConnectAsync(opCt).ConfigureAwait(false);
                    await _stream!.WriteAsync(_wireRequest, opCt).ConfigureAwait(false);
                    var (status, closed) = await ReadResponseAsync(opCt).ConfigureAwait(false);
                    if (closed) CloseConnection();
                    double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    return (ms, status, null, status is >= 200 and < 400, closed);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    CloseConnection();
                    return null;
                }
                catch (OperationCanceledException)
                {
                    CloseConnection();
                    double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    return (ms, null, nameof(ApiErrorKind.Timeout), false, false);
                }
                catch (Exception ex)
                {
                    CloseConnection();
                    // Only reconnect once if a stale keep-alive socket broke BEFORE sending back any
                    // response bytes (never replay a request after a partial response was observed, nor one
                    // the server may have carried out without an answer).
                    if (reused && _mayRepeat && attempt == 0 && !_sawResponseBytes && ex is IOException or SocketException)
                        continue;
                    double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    return (ms, null, ClassifyError(ex), false, false);
                }
            }
            return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, nameof(ApiErrorKind.Network), false, false);
        }
        finally
        {
            EndRequestTimeout();
        }
    }

    /// <summary>Sends <paramref name="batchSize"/> pipelined HTTP/1.1 idempotent requests in a single
    /// write syscall and drains responses in FIFO order. Handles stale-socket retry before response
    /// bytes and mid-pipeline <c>Connection: close</c> replay cleanly without exceeding
    /// <paramref name="batchSize"/> reconnects. Returns <c>false</c> when cancelled by the caller.</summary>
    public async ValueTask<bool> SendBatchAsync(
        int batchSize,
        List<(double Ms, int? Status, string? ErrorKind, bool Ok, bool Closed)> results,
        CancellationToken ct)
    {
        results.Clear();
        int remaining = Math.Clamp(batchSize, 1, _pipelineDepth);
        if (remaining == 1)
        {
            var single = await SendOnceAsync(ct).ConfigureAwait(false);
            if (single is null) return false;
            results.Add(single.Value);
            return true;
        }

        int maxRounds = remaining + 1; // at most 1 stale-socket retry + 1 round per Connection: close
        for (int round = 0; remaining > 0 && round < maxRounds; round++)
        {
            long started = Stopwatch.GetTimestamp();
            CancellationToken opCt = BeginRequestTimeout(ct);
            bool reused = _stream is not null;
            _sawResponseBytes = false;
            int completedInRound = 0;
            try
            {
                if (_stream is null) await ConnectAsync(opCt).ConfigureAwait(false);
                ReadOnlyMemory<byte> payload = remaining == 1
                    ? _wireRequest
                    : _pipelinedWireRequest!.AsMemory(0, _wireRequest.Length * remaining);
                await _stream!.WriteAsync(payload, opCt).ConfigureAwait(false);

                for (int k = 0; k < remaining; k++)
                {
                    if (k > 0 && _timeoutCts is not null && !_timeoutCts.IsCancellationRequested)
                        _timeoutCts.CancelAfter(_requestTimeout);
                    var (status, closed) = await ReadResponseAsync(opCt).ConfigureAwait(false);
                    double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    results.Add((ms, status, null, status is >= 200 and < 400, closed));
                    completedInRound++;
                    if (closed)
                    {
                        CloseConnection();
                        break;
                    }
                }
                remaining -= completedInRound;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                CloseConnection();
                return false;
            }
            catch (OperationCanceledException)
            {
                CloseConnection();
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                int left = remaining - completedInRound;
                for (int i = 0; i < left; i++)
                    results.Add((ms, null, nameof(ApiErrorKind.Timeout), false, false));
                return true;
            }
            catch (Exception ex)
            {
                CloseConnection();
                if (reused && completedInRound == 0 && !_sawResponseBytes && ex is IOException or SocketException)
                    continue;
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                string errKind = ClassifyError(ex);
                int left = remaining - completedInRound;
                for (int i = 0; i < left; i++)
                    results.Add((ms, null, errKind, false, false));
                return true;
            }
            finally
            {
                EndRequestTimeout();
            }
        }
        return true;
    }

    private string ClassifyError(Exception ex)
    {
        if (ex is AuthenticationException)
            return _lastCertRejected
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
                await candidate.ConnectAsync(new IPEndPoint(addr, _uri.Port), dialCt).ConfigureAwait(false);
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
            if (_uri.Scheme == "https")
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
                    TargetHost = string.IsNullOrWhiteSpace(_transport.Sni) ? _uri.IdnHost : _transport.Sni,
                    EnabledSslProtocols = _transport.MinTls == TlsFloor.Tls13
                        ? SslProtocols.Tls13
                        : SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };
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

    private async ValueTask<(int Status, bool Closed)> ReadResponseAsync(CancellationToken ct)
    {
        if (_bufPos < _bufLen) _sawResponseBytes = true;
        for (int interim = 0; interim < MaxInterimResponses; interim++)
        {
            int headerEnd;
            while (true)
            {
                headerEnd = IndexOfHeaderEnd(_buf.AsSpan(_bufPos, _bufLen - _bufPos));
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
            int status = ParseStatusLine(headSpan, out bool isHttp10);
            ParseFraming(headSpan, isHttp10, out long contentLength, out bool chunked, out bool closed);
            _bufPos += headerEnd + 4;

            // Skip interim 1xx informational responses (100 Continue, 102, 103 Early Hints) and
            // continue reading the final response on the same stream.
            if (status is >= 100 and < 200 and not 101)
                continue;

            // 101 Switching Protocols upgrades the socket off HTTP/1.1, so it must never be reused.
            if (status == 101) closed = true;

            bool noBody = _isHead || status is 101 or 204 or 304;
            if (!noBody)
            {
                if (chunked)
                    await DrainChunkedAsync(ct).ConfigureAwait(false);
                else if (contentLength >= 0)
                    await DrainFixedAsync(contentLength, ct).ConfigureAwait(false);
                else
                {
                    // No Content-Length and not chunked: drain until EOF.
                    while (await FillAsync(ct).ConfigureAwait(false) > 0) _bufPos = _bufLen;
                    closed = true;
                }
            }
            return (status, closed);
        }
        throw new IOException("Too many interim 1xx responses.");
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
            int read = await FillAsync(ct).ConfigureAwait(false);
            if (read == 0) throw new IOException("Unexpected EOF draining fixed body");
        }
    }

    private async ValueTask DrainChunkedAsync(CancellationToken ct)
    {
        while (true)
        {
            long size = await ReadChunkSizeAsync(ct).ConfigureAwait(false);
            if (size == 0)
            {
                // Drain trailing headers until empty line (\r\n).
                while (true)
                {
                    int lineLen = await SkipLineAsync(ct).ConfigureAwait(false);
                    if (lineLen == 0) return;
                }
            }
            await DrainFixedAsync(size, ct).ConfigureAwait(false);
            // Every chunk payload must be terminated by CRLF.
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
        bool inExt = false;
        bool sawDigit = false;
        bool sawTrailingWs = false;
        bool sawCr = false;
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
            count++;
            if (count > 16_384) throw new IOException("Chunk trailer line exceeded limit.");
        }
    }

    private async ValueTask<int> FillAsync(CancellationToken ct)
    {
        _bufPos = 0;
        _bufLen = await _stream!.ReadAsync(_buf.AsMemory(), ct).ConfigureAwait(false);
        return _bufLen;
    }

    private static int IndexOfHeaderEnd(ReadOnlySpan<byte> span) =>
        span.IndexOf("\r\n\r\n"u8);

    private static int ParseStatusLine(ReadOnlySpan<byte> head, out bool isHttp10)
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
        return (d1 - '0') * 100 + (d2 - '0') * 10 + (d3 - '0');
    }

    private static void ParseFraming(ReadOnlySpan<byte> head, bool isHttp10, out long contentLength, out bool chunked, out bool closed)
    {
        contentLength = -1;
        chunked = false;
        bool sawKeepAlive = false;
        bool sawClose = false;
        int pos = head.IndexOf((byte)'\n');
        if (pos < 0) { closed = isHttp10; return; }
        pos++;
        while (pos < head.Length)
        {
            int nl = head.Slice(pos).IndexOf((byte)'\n');
            var line = nl < 0 ? head.Slice(pos) : head.Slice(pos, nl);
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
            else if (AsciiEquals(name, "Transfer-Encoding"u8) && AsciiContainsToken(val, "chunked"u8))
            {
                chunked = true;
            }
            else if (AsciiEquals(name, "Connection"u8))
            {
                if (AsciiContainsToken(val, "close"u8)) sawClose = true;
                if (AsciiContainsToken(val, "keep-alive"u8)) sawKeepAlive = true;
            }
        }
        // RFC 9112: Transfer-Encoding takes precedence over Content-Length.
        if (chunked) contentLength = -1;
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
            if (c is < (byte)'0' or > (byte)'9')
                throw new IOException("Invalid character in Content-Length header.");
            int d = c - '0';
            if (cl > (long.MaxValue - d) / 10)
                throw new IOException("Content-Length overflow.");
            cl = cl * 10 + d;
        }
        return cl;
    }

    private static byte AsciiLower(byte b) => b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b | 0x20) : b;

    private static bool AsciiEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++)
            if (AsciiLower(a[i]) != AsciiLower(b[i])) return false;
        return true;
    }

    private static bool AsciiContainsToken(ReadOnlySpan<byte> list, ReadOnlySpan<byte> token)
    {
        int i = 0;
        while (i < list.Length)
        {
            int comma = list.Slice(i).IndexOf((byte)',');
            var part = TrimOws(comma < 0 ? list.Slice(i) : list.Slice(i, comma));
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
