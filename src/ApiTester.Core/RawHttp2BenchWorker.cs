using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>High-throughput multiplexed HTTP/2 (<c>h2</c> over TLS ALPN and prior-knowledge <c>h2c</c>
/// over plain TCP) raw bench connection worker. Serializes frame writes with <see cref="SemaphoreSlim"/>,
/// runs a dedicated background frame reader with connection and stream <c>WINDOW_UPDATE</c> replenishment
/// (preventing 65,535-byte flow-control deadlocks), handles <c>SETTINGS</c>/<c>PING</c> ACKs and
/// <c>GOAWAY</c> connection rollover, and reuses <see cref="Http2GatewayServer.HpackDecoder"/> (with
/// full RFC 7541 Huffman decoding and <c>SETTINGS_HEADER_TABLE_SIZE=0</c>).</summary>
internal sealed class RawHttp2BenchWorker : IDisposable
{
    private const int DefaultMaxFrameSize = 16_384;
    private const int ReceiveWindowBytes = 1_048_576; // 1 MiB receive window
    private const int WindowReplenishThreshold = 16_384;
    private const int MaxHeaderBlockBytes = 64 * 1024;

    private static readonly byte[] ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();

    private readonly Uri _uri;
    private readonly byte[] _encodedHeaders;
    private readonly byte[] _bodyBytes;
    private readonly X509Certificate2? _cert;
    private readonly TransportOptions _transport;
    private readonly Func<X509Certificate2?, bool>? _trust;
    private readonly TimeSpan _requestTimeout;

    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<int, PendingStream> _pending = new();

    private Socket? _socket;
    private Stream? _stream;
    private CancellationTokenSource? _connCts;
    private Task? _readerTask;
    private int _nextStreamId = -1; // incremented by +2 -> 1, 3, 5...
    private int _peerMaxFrameSize = DefaultMaxFrameSize;
    private volatile bool _connected;
    private volatile bool _draining;
    private volatile bool _lastCertRejected;
    private volatile bool _disposed;

    private sealed class PendingStream
    {
        public readonly TaskCompletionSource<StreamOutcome> Tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int? StatusCode;
        public int ReceivedDataBytes;
    }

    private readonly record struct StreamOutcome(int? Status, string? ErrorKind, bool Ok, bool Closed);

    public static bool CanHandle(ApiRequest request, TransportOptions transport)
    {
        if (transport.Version != HttpVersionMode.Http2) return false;
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        if (request.Parts is { Count: > 0 } || request.RequestBodyFilePath is not null) return false;
        if (request.WindowsAuth is not null || request.AwsSigV4 is not null || request.Hmac is not null) return false;
        if (transport.FollowRedirects || transport.Offline) return false;
        if (ApiClient.ProxyWillBeUsed(request.Url, transport)) return false;
        if (transport.UnixSocket is not null || transport.NamedPipe is not null) return false;
        if (transport.ConnectTo is { Count: > 0 } || transport.Resolve is { Count: > 0 }) return false;
        if (transport.LocalAddress is not null || transport.PinnedPublicKeys is { Count: > 0 }) return false;
        if (transport.ExtraRoots is { Count: > 0 } || transport.Revocation != RevocationMode.None) return false;
        if (transport.Retries > 0) return false;
        if (!ValidateRequest(uri, request)) return false;
        return true;
    }

    private static bool ValidateRequest(Uri uri, ApiRequest request)
    {
        if (string.IsNullOrEmpty(request.Method.Method)) return false;
        foreach (char c in request.Method.Method)
            if (c <= 0x20 || c > 0x7E) return false;
        foreach (char c in uri.PathAndQuery)
            if (c <= 0x20 || c > 0x7E) return false;
        foreach (var h in request.Headers)
        {
            if (string.IsNullOrEmpty(h.Key)) return false;
            foreach (char c in h.Key) if (c <= 0x20 || c > 0x7E || c == ':') return false;
            foreach (char c in h.Value) if (c != '\t' && (c < 0x20 || c > 0x7E)) return false;
        }
        return true;
    }

    public RawHttp2BenchWorker(
        ApiRequest request,
        X509Certificate2? cert,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trust)
    {
        _uri = new Uri(request.Url);
        _cert = cert;
        _transport = transport;
        _trust = trust;
        _requestTimeout = request.Timeout;
        _bodyBytes = request.BodyBytes
            ?? (request.Body is not null ? Encoding.UTF8.GetBytes(request.Body) : Array.Empty<byte>());
        _encodedHeaders = BuildEncodedHeaders(_uri, request, _bodyBytes.Length);
    }

    private static byte[] BuildEncodedHeaders(Uri uri, ApiRequest request, int bodyLen)
    {
        string host = uri.IdnHost.Contains(':') && !uri.IdnHost.StartsWith('[') ? $"[{uri.IdnHost}]" : uri.IdnHost;
        string authority = uri.IsDefaultPort ? host : $"{host}:{uri.Port}";
        var list = new List<KeyValuePair<string, string>>(request.Headers.Count + 6)
        {
            new(":method", request.Method.Method),
            new(":scheme", uri.Scheme),
            new(":authority", authority),
            new(":path", string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery)
        };
        bool hasUa = false, hasCt = false;
        foreach (var h in request.Headers)
        {
            string k = h.Key.ToLowerInvariant();
            if (k is "host" or "connection" or "keep-alive" or "proxy-connection" or "transfer-encoding" or "upgrade")
                continue;
            if (k == "user-agent") hasUa = true;
            else if (k == "content-type") hasCt = true;
            list.Add(new(k, h.Value));
        }
        if (!hasUa) list.Add(new("user-agent", "certapi"));
        if (bodyLen > 0)
        {
            if (!hasCt && !string.IsNullOrEmpty(request.ContentType))
                list.Add(new("content-type", request.ContentType));
            list.Add(new("content-length", bodyLen.ToString(CultureInfo.InvariantCulture)));
        }
        return Http2GatewayServer.HpackEncoder.Encode(list);
    }

    public async ValueTask<(double Ms, int? Status, string? ErrorKind, bool Ok, bool Closed)?> SendOnceAsync(CancellationToken ct)
    {
        long started = Stopwatch.GetTimestamp();
        using var reqCts = _requestTimeout > TimeSpan.Zero && _requestTimeout != Timeout.InfiniteTimeSpan
            ? CancellationTokenSource.CreateLinkedTokenSource(ct)
            : null;
        if (reqCts is not null) reqCts.CancelAfter(_requestTimeout);
        var token = reqCts?.Token ?? ct;

        for (int attempt = 0; attempt < 2; attempt++)
        {
            bool reusedExisting = _connected && !_draining;
            int streamId = 0;
            try
            {
                var stream = await EnsureConnectedAsync(token).ConfigureAwait(false);
                if (stream is null)
                {
                    return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null,
                        _lastCertRejected ? "Certificate" : "Connection", false, false);
                }

                var pending = new PendingStream();
                bool hasBody = _bodyBytes.Length > 0;

                bool writeLockHeld = false;
                await _writeLock.WaitAsync(token).ConfigureAwait(false);
                writeLockHeld = true;
                try
                {
                    if (!_connected || _draining || !ReferenceEquals(stream, _stream))
                    {
                        writeLockHeld = false;
                        _writeLock.Release();
                        stream = await EnsureConnectedAsync(token).ConfigureAwait(false);
                        if (stream is null)
                            return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "Connection", false, false);
                        reusedExisting = false;
                        await _writeLock.WaitAsync(token).ConfigureAwait(false);
                        writeLockHeld = true;
                    }

                    streamId = Interlocked.Add(ref _nextStreamId, 2);
                    if (streamId < 0)
                    {
                        _draining = true;
                        if (attempt == 0) { ResetConnection(); continue; }
                        return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "Connection", false, true);
                    }

                    _pending[streamId] = pending;

                    int maxFrame = Math.Max(DefaultMaxFrameSize, _peerMaxFrameSize);
                    int hOff = 0;
                    bool first = true;
                    while (hOff < _encodedHeaders.Length || first)
                    {
                        int chunk = Math.Min(maxFrame, _encodedHeaders.Length - hOff);
                        bool endHeaders = (hOff + chunk) >= _encodedHeaders.Length;
                        byte flags = 0;
                        if (first && !hasBody) flags |= 0x01; // END_STREAM
                        if (endHeaders) flags |= 0x04;         // END_HEADERS
                        byte frameType = first ? (byte)0x01 : (byte)0x09; // HEADERS or CONTINUATION
                        await WriteFrameLockedAsync(stream, frameType, flags, streamId, _encodedHeaders.AsMemory(hOff, chunk), token).ConfigureAwait(false);
                        hOff += chunk;
                        first = false;
                    }

                    if (hasBody)
                    {
                        int bOff = 0;
                        while (bOff < _bodyBytes.Length)
                        {
                            int chunk = Math.Min(maxFrame, _bodyBytes.Length - bOff);
                            bool endStream = (bOff + chunk) >= _bodyBytes.Length;
                            await WriteFrameLockedAsync(stream, 0x00, endStream ? (byte)0x01 : (byte)0x00,
                                streamId, _bodyBytes.AsMemory(bOff, chunk), token).ConfigureAwait(false);
                            bOff += chunk;
                        }
                    }
                    await stream.FlushAsync(token).ConfigureAwait(false);
                }
                finally
                {
                    if (writeLockHeld) _writeLock.Release();
                }

                var outcome = await pending.Tcs.Task.WaitAsync(token).ConfigureAwait(false);
                // RFC 9113 §6.8: streams rejected via GOAWAY (streamId > lastStreamId) or closed on
                // a draining/stale pooled connection were never processed and safely roll over once.
                if (attempt == 0 && (outcome.ErrorKind == "GoAway" || (reusedExisting && outcome.ErrorKind == "Connection")))
                {
                    ResetConnection();
                    continue;
                }
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                return (ms, outcome.Status, outcome.ErrorKind, outcome.Ok, outcome.Closed);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                if (streamId > 0) _pending.TryRemove(streamId, out _);
                return null;
            }
            catch (OperationCanceledException)
            {
                if (streamId > 0) _pending.TryRemove(streamId, out _);
                return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "Timeout", false, false);
            }
            catch (AuthenticationException)
            {
                if (streamId > 0) _pending.TryRemove(streamId, out _);
                ResetConnection();
                return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null,
                    _lastCertRejected ? "Certificate" : "Tls", false, false);
            }
            catch (Exception ex) when (ex is IOException or SocketException)
            {
                if (streamId > 0) _pending.TryRemove(streamId, out _);
                ResetConnection();
                if (attempt == 0 && reusedExisting) continue;
                return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "Connection", false, false);
            }
            catch (Exception ex)
            {
                if (streamId > 0) _pending.TryRemove(streamId, out _);
                ResetConnection();
                return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, ex.GetType().Name, false, false);
            }
        }
        return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "Connection", false, false);
    }

    private async Task<Stream?> EnsureConnectedAsync(CancellationToken ct)
    {
        if (_connected && !_draining && _stream is { } existing) return existing;

        await _connectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_connected && !_draining && _stream is { } existing2) return existing2;
            ResetConnectionCore();

            _lastCertRejected = false;
            var sock = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await sock.ConnectAsync(_uri.IdnHost, _uri.Port, ct).ConfigureAwait(false);
                Stream stream = new NetworkStream(sock, ownsSocket: false);

                if (_uri.Scheme == "https")
                {
                    var ssl = new SslStream(stream, leaveInnerStreamOpen: false, (_, serverCert, chain, errors) =>
                    {
                        if (_transport.IgnoreServerCertificateErrors) return true;
                        if (errors == SslPolicyErrors.None) return true;
                        if (_trust is not null && serverCert is not null)
                        {
                            using var x509 = new X509Certificate2(serverCert);
                            if (_trust(x509)) return true;
                        }
                        _lastCertRejected = true;
                        return false;
                    });
                    var sslOpts = new SslClientAuthenticationOptions
                    {
                        TargetHost = _transport.Sni ?? _uri.IdnHost,
                        ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http2 }
                    };
                    TlsPolicy.Apply(sslOpts, _transport with { Sni = null });
                    if (_cert is not null)
                        sslOpts.ClientCertificates = new X509CertificateCollection { _cert };

                    await ssl.AuthenticateAsClientAsync(sslOpts, ct).ConfigureAwait(false);
                    if (ssl.NegotiatedApplicationProtocol != SslApplicationProtocol.Http2)
                    {
                        await ssl.DisposeAsync().ConfigureAwait(false);
                        sock.Dispose();
                        throw new IOException($"Server negotiated ALPN '{ssl.NegotiatedApplicationProtocol}' instead of h2.");
                    }
                    stream = ssl;
                }

                // Write HTTP/2 client connection preface + initial SETTINGS + connection WINDOW_UPDATE (1 MiB).
                byte[] settingsPayload = new byte[18];
                // SETTINGS_HEADER_TABLE_SIZE (0x1) = 0
                BinaryPrimitives.WriteUInt16BigEndian(settingsPayload.AsSpan(0, 2), 0x0001);
                BinaryPrimitives.WriteUInt32BigEndian(settingsPayload.AsSpan(2, 4), 0);
                // SETTINGS_ENABLE_PUSH (0x2) = 0
                BinaryPrimitives.WriteUInt16BigEndian(settingsPayload.AsSpan(6, 2), 0x0002);
                BinaryPrimitives.WriteUInt32BigEndian(settingsPayload.AsSpan(8, 4), 0);
                // SETTINGS_INITIAL_WINDOW_SIZE (0x4) = ReceiveWindowBytes
                BinaryPrimitives.WriteUInt16BigEndian(settingsPayload.AsSpan(12, 2), 0x0004);
                BinaryPrimitives.WriteUInt32BigEndian(settingsPayload.AsSpan(14, 4), (uint)ReceiveWindowBytes);

                byte[] winPayload = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(winPayload, (uint)(ReceiveWindowBytes - 65_535));

                await stream.WriteAsync(ClientPreface, ct).ConfigureAwait(false);
                await WriteFrameLockedAsync(stream, 0x04, 0x00, 0, settingsPayload, ct).ConfigureAwait(false);
                await WriteFrameLockedAsync(stream, 0x08, 0x00, 0, winPayload, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);

                _socket = sock;
                _stream = stream;
                _nextStreamId = -1;
                _peerMaxFrameSize = DefaultMaxFrameSize;
                _draining = false;
                _connected = true;
                _connCts = new CancellationTokenSource();
                var loopCt = _connCts.Token;
                _readerTask = Task.Run(() => ReaderLoopAsync(stream, loopCt), CancellationToken.None);
                return stream;
            }
            catch
            {
                try { sock.Dispose(); } catch { }
                throw;
            }
        }
        finally
        {
            _connectLock.Release();
        }
    }

    private async Task ReaderLoopAsync(Stream stream, CancellationToken ct)
    {
        var hpack = new Http2GatewayServer.HpackDecoder(settingsMaxTableSize: 0);
        byte[] hdrBuf = new byte[9];
        byte[] payloadBuf = ArrayPool<byte>.Shared.Rent(65_536);
        int connWindowConsumed = 0;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!await ReadExactAsync(stream, hdrBuf, ct).ConfigureAwait(false))
                    break;

                int len = (hdrBuf[0] << 16) | (hdrBuf[1] << 8) | hdrBuf[2];
                byte type = hdrBuf[3];
                byte flags = hdrBuf[4];
                int streamId = BinaryPrimitives.ReadInt32BigEndian(hdrBuf.AsSpan(5, 4)) & 0x7FFF_FFFF;

                if (len > payloadBuf.Length)
                {
                    if (len > 16 * 1024 * 1024) break; // safety cap
                    ArrayPool<byte>.Shared.Return(payloadBuf);
                    payloadBuf = ArrayPool<byte>.Shared.Rent(len);
                }

                if (len > 0 && !await ReadExactAsync(stream, payloadBuf.AsMemory(0, len), ct).ConfigureAwait(false))
                    break;

                switch (type)
                {
                    case 0x04: // SETTINGS
                        if ((flags & 0x01) == 0) // not ACK
                        {
                            for (int i = 0; i + 6 <= len; i += 6)
                            {
                                ushort id = BinaryPrimitives.ReadUInt16BigEndian(payloadBuf.AsSpan(i, 2));
                                uint val = BinaryPrimitives.ReadUInt32BigEndian(payloadBuf.AsSpan(i + 2, 4));
                                if (id == 0x0005 && val is >= 16_384 and <= 16_777_215)
                                    _peerMaxFrameSize = (int)val;
                            }
                            await SendControlFrameAsync(stream, 0x04, 0x01, 0, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
                        }
                        break;

                    case 0x06: // PING
                        if ((flags & 0x01) == 0 && len == 8)
                        {
                            byte[] echo = new byte[8];
                            Buffer.BlockCopy(payloadBuf, 0, echo, 0, 8);
                            await SendControlFrameAsync(stream, 0x06, 0x01, 0, echo, ct).ConfigureAwait(false);
                        }
                        break;

                    case 0x07: // GOAWAY
                        _draining = true;
                        int lastStream = len >= 4 ? (BinaryPrimitives.ReadInt32BigEndian(payloadBuf.AsSpan(0, 4)) & 0x7FFF_FFFF) : 0;
                        foreach (var kv in _pending)
                        {
                            if (kv.Key > lastStream && _pending.TryRemove(kv.Key, out var st))
                                st.Tcs.TrySetResult(new StreamOutcome(null, "GoAway", false, true));
                        }
                        break;

                    case 0x03: // RST_STREAM
                        if (streamId > 0 && _pending.TryRemove(streamId, out var rstSt))
                        {
                            uint errCode = len >= 4 ? BinaryPrimitives.ReadUInt32BigEndian(payloadBuf.AsSpan(0, 4)) : 0;
                            rstSt.Tcs.TrySetResult(new StreamOutcome(null, $"RstStream({errCode})", false, false));
                        }
                        break;

                    case 0x01: // HEADERS
                    {
                        bool endStream = (flags & 0x01) != 0;
                        bool endHeaders = (flags & 0x04) != 0;
                        bool padded = (flags & 0x08) != 0;
                        bool priority = (flags & 0x20) != 0;
                        int off = 0, padLen = 0;
                        if (padded && len >= 1) { padLen = payloadBuf[0]; off = 1; }
                        if (priority) off += 5;
                        int fragLen = Math.Max(0, len - off - padLen);

                        using var blockMs = new MemoryStream(fragLen);
                        if (fragLen > 0) blockMs.Write(payloadBuf, off, fragLen);

                        while (!endHeaders)
                        {
                            if (!await ReadExactAsync(stream, hdrBuf, ct).ConfigureAwait(false)) return;
                            int cLen = (hdrBuf[0] << 16) | (hdrBuf[1] << 8) | hdrBuf[2];
                            byte cType = hdrBuf[3];
                            byte cFlags = hdrBuf[4];
                            if (cType != 0x09 || blockMs.Length + cLen > MaxHeaderBlockBytes) return;
                            if (cLen > payloadBuf.Length)
                            {
                                ArrayPool<byte>.Shared.Return(payloadBuf);
                                payloadBuf = ArrayPool<byte>.Shared.Rent(cLen);
                            }
                            if (cLen > 0 && !await ReadExactAsync(stream, payloadBuf.AsMemory(0, cLen), ct).ConfigureAwait(false)) return;
                            if (cLen > 0) blockMs.Write(payloadBuf, 0, cLen);
                            endHeaders = (cFlags & 0x04) != 0;
                        }

                        var decoded = hpack.Decode(blockMs.GetBuffer().AsSpan(0, (int)blockMs.Length));
                        if (_pending.TryGetValue(streamId, out var st))
                        {
                            foreach (var (name, val) in decoded)
                            {
                                if (name == ":status" && int.TryParse(val, NumberStyles.None, CultureInfo.InvariantCulture, out int code))
                                {
                                    // Skip 1xx interim statuses; keep final status.
                                    if (code >= 200) st.StatusCode = code;
                                }
                            }
                            if (endStream && _pending.TryRemove(streamId, out var doneSt))
                            {
                                bool ok = doneSt.StatusCode is >= 200 and < 400;
                                doneSt.Tcs.TrySetResult(new StreamOutcome(doneSt.StatusCode, null, ok, _draining));
                            }
                        }
                        break;
                    }

                    case 0x00: // DATA
                    {
                        bool endStream = (flags & 0x01) != 0;
                        if (len > 0)
                        {
                            connWindowConsumed += len;
                            if (connWindowConsumed >= WindowReplenishThreshold)
                            {
                                byte[] inc = new byte[4];
                                BinaryPrimitives.WriteUInt32BigEndian(inc, (uint)connWindowConsumed);
                                connWindowConsumed = 0;
                                await SendControlFrameAsync(stream, 0x08, 0x00, 0, inc, ct).ConfigureAwait(false);
                            }
                        }
                        if (streamId > 0 && _pending.TryGetValue(streamId, out var st))
                        {
                            if (endStream)
                            {
                                if (_pending.TryRemove(streamId, out var doneSt))
                                {
                                    bool ok = doneSt.StatusCode is >= 200 and < 400;
                                    doneSt.Tcs.TrySetResult(new StreamOutcome(doneSt.StatusCode, null, ok, _draining));
                                }
                            }
                            else if (len > 0)
                            {
                                st.ReceivedDataBytes += len;
                                if (st.ReceivedDataBytes >= WindowReplenishThreshold)
                                {
                                    byte[] inc = new byte[4];
                                    BinaryPrimitives.WriteUInt32BigEndian(inc, (uint)st.ReceivedDataBytes);
                                    st.ReceivedDataBytes = 0;
                                    await SendControlFrameAsync(stream, 0x08, 0x00, streamId, inc, ct).ConfigureAwait(false);
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
        catch { /* connection ended; pending streams are failed in finally */ }
        finally
        {
            ArrayPool<byte>.Shared.Return(payloadBuf);
            _connected = false;
            foreach (var kv in _pending)
            {
                if (_pending.TryRemove(kv.Key, out var st))
                    st.Tcs.TrySetResult(new StreamOutcome(null, "Connection", false, true));
            }
        }
    }

    private async Task SendControlFrameAsync(Stream stream, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!ReferenceEquals(stream, _stream)) return;
            await WriteFrameLockedAsync(stream, type, flags, streamId, payload, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private static async Task WriteFrameLockedAsync(
        Stream stream, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        byte[] hdr = new byte[9];
        int len = payload.Length;
        hdr[0] = (byte)((len >> 16) & 0xFF);
        hdr[1] = (byte)((len >> 8) & 0xFF);
        hdr[2] = (byte)(len & 0xFF);
        hdr[3] = type;
        hdr[4] = flags;
        BinaryPrimitives.WriteInt32BigEndian(hdr.AsSpan(5, 4), streamId & 0x7FFF_FFFF);
        await stream.WriteAsync(hdr, ct).ConfigureAwait(false);
        if (len > 0)
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, Memory<byte> dst, CancellationToken ct)
    {
        int read = 0;
        while (read < dst.Length)
        {
            int n = await stream.ReadAsync(dst[read..], ct).ConfigureAwait(false);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    private void ResetConnection()
    {
        if (!_connectLock.Wait(0)) return;
        try { ResetConnectionCore(); }
        finally { _connectLock.Release(); }
    }

    private void ResetConnectionCore()
    {
        _connected = false;
        _draining = false;
        try { _connCts?.Cancel(); } catch { }
        try { _stream?.Dispose(); } catch { }
        try { _socket?.Dispose(); } catch { }
        try { _connCts?.Dispose(); } catch { }
        _stream = null;
        _socket = null;
        _connCts = null;
        _readerTask = null;
        foreach (var kv in _pending)
        {
            if (_pending.TryRemove(kv.Key, out var st))
                st.Tcs.TrySetResult(new StreamOutcome(null, "Connection", false, true));
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        ResetConnectionCore();
        _connectLock.Dispose();
        _writeLock.Dispose();
    }
}
