using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>Zero-dependency HTTP/2 (ALPN <c>h2</c> and prior-knowledge <c>h2c</c>) + HTTP/1.1
/// listener that fronts <see cref="MtlsGateway"/>, forwarding REST, streaming, and gRPC calls
/// including HTTP/2 trailing headers (<c>grpc-status</c>, <c>grpc-message</c>) with Windows-store
/// mTLS upstream.</summary>
public sealed class Http2GatewayServer : IAsyncDisposable
{
    private const int MaxFrameSize = 16_384;
    private const int MaxRequestBodyBytes = 64 * 1024 * 1024;
    private const int MaxConcurrentConnections = 256;
    private const int MaxConcurrentStreamsPerConn = 128;

    private readonly MtlsGateway _gateway;
    private readonly X509Certificate2? _serverCert;
    private readonly string? _requiredToken;
    private readonly TcpListener _listener;
    private readonly SemaphoreSlim _connSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptLoop;
    private long _requestsServed;
    private long _http2Requests;
    private long _grpcRequests;

    public int Port { get; private set; }
    public string BaseUrl => $"{(_serverCert is not null ? "https" : "http")}://127.0.0.1:{Port}";
    public long RequestsServed => Interlocked.Read(ref _requestsServed);
    public long Http2Requests => Interlocked.Read(ref _http2Requests);
    public long GrpcRequests => Interlocked.Read(ref _grpcRequests);

    public Http2GatewayServer(
        MtlsGateway gateway,
        int port = 0,
        X509Certificate2? serverCertificate = null,
        string? requiredToken = null,
        IPAddress? bindAddress = null)
    {
        _gateway = gateway ?? throw new ArgumentNullException(nameof(gateway));
        _serverCert = serverCertificate;
        _requiredToken = requiredToken;
        _listener = new TcpListener(bindAddress ?? IPAddress.Loopback, port);
    }

    public void Start()
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient tcp;
            try { tcp = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { if (ct.IsCancellationRequested) break; continue; }

            tcp.NoDelay = true;
            _ = Task.Run(() => HandleTcpClientAsync(tcp, ct), CancellationToken.None);
        }
    }

    private async Task HandleTcpClientAsync(TcpClient tcp, CancellationToken ct)
    {
        bool acquired = false;
        try
        {
            await _connSlots.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;

            Stream stream = tcp.GetStream();
            bool isH2 = false;
            if (_serverCert is not null)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = ssl;
                using var hsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                hsCts.CancelAfter(TimeSpan.FromSeconds(10));
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = _serverCert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ApplicationProtocols = new List<SslApplicationProtocol>
                    {
                        SslApplicationProtocol.Http2,
                        SslApplicationProtocol.Http11
                    }
                }, hsCts.Token).ConfigureAwait(false);
                isH2 = ssl.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2;
            }
            else
            {
                // Peek first 24 bytes to detect prior-knowledge HTTP/2 (h2c) vs HTTP/1.1.
                byte[] peek = new byte[24];
                int got = await ReadAtLeastOrEofAsync(stream, peek, 4, ct).ConfigureAwait(false);
                if (got == 0) return;
                if (got >= 4 && peek[0] == (byte)'P' && peek[1] == (byte)'R' && peek[2] == (byte)'I' && peek[3] == (byte)' ')
                {
                    if (got < 24)
                    {
                        int rest = await ReadExactCountAsync(stream, peek.AsMemory(got, 24 - got), ct).ConfigureAwait(false);
                        got += rest;
                    }
                    if (got == 24 && peek.AsSpan().SequenceEqual(Http2FrameReader.Preface))
                    {
                        await ServeHttp2Async(stream, prefaceAlreadyRead: true, ct).ConfigureAwait(false);
                        return;
                    }
                }
                await ServeHttp11Async(stream, peek.AsMemory(0, got), ct).ConfigureAwait(false);
                return;
            }

            if (isH2)
                await ServeHttp2Async(stream, prefaceAlreadyRead: false, ct).ConfigureAwait(false);
            else
                await ServeHttp11Async(stream, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        }
        catch { /* closed or malformed client connection never tears down listener */ }
        finally
        {
            if (acquired) _connSlots.Release();
            try { tcp.Dispose(); } catch { }
        }
    }

    // ---- HTTP/2 RFC 9113 Connection Handler ----

    private sealed class H2StreamState
    {
        public string Method = "";
        public string Path = "/";
        public string? Authority;
        public string? ContentType;
        public List<KeyValuePair<string, string>> Headers = new();
        public MemoryStream Body = new();
        public bool HeadersComplete;
        public MemoryStream HeaderBlock = new();
        public bool EndStreamAfterHeaders;
    }

    private async Task ServeHttp2Async(Stream stream, bool prefaceAlreadyRead, CancellationToken ct)
    {
        if (!prefaceAlreadyRead)
        {
            byte[] preface = new byte[24];
            if (await ReadExactCountAsync(stream, preface, ct).ConfigureAwait(false) != 24 ||
                !preface.AsSpan().SequenceEqual(Http2FrameReader.Preface))
                return;
        }

        using var writeLock = new SemaphoreSlim(1, 1);
        var decoder = new HpackDecoder();
        var streams = new ConcurrentDictionary<int, H2StreamState>();
        int continuationStreamId = 0;

        // Send initial server SETTINGS: MAX_CONCURRENT_STREAMS = 128, INITIAL_WINDOW_SIZE = 1 MiB.
        byte[] initSettings = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(initSettings.AsSpan(0, 2), 0x0003);
        BinaryPrimitives.WriteUInt32BigEndian(initSettings.AsSpan(2, 4), MaxConcurrentStreamsPerConn);
        BinaryPrimitives.WriteUInt16BigEndian(initSettings.AsSpan(6, 2), 0x0004);
        BinaryPrimitives.WriteUInt32BigEndian(initSettings.AsSpan(8, 4), 1024 * 1024);
        await WriteFrameAsync(stream, writeLock, 0x04, 0x00, 0, initSettings, ct).ConfigureAwait(false);

        byte[] frameHdr = new byte[9];
        var activeTasks = new List<Task>();

        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (await ReadExactCountAsync(stream, frameHdr, ct).ConfigureAwait(false) != 9) break;
                int len = (frameHdr[0] << 16) | (frameHdr[1] << 8) | frameHdr[2];
                byte type = frameHdr[3];
                byte flags = frameHdr[4];
                int streamId = BinaryPrimitives.ReadInt32BigEndian(frameHdr.AsSpan(5, 4)) & 0x7FFF_FFFF;

                if (len > 1024 * 1024)
                {
                    await SendGoAwayAsync(stream, writeLock, 0, 0x06, ct).ConfigureAwait(false); // FRAME_SIZE_ERROR
                    break;
                }

                byte[] payload = len == 0 ? Array.Empty<byte>() : new byte[len];
                if (len > 0 && await ReadExactCountAsync(stream, payload, ct).ConfigureAwait(false) != len)
                    break;

                if (continuationStreamId != 0 && (type != 0x09 || streamId != continuationStreamId))
                {
                    await SendGoAwayAsync(stream, writeLock, 0, 0x01, ct).ConfigureAwait(false); // PROTOCOL_ERROR
                    break;
                }

                switch (type)
                {
                    case 0x04: // SETTINGS
                        if ((flags & 0x01) == 0)
                            await WriteFrameAsync(stream, writeLock, 0x04, 0x01, 0, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
                        break;

                    case 0x06: // PING
                        if ((flags & 0x01) == 0 && len == 8)
                            await WriteFrameAsync(stream, writeLock, 0x06, 0x01, 0, payload, ct).ConfigureAwait(false);
                        break;

                    case 0x07: // GOAWAY
                        return;

                    case 0x08: // WINDOW_UPDATE
                    case 0x02: // PRIORITY
                        break;

                    case 0x03: // RST_STREAM
                        if (streams.TryRemove(streamId, out var reset)) reset.Body.Dispose();
                        break;

                    case 0x01: // HEADERS
                    {
                        if (streamId == 0 || (streamId & 1) == 0)
                        {
                            await SendGoAwayAsync(stream, writeLock, 0, 0x01, ct).ConfigureAwait(false);
                            return;
                        }
                        if (streams.Count >= MaxConcurrentStreamsPerConn)
                        {
                            await SendRstStreamAsync(stream, writeLock, streamId, 0x07, ct).ConfigureAwait(false); // REFUSED_STREAM
                            break;
                        }

                        int offset = 0;
                        int padLen = 0;
                        if ((flags & 0x08) != 0)
                        {
                            if (len < 1) return;
                            padLen = payload[offset++];
                        }
                        if ((flags & 0x20) != 0) offset += 5; // PRIORITY
                        int blockLen = len - offset - padLen;
                        if (blockLen < 0) return;

                        var st = streams.GetOrAdd(streamId, _ => new H2StreamState());
                        st.HeaderBlock.Write(payload, offset, blockLen);
                        if ((flags & 0x01) != 0) st.EndStreamAfterHeaders = true;

                        if ((flags & 0x04) != 0) // END_HEADERS
                        {
                            if (!FinalizeH2Headers(decoder, st))
                            {
                                await SendGoAwayAsync(stream, writeLock, streamId, 0x09, ct).ConfigureAwait(false); // COMPRESSION_ERROR
                                return;
                            }
                            if (st.EndStreamAfterHeaders)
                            {
                                streams.TryRemove(streamId, out _);
                                activeTasks.Add(DispatchH2StreamAsync(stream, writeLock, streamId, st, ct));
                            }
                        }
                        else
                        {
                            continuationStreamId = streamId;
                        }
                        break;
                    }

                    case 0x09: // CONTINUATION
                    {
                        if (!streams.TryGetValue(streamId, out var st)) return;
                        st.HeaderBlock.Write(payload, 0, len);
                        if ((flags & 0x04) != 0)
                        {
                            continuationStreamId = 0;
                            if (!FinalizeH2Headers(decoder, st))
                            {
                                await SendGoAwayAsync(stream, writeLock, streamId, 0x09, ct).ConfigureAwait(false);
                                return;
                            }
                            if (st.EndStreamAfterHeaders)
                            {
                                streams.TryRemove(streamId, out _);
                                activeTasks.Add(DispatchH2StreamAsync(stream, writeLock, streamId, st, ct));
                            }
                        }
                        break;
                    }

                    case 0x00: // DATA
                    {
                        if (streamId == 0)
                        {
                            await SendGoAwayAsync(stream, writeLock, 0, 0x01, ct).ConfigureAwait(false);
                            return;
                        }
                        int offset = 0;
                        int padLen = 0;
                        if ((flags & 0x08) != 0)
                        {
                            if (len < 1) return;
                            padLen = payload[offset++];
                        }
                        int dataLen = len - offset - padLen;
                        if (dataLen < 0) return;

                        if (len > 0)
                        {
                            // Replenish connection + stream flow-control windows immediately.
                            byte[] win = new byte[4];
                            BinaryPrimitives.WriteUInt32BigEndian(win, (uint)len);
                            await WriteFrameAsync(stream, writeLock, 0x08, 0x00, 0, win, ct).ConfigureAwait(false);
                            await WriteFrameAsync(stream, writeLock, 0x08, 0x00, streamId, win, ct).ConfigureAwait(false);
                        }

                        if (!streams.TryGetValue(streamId, out var st)) break;
                        if (st.Body.Length + dataLen > MaxRequestBodyBytes)
                        {
                            streams.TryRemove(streamId, out _);
                            st.Body.Dispose();
                            await SendH2SimpleStatusAsync(stream, writeLock, streamId, 413, "Request body too large.", ct).ConfigureAwait(false);
                            break;
                        }
                        if (dataLen > 0) st.Body.Write(payload, offset, dataLen);

                        if ((flags & 0x01) != 0) // END_STREAM
                        {
                            streams.TryRemove(streamId, out _);
                            activeTasks.Add(DispatchH2StreamAsync(stream, writeLock, streamId, st, ct));
                        }
                        break;
                    }
                }

                // Prune finished dispatch tasks periodically.
                if (activeTasks.Count > 32)
                    activeTasks.RemoveAll(t => t.IsCompleted);
            }
        }
        finally
        {
            if (activeTasks.Count > 0)
                try { await Task.WhenAll(activeTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { }
            foreach (var st in streams.Values)
            {
                st.Body.Dispose();
                st.HeaderBlock.Dispose();
            }
        }
    }

    private static bool FinalizeH2Headers(HpackDecoder decoder, H2StreamState st)
    {
        try
        {
            var decoded = decoder.Decode(st.HeaderBlock.GetBuffer().AsSpan(0, (int)st.HeaderBlock.Length));
            st.HeaderBlock.SetLength(0);
            foreach (var (name, value) in decoded)
            {
                switch (name)
                {
                    case ":method": st.Method = value; break;
                    case ":path": st.Path = value; break;
                    case ":authority": st.Authority = value; break;
                    case ":scheme": break;
                    default:
                        if (name.StartsWith(':')) break;
                        if (name.Equals("content-type", StringComparison.OrdinalIgnoreCase))
                            st.ContentType = value;
                        st.Headers.Add(new(name, value));
                        break;
                }
            }
            st.HeadersComplete = true;
            return !string.IsNullOrEmpty(st.Method);
        }
        catch { return false; }
    }

    private async Task DispatchH2StreamAsync(Stream stream, SemaphoreSlim writeLock, int streamId, H2StreamState st, CancellationToken ct)
    {
        try
        {
            if (!AuthorizeToken(st.Headers))
            {
                await SendH2SimpleStatusAsync(stream, writeLock, streamId, 401, "Unauthorized: gateway token required.", ct).ConfigureAwait(false);
                return;
            }

            if (st.ContentType is not null && st.ContentType.StartsWith("application/grpc", StringComparison.OrdinalIgnoreCase))
                Interlocked.Increment(ref _grpcRequests);
            Interlocked.Increment(ref _http2Requests);
            Interlocked.Increment(ref _requestsServed);

            st.Body.Position = 0;
            var forwardedHeaders = StripTokenHeader(st.Headers);
            var gwReq = new GatewayRequest(
                st.Method,
                st.Path,
                forwardedHeaders,
                st.Body.Length > 0 ? st.Body : null,
                st.ContentType)
            {
                ContentLength = st.Body.Length > 0 ? st.Body.Length : null,
                PreferHttp2 = true
            };

            GatewayResponse resp;
            try
            {
                resp = await _gateway.ForwardAsync(gwReq, ct).ConfigureAwait(false);
            }
            catch (GatewayRouteNotFoundException ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, streamId, 404, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (GatewayHostNotAllowedException ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, streamId, 403, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (GatewayTargetException ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, streamId, 400, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (Exception ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, streamId, 502, ex.Message, ct).ConfigureAwait(false);
                return;
            }

            using (resp.Lifetime)
            {
                var respHeaders = new List<KeyValuePair<string, string>>
                {
                    new(":status", resp.StatusCode.ToString(CultureInfo.InvariantCulture))
                };
                foreach (var h in resp.Headers)
                {
                    string lower = h.Key.ToLowerInvariant();
                    if (lower is "connection" or "keep-alive" or "transfer-encoding" or "upgrade" or "proxy-connection")
                        continue;
                    respHeaders.Add(new(lower, h.Value));
                }

                byte[] headerBlock = HpackEncoder.Encode(respHeaders);
                await WriteFrameAsync(stream, writeLock, 0x01, 0x04, streamId, headerBlock, ct).ConfigureAwait(false); // HEADERS | END_HEADERS

                byte[] buf = ArrayPool<byte>.Shared.Rent(MaxFrameSize);
                try
                {
                    int n;
                    while ((n = await resp.Body.ReadAsync(buf.AsMemory(0, MaxFrameSize), ct).ConfigureAwait(false)) > 0)
                    {
                        await WriteFrameAsync(stream, writeLock, 0x00, 0x00, streamId, buf.AsMemory(0, n), ct).ConfigureAwait(false);
                    }
                }
                finally { ArrayPool<byte>.Shared.Return(buf); }

                var trailers = resp.ReadTrailers?.Invoke();
                if (trailers is { Count: > 0 })
                {
                    var lowerTrailers = new List<KeyValuePair<string, string>>(trailers.Count);
                    foreach (var t in trailers)
                        lowerTrailers.Add(new(t.Key.ToLowerInvariant(), t.Value));
                    byte[] trailerBlock = HpackEncoder.Encode(lowerTrailers);
                    // Trailing HEADERS frame carries END_STREAM (0x01) | END_HEADERS (0x04).
                    await WriteFrameAsync(stream, writeLock, 0x01, 0x05, streamId, trailerBlock, ct).ConfigureAwait(false);
                }
                else
                {
                    await WriteFrameAsync(stream, writeLock, 0x00, 0x01, streamId, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false); // DATA | END_STREAM
                }
            }
        }
        catch { /* closed client stream */ }
        finally
        {
            st.Body.Dispose();
            st.HeaderBlock.Dispose();
        }
    }

    private static async Task SendH2SimpleStatusAsync(Stream stream, SemaphoreSlim writeLock, int streamId, int status, string message, CancellationToken ct)
    {
        byte[] body = Encoding.UTF8.GetBytes(message);
        byte[] hdrs = HpackEncoder.Encode(new KeyValuePair<string, string>[]
        {
            new(":status", status.ToString(CultureInfo.InvariantCulture)),
            new("content-type", "text/plain; charset=utf-8"),
            new("content-length", body.Length.ToString(CultureInfo.InvariantCulture))
        });
        await WriteFrameAsync(stream, writeLock, 0x01, 0x04, streamId, hdrs, ct).ConfigureAwait(false);
        await WriteFrameAsync(stream, writeLock, 0x00, 0x01, streamId, body, ct).ConfigureAwait(false);
    }

    private static Task SendRstStreamAsync(Stream stream, SemaphoreSlim writeLock, int streamId, uint errorCode, CancellationToken ct)
    {
        byte[] payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, errorCode);
        return WriteFrameAsync(stream, writeLock, 0x03, 0x00, streamId, payload, ct);
    }

    private static Task SendGoAwayAsync(Stream stream, SemaphoreSlim writeLock, int lastStreamId, uint errorCode, CancellationToken ct)
    {
        byte[] payload = new byte[8];
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(0, 4), lastStreamId & 0x7FFF_FFFF);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4, 4), errorCode);
        return WriteFrameAsync(stream, writeLock, 0x07, 0x00, 0, payload, ct);
    }

    private static async Task WriteFrameAsync(Stream stream, SemaphoreSlim writeLock, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        byte[] hdr = new byte[9];
        int len = payload.Length;
        hdr[0] = (byte)(len >> 16);
        hdr[1] = (byte)(len >> 8);
        hdr[2] = (byte)len;
        hdr[3] = type;
        hdr[4] = flags;
        BinaryPrimitives.WriteInt32BigEndian(hdr.AsSpan(5, 4), streamId & 0x7FFF_FFFF);

        await writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(hdr, ct).ConfigureAwait(false);
            if (!payload.IsEmpty)
                await stream.WriteAsync(payload, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally { writeLock.Release(); }
    }

    // ---- HTTP/1.1 Fallback Handler (same TLS/TCP port) ----

    private async Task ServeHttp11Async(Stream stream, ReadOnlyMemory<byte> prefetched, CancellationToken ct)
    {
        using var headerMs = new MemoryStream();
        if (!prefetched.IsEmpty) headerMs.Write(prefetched.Span);
        byte[] tmp = new byte[4096];
        int headerEnd = -1;
        while ((headerEnd = FindCrlfCrlf(headerMs.GetBuffer().AsSpan(0, (int)headerMs.Length))) < 0)
        {
            if (headerMs.Length > 65_536) return;
            int n = await stream.ReadAsync(tmp, ct).ConfigureAwait(false);
            if (n == 0) return;
            headerMs.Write(tmp, 0, n);
        }

        string headText = Encoding.ASCII.GetString(headerMs.GetBuffer(), 0, headerEnd);
        string[] lines = headText.Split("\r\n");
        if (lines.Length == 0) return;
        string[] parts = lines[0].Split(' ');
        if (parts.Length < 2) return;
        string method = parts[0];
        string path = parts[1];

        var headers = new List<KeyValuePair<string, string>>();
        string? contentType = null;
        long contentLength = 0;
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            string k = lines[i][..colon].Trim();
            string v = lines[i][(colon + 1)..].Trim();
            if (k.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) contentType = v;
            else if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out contentLength);
            headers.Add(new(k, v));
        }

        if (!AuthorizeToken(headers))
        {
            await WriteHttp11SimpleAsync(stream, 401, "Unauthorized", "Unauthorized: gateway token required.", ct).ConfigureAwait(false);
            return;
        }

        if (contentLength > MaxRequestBodyBytes)
        {
            await WriteHttp11SimpleAsync(stream, 413, "Payload Too Large", "Request body too large.", ct).ConfigureAwait(false);
            return;
        }

        using var bodyMs = new MemoryStream();
        int bodyStart = headerEnd + 4;
        int extra = (int)headerMs.Length - bodyStart;
        if (extra > 0) bodyMs.Write(headerMs.GetBuffer(), bodyStart, extra);
        while (bodyMs.Length < contentLength)
        {
            int toRead = (int)Math.Min(tmp.Length, contentLength - bodyMs.Length);
            int n = await stream.ReadAsync(tmp.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n == 0) break;
            bodyMs.Write(tmp, 0, n);
        }
        bodyMs.Position = 0;

        Interlocked.Increment(ref _requestsServed);
        var gwReq = new GatewayRequest(method, path, StripTokenHeader(headers), bodyMs.Length > 0 ? bodyMs : null, contentType)
        {
            ContentLength = bodyMs.Length > 0 ? bodyMs.Length : null
        };

        GatewayResponse resp;
        try { resp = await _gateway.ForwardAsync(gwReq, ct).ConfigureAwait(false); }
        catch (GatewayRouteNotFoundException ex) { await WriteHttp11SimpleAsync(stream, 404, "Not Found", ex.Message, ct).ConfigureAwait(false); return; }
        catch (GatewayHostNotAllowedException ex) { await WriteHttp11SimpleAsync(stream, 403, "Forbidden", ex.Message, ct).ConfigureAwait(false); return; }
        catch (Exception ex) { await WriteHttp11SimpleAsync(stream, 502, "Bad Gateway", ex.Message, ct).ConfigureAwait(false); return; }

        using (resp.Lifetime)
        {
            using var respBody = new MemoryStream();
            await resp.Body.CopyToAsync(respBody, ct).ConfigureAwait(false);
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(resp.StatusCode).Append(' ').Append(resp.ReasonPhrase ?? "OK").Append("\r\n");
            foreach (var h in resp.Headers)
            {
                if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                    h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                    h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                    continue;
                sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
            }
            sb.Append("Content-Length: ").Append(respBody.Length).Append("\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct).ConfigureAwait(false);
            if (respBody.Length > 0)
                await stream.WriteAsync(respBody.GetBuffer().AsMemory(0, (int)respBody.Length), ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task WriteHttp11SimpleAsync(Stream stream, int status, string reason, string body, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(body);
        byte[] head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(head, ct).ConfigureAwait(false);
        await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private bool AuthorizeToken(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        if (string.IsNullOrEmpty(_requiredToken)) return true;
        foreach (var h in headers)
        {
            if (h.Key.Equals("X-Certapi-Token", StringComparison.OrdinalIgnoreCase) &&
                FixedTimeEquals(h.Value, _requiredToken))
                return true;
            if (h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) &&
                h.Value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) &&
                FixedTimeEquals(h.Value[7..].Trim(), _requiredToken))
                return true;
        }
        return false;
    }

    private IReadOnlyList<KeyValuePair<string, string>> StripTokenHeader(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        if (string.IsNullOrEmpty(_requiredToken)) return headers;
        return headers.Where(h =>
            !h.Key.Equals("X-Certapi-Token", StringComparison.OrdinalIgnoreCase) &&
            !(h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) &&
              h.Value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) &&
              FixedTimeEquals(h.Value[7..].Trim(), _requiredToken))).ToList();
    }

    private static bool FixedTimeEquals(string a, string b)
    {
        byte[] ba = Encoding.UTF8.GetBytes(a);
        byte[] bb = Encoding.UTF8.GetBytes(b);
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static int FindCrlfCrlf(ReadOnlySpan<byte> s)
    {
        for (int i = 0; i <= s.Length - 4; i++)
            if (s[i] == '\r' && s[i + 1] == '\n' && s[i + 2] == '\r' && s[i + 3] == '\n') return i;
        return -1;
    }

    private static async Task<int> ReadExactCountAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        int total = 0;
        while (total < dst.Length)
        {
            int n = await s.ReadAsync(dst[total..], ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    private static async Task<int> ReadAtLeastOrEofAsync(Stream s, Memory<byte> dst, int minBytes, CancellationToken ct)
    {
        int total = 0;
        while (total < minBytes)
        {
            int n = await s.ReadAsync(dst[total..], ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    public async ValueTask DisposeAsync()
    {
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        if (_acceptLoop is not null)
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch { }
        _cts.Dispose();
        _connSlots.Dispose();
    }

    // ---- Compact RFC 7541 HPACK Encoder & Decoder (zero external dependencies) ----

    internal static class HpackEncoder
    {
        public static byte[] Encode(IReadOnlyList<KeyValuePair<string, string>> headers)
        {
            using var ms = new MemoryStream(256);
            foreach (var (k, v) in headers)
            {
                // Literal Header Field without Indexing (0x00) — never mutates client dynamic table.
                ms.WriteByte(0x00);
                WriteString(ms, k.ToLowerInvariant());
                WriteString(ms, v);
            }
            return ms.ToArray();
        }

        private static void WriteString(MemoryStream ms, string s)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(s);
            WriteInt(ms, bytes.Length, prefixBits: 7, firstBytePrefix: 0x00);
            ms.Write(bytes, 0, bytes.Length);
        }

        private static void WriteInt(MemoryStream ms, int value, int prefixBits, byte firstBytePrefix)
        {
            int max = (1 << prefixBits) - 1;
            if (value < max)
            {
                ms.WriteByte((byte)(firstBytePrefix | value));
                return;
            }
            ms.WriteByte((byte)(firstBytePrefix | max));
            value -= max;
            while (value >= 128)
            {
                ms.WriteByte((byte)((value & 0x7F) | 0x80));
                value >>= 7;
            }
            ms.WriteByte((byte)value);
        }
    }

    internal sealed class HpackDecoder
    {
        private readonly List<(string Name, string Value)> _dynamic = new();
        private int _dynamicSize;
        private int _maxDynamicSize = 4096;

        public List<(string Name, string Value)> Decode(ReadOnlySpan<byte> data)
        {
            var result = new List<(string, string)>();
            int pos = 0;
            while (pos < data.Length)
            {
                byte b = data[pos];
                if ((b & 0x80) != 0) // Indexed Header Field
                {
                    int idx = ReadInt(data, ref pos, 7);
                    result.Add(GetEntry(idx));
                }
                else if ((b & 0x40) != 0) // Literal with Incremental Indexing
                {
                    int idx = ReadInt(data, ref pos, 6);
                    string name = idx == 0 ? ReadString(data, ref pos) : GetEntry(idx).Name;
                    string val = ReadString(data, ref pos);
                    AddDynamic(name, val);
                    result.Add((name, val));
                }
                else if ((b & 0x20) != 0) // Dynamic Table Size Update
                {
                    _maxDynamicSize = ReadInt(data, ref pos, 5);
                    Evict();
                }
                else // Literal without Indexing (0x00) or Never Indexed (0x10)
                {
                    int idx = ReadInt(data, ref pos, 4);
                    string name = idx == 0 ? ReadString(data, ref pos) : GetEntry(idx).Name;
                    string val = ReadString(data, ref pos);
                    result.Add((name, val));
                }
            }
            return result;
        }

        private (string Name, string Value) GetEntry(int index)
        {
            if (index <= 0) throw new InvalidDataException("HPACK index 0");
            if (index <= StaticTable.Length) return StaticTable[index - 1];
            int dynIdx = index - StaticTable.Length - 1;
            if (dynIdx < 0 || dynIdx >= _dynamic.Count) throw new InvalidDataException("HPACK index out of range");
            return _dynamic[dynIdx];
        }

        private void AddDynamic(string name, string value)
        {
            int entrySize = Encoding.UTF8.GetByteCount(name) + Encoding.UTF8.GetByteCount(value) + 32;
            if (entrySize > _maxDynamicSize)
            {
                _dynamic.Clear();
                _dynamicSize = 0;
                return;
            }
            _dynamic.Insert(0, (name, value));
            _dynamicSize += entrySize;
            Evict();
        }

        private void Evict()
        {
            while (_dynamicSize > _maxDynamicSize && _dynamic.Count > 0)
            {
                var last = _dynamic[^1];
                _dynamic.RemoveAt(_dynamic.Count - 1);
                _dynamicSize -= Encoding.UTF8.GetByteCount(last.Name) + Encoding.UTF8.GetByteCount(last.Value) + 32;
            }
        }

        private static int ReadInt(ReadOnlySpan<byte> data, ref int pos, int prefixBits)
        {
            int mask = (1 << prefixBits) - 1;
            int value = data[pos++] & mask;
            if (value < mask) return value;
            int shift = 0;
            while (pos < data.Length)
            {
                byte b = data[pos++];
                if (shift > 28) throw new InvalidDataException("HPACK int overflow");
                value += (b & 0x7F) << shift;
                if ((b & 0x80) == 0) return value;
                shift += 7;
            }
            throw new InvalidDataException("Truncated HPACK int");
        }

        private static string ReadString(ReadOnlySpan<byte> data, ref int pos)
        {
            bool huffman = (data[pos] & 0x80) != 0;
            int len = ReadInt(data, ref pos, 7);
            if (len < 0 || pos + len > data.Length) throw new InvalidDataException("Truncated HPACK string");
            var slice = data.Slice(pos, len);
            pos += len;
            return huffman ? HpackHuffman.Decode(slice) : Encoding.UTF8.GetString(slice);
        }

        private static readonly (string Name, string Value)[] StaticTable =
        {
            (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
            (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
            (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
            (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
            ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
            ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
            ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
            ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
            ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""),
            ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
            ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
            ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
            ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
            ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
            ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
            ("www-authenticate", "")
        };
    }

    // Complete RFC 7541 Appendix B HPACK Huffman tree decoder.
    private static class HpackHuffman
    {
        private sealed class Node
        {
            public Node? Zero;
            public Node? One;
            public int Symbol = -1;
        }

        private static readonly Node Root = BuildTree();

        private static Node BuildTree()
        {
            var root = new Node();
            for (int sym = 0; sym < Codes.Length; sym++)
            {
                uint code = Codes[sym];
                int bits = BitLengths[sym];
                var cur = root;
                for (int b = bits - 1; b >= 0; b--)
                {
                    if (((code >> b) & 1) == 0) cur = cur.Zero ??= new Node();
                    else cur = cur.One ??= new Node();
                }
                cur.Symbol = sym;
            }
            return root;
        }

        public static string Decode(ReadOnlySpan<byte> input)
        {
            using var ms = new MemoryStream(input.Length * 2);
            var cur = Root;
            int pendingBits = 0;
            uint pendingVal = 0;
            foreach (byte octet in input)
            {
                for (int shift = 7; shift >= 0; shift--)
                {
                    int bit = (octet >> shift) & 1;
                    pendingBits++;
                    pendingVal = (pendingVal << 1) | (uint)bit;
                    cur = bit == 0 ? cur.Zero! : cur.One!;
                    if (cur is null) throw new InvalidDataException("Invalid HPACK Huffman sequence");
                    if (cur.Symbol >= 0)
                    {
                        if (cur.Symbol == 256) throw new InvalidDataException("HPACK EOS in string");
                        ms.WriteByte((byte)cur.Symbol);
                        cur = Root;
                        pendingBits = 0;
                        pendingVal = 0;
                    }
                }
            }
            // RFC 7541 §5.2: trailing padding must be <= 7 bits and all 1s.
            if (pendingBits > 7 || (pendingBits > 0 && pendingVal != ((1u << pendingBits) - 1u)))
                throw new InvalidDataException("Invalid HPACK Huffman padding");
            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        }

        private static readonly uint[] Codes =
        {
            0x1ff8,0x7fffd8,0xfffffe2,0xfffffe3,0xfffffe4,0xfffffe5,0xfffffe6,0xfffffe7,
            0xfffffe8,0xffffea,0x3ffffffc,0xfffffe9,0xfffffea,0x3ffffffd,0xfffffeb,0xfffffec,
            0xfffffed,0xfffffee,0xfffffef,0xffffff0,0xffffff1,0xffffff2,0x3ffffffe,0xffffff3,
            0xffffff4,0xffffff5,0xffffff6,0xffffff7,0xffffff8,0xffffff9,0xffffffa,0xffffffb,
            0x14,0x3f8,0x3f9,0xffa,0x1ff9,0x15,0xf8,0x7fa,
            0x3fa,0x3fb,0xf9,0x7fb,0xfa,0x16,0x17,0x18,
            0x0,0x1,0x2,0x19,0x1a,0x1b,0x1c,0x1d,
            0x1e,0x1f,0x5c,0xfb,0x7ffc,0x20,0xffb,0x3fc,
            0x1ffa,0x21,0x5d,0x5e,0x5f,0x60,0x61,0x62,
            0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,
            0x6b,0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,
            0xfc,0x73,0xfd,0x1ffb,0x7fff0,0x1ffc,0x3ffc,0x22,
            0x7ffd,0x3,0x23,0x4,0x24,0x5,0x25,0x26,
            0x27,0x6,0x74,0x75,0x28,0x29,0x2a,0x7,
            0x2b,0x76,0x2c,0x8,0x9,0x2d,0x77,0x78,
            0x79,0x7a,0x7b,0x7ffe,0x7fc,0x3ffd,0x1ffd,0xffffffc,
            0xfffe6,0x3fffd2,0xfffe7,0xfffe8,0x3fffd3,0x3fffd4,0x3fffd5,0x7fffd9,
            0x3fffd6,0x7fffda,0x7fffdb,0x7fffdc,0x7fffdd,0x7fffde,0xffffeb,0x7fffdf,
            0xffffec,0xffffed,0x3fffd7,0x7fffe0,0xffffee,0x7fffe1,0x7fffe2,0x7fffe3,
            0x7fffe4,0x1fffdc,0x3fffd8,0x7fffe5,0x3fffd9,0x7fffe6,0x7fffe7,0xffffef,
            0x3fffda,0x1fffdd,0xfffe9,0x3fffdb,0x3fffdc,0x7fffe8,0x7fffe9,0x1fffde,
            0x7fffea,0x3fffdd,0x3fffde,0xfffff0,0x1fffdf,0x3fffdf,0x7fffeb,0x7fffec,
            0x1fffe0,0x1fffe1,0x3fffe0,0x1fffe2,0x7fffed,0x3fffe1,0x7fffee,0x7fffef,
            0xfffea,0x3fffe2,0x3fffe3,0x3fffe4,0x7ffff0,0x3fffe5,0x3fffe6,0x7ffff1,
            0x3ffffe0,0x3ffffe1,0xfffeb,0x7fff1,0x3fffe7,0x7ffff2,0x3fffe8,0x1ffffec,
            0x3ffffe2,0x3ffffe3,0x3ffffe4,0x7ffffde,0x7ffffdf,0x3ffffe5,0xfffff1,0x1ffffed,
            0x7fff2,0x1fffe3,0x3ffffe6,0x7ffffe0,0x7ffffe1,0x3ffffe7,0x7ffffe2,0xfffff2,
            0x1fffe4,0x1fffe5,0x3ffffe8,0x3ffffe9,0xffffffd,0x7ffffe3,0x7ffffe4,0x7ffffe5,
            0xfffec,0xfffff3,0xfffed,0x1fffe6,0x3fffe9,0x1fffe7,0x1fffe8,0x7ffff3,
            0x3fffea,0x3fffeb,0x1ffffee,0x1ffffef,0xfffff4,0xfffff5,0x3ffffea,0x7ffff4,
            0x3ffffeb,0x7ffffe6,0x3ffffec,0x3ffffed,0x7ffffe7,0x7ffffe8,0x7ffffe9,0x7ffffea,
            0x7ffffeb,0xffffffe,0x7ffffec,0x7ffffed,0x7ffffee,0x7ffffef,0x7fffff0,0x3ffffee,
            0x3fffffff
        };

        private static readonly byte[] BitLengths =
        {
            13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,
            28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
            6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,
            5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,
            13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
            7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,
            15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,
            6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,
            20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,
            24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
            22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,
            21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
            26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,
            19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
            20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,
            26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,
            30
        };
    }
}
