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
/// mTLS upstream, full RFC 9113 flow-control and <c>MAX_FRAME_SIZE</c> splitting, HPACK bounds,
/// and DNS-rebinding <c>Host</c>/<c>:authority</c> protection.</summary>
public sealed class Http2GatewayServer : IAsyncDisposable
{
    private const int DefaultMaxFrameSize = 16_384;
    private const int DefaultHeaderTableSize = 4_096;
    private const int MaxInboundHeaderBlockBytes = 64 * 1024;
    private const int MaxHeaderFieldsPerRequest = 128;
    internal const int MaxContinuationFrames = 64;
    private const int DefaultMaxRequestBodyBytes = 64 * 1024 * 1024;
    private const int DefaultMaxConcurrentConnections = 256;
    private const int MaxConcurrentStreamsPerConn = 128;
    private static readonly TimeSpan DefaultIdleReadTimeout = TimeSpan.FromSeconds(30);

    private readonly MtlsGateway _gateway;
    private readonly X509Certificate2? _serverCert;
    private readonly string? _requiredToken;
    private readonly bool _enforceLoopbackHost;
    private BrowserOptions? _browser;
    private readonly long _maxRequestBodyBytes;
    private readonly TimeSpan _idleReadTimeout;
    private readonly TcpListener _listener;
    private readonly SemaphoreSlim _connSlots;
    private readonly int _connCap;
    private readonly ConcurrentDictionary<long, Task> _inFlightConns = new();
    private readonly object _connLock = new();
    private long _nextConnId;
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
        IPAddress? bindAddress = null,
        bool enforceLoopbackHost = true,
        long? maxRequestBodyBytes = null,
        int maxConcurrentConnections = DefaultMaxConcurrentConnections,
        TimeSpan? idleReadTimeout = null)
    {
        _gateway = gateway ?? throw new ArgumentNullException(nameof(gateway));
        _serverCert = serverCertificate;
        _requiredToken = requiredToken;
        _enforceLoopbackHost = enforceLoopbackHost;
        _maxRequestBodyBytes = maxRequestBodyBytes is > 0 ? maxRequestBodyBytes.Value : DefaultMaxRequestBodyBytes;
        _idleReadTimeout = idleReadTimeout is { Ticks: > 0 } ? idleReadTimeout.Value : DefaultIdleReadTimeout;
        _connCap = Math.Max(1, maxConcurrentConnections);
        _connSlots = new SemaphoreSlim(_connCap, _connCap);
        _listener = new TcpListener(bindAddress ?? IPAddress.Loopback, port);
    }

    /// <summary>The browser rules the cross-site check is measured against (serve's --cors and
    /// --cors-origin). Null until Start: then only pages on this machine count as same-site.</summary>
    public BrowserOptions? Browser { get => _browser; init => _browser = value; }

    /// <summary>Why a request from a browser must not be forwarded, or null. Same rule as the
    /// HttpListener gateway (<see cref="BrowserRewriter.RefuseCrossSite"/>): a form POST or an
    /// image from another site reaches a loopback listener without a preflight, and would be
    /// forwarded with the user's client certificate.</summary>
    private string? RefuseCrossSite(string method, IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        var browser = _browser ?? new BrowserOptions(false, null, false, false, false, new Uri(BaseUrl));
        return BrowserRewriter.RefuseCrossSite(method, headers, browser);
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
            long id = Interlocked.Increment(ref _nextConnId);
            lock (_connLock)
            {
                _inFlightConns[id] = Task.Run(() => HandleTcpClientAsync(id, tcp, ct), CancellationToken.None);
            }
        }
    }

    private async Task HandleTcpClientAsync(long connId, TcpClient tcp, CancellationToken ct)
    {
        bool acquired = false;
        Stream? ownedStream = null;
        try
        {
            await _connSlots.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;

            Stream stream = tcp.GetStream();
            bool isH2 = false;
            if (_serverCert is not null)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                ownedStream = ssl;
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
                byte[] peek = new byte[24];
                int got = await ReadAtLeastWithTimeoutAsync(stream, peek, 4, ct).ConfigureAwait(false);
                if (got == 0) return;
                if (got >= 4 && peek[0] == (byte)'P' && peek[1] == (byte)'R' && peek[2] == (byte)'I' && peek[3] == (byte)' ')
                {
                    if (got < 24)
                    {
                        int rest = await ReadExactWithTimeoutAsync(stream, peek.AsMemory(got, 24 - got), ct).ConfigureAwait(false);
                        got += rest;
                    }
                    if (got == 24 && peek.AsSpan().SequenceEqual(Http2FrameReader.Preface))
                    {
                        await ServeHttp2Async(stream, prefaceAlreadyRead: true, ct).ConfigureAwait(false);
                        return;
                    }
                }
                await ServeHttp11Async(tcp, stream, peek.AsMemory(0, got), ct).ConfigureAwait(false);
                return;
            }

            if (isH2)
                await ServeHttp2Async(stream, prefaceAlreadyRead: false, ct).ConfigureAwait(false);
            else
                await ServeHttp11Async(tcp, stream, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
        }
        catch { /* closed or malformed client connection never tears down listener */ }
        finally
        {
            if (ownedStream is not null)
                try { await ownedStream.DisposeAsync().ConfigureAwait(false); } catch { }
            try { tcp.Dispose(); } catch { }
            if (acquired)
                try { _connSlots.Release(); } catch (ObjectDisposedException) { }
            lock (_connLock) _inFlightConns.TryRemove(connId, out _);
        }
    }

    // ---- HTTP/2 RFC 9113 Connection Handler ----

    private sealed class H2StreamState : IDisposable
    {
        public string Method = "";
        public string Path = "/";
        public string? Authority;
        public string? ContentType;
        public List<KeyValuePair<string, string>> Headers = new();
        public List<string> Cookies = new();
        public MemoryStream Body = new();
        public MemoryStream HeaderBlock = new();
        public bool HeadersComplete;
        public bool EndStreamAfterHeaders;
        public bool EndStreamReceived;
        public bool Refused;
        public long SendWindow;
        public CancellationTokenSource StreamCts;

        public H2StreamState(long initialWindow, CancellationToken connCt)
        {
            SendWindow = initialWindow;
            StreamCts = CancellationTokenSource.CreateLinkedTokenSource(connCt);
        }

        public void Dispose()
        {
            try { StreamCts.Cancel(); } catch { }
            StreamCts.Dispose();
            Body.Dispose();
            HeaderBlock.Dispose();
        }
    }

    private sealed class H2FlowControl
    {
        private readonly object _sync = new();
        private long _connWindow = 65_535;
        private long _peerInitialStreamWindow = 65_535;
        private int _peerMaxFrameSize = DefaultMaxFrameSize;
        private TaskCompletionSource _windowOpened = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int PeerMaxFrameSize { get { lock (_sync) return _peerMaxFrameSize; } }
        public long PeerInitialStreamWindow { get { lock (_sync) return _peerInitialStreamWindow; } }

        public void SetPeerMaxFrameSize(int size)
        {
            lock (_sync) _peerMaxFrameSize = Math.Clamp(size, DefaultMaxFrameSize, 16_777_215);
        }

        public bool UpdatePeerInitialWindowSize(long newInitial, IEnumerable<H2StreamState> activeStreams)
        {
            if (newInitial > int.MaxValue) return false;
            lock (_sync)
            {
                long delta = newInitial - _peerInitialStreamWindow;
                _peerInitialStreamWindow = newInitial;
                foreach (var st in activeStreams)
                {
                    st.SendWindow += delta;
                    if (st.SendWindow > int.MaxValue) return false;
                }
                SignalLocked();
                return true;
            }
        }

        public bool AddConnectionWindow(uint increment)
        {
            if (increment == 0) return false;
            lock (_sync)
            {
                _connWindow += increment;
                if (_connWindow > int.MaxValue) return false;
                SignalLocked();
                return true;
            }
        }

        public bool AddStreamWindow(H2StreamState st, uint increment)
        {
            if (increment == 0) return false;
            lock (_sync)
            {
                st.SendWindow += increment;
                if (st.SendWindow > int.MaxValue) return false;
                SignalLocked();
                return true;
            }
        }

        public async ValueTask<int> AcquireAsync(H2StreamState st, int desired, CancellationToken ct)
        {
            while (true)
            {
                Task waitTask;
                lock (_sync)
                {
                    long avail = Math.Min(_connWindow, st.SendWindow);
                    if (avail > 0)
                    {
                        int grant = (int)Math.Min(Math.Min(desired, _peerMaxFrameSize), avail);
                        _connWindow -= grant;
                        st.SendWindow -= grant;
                        return grant;
                    }
                    waitTask = _windowOpened.Task;
                }
                await waitTask.WaitAsync(ct).ConfigureAwait(false);
            }
        }

        public void ReleaseWaiters()
        {
            lock (_sync) SignalLocked();
        }

        private void SignalLocked()
        {
            var prev = _windowOpened;
            _windowOpened = new(TaskCreationOptions.RunContinuationsAsynchronously);
            prev.TrySetResult();
        }
    }

    /// <summary>One frame at a time on a connection that all its streams share. A stream may be
    /// cancelled while it waits for its turn, but not once it writes: half a frame would have the
    /// client read the next bytes as a frame header and lose every other stream with this one.
    /// Writes therefore run under <see cref="Connection"/>, never under a stream's token.</summary>
    private sealed class WriteGate(CancellationToken connection) : IDisposable
    {
        private readonly SemaphoreSlim _turn = new(1, 1);
        public CancellationToken Connection { get; } = connection;
        public Task WaitAsync(CancellationToken ct) => _turn.WaitAsync(ct);
        public void Release() => _turn.Release();
        public void Dispose() => _turn.Dispose();
    }

    private async Task ServeHttp2Async(Stream stream, bool prefaceAlreadyRead, CancellationToken ct)
    {
        if (!prefaceAlreadyRead)
        {
            byte[] preface = new byte[24];
            if (await ReadExactWithTimeoutAsync(stream, preface, ct).ConfigureAwait(false) != 24 ||
                !preface.AsSpan().SequenceEqual(Http2FrameReader.Preface))
                return;
        }

        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var connCt = connCts.Token;
        using var writeLock = new WriteGate(connCt);
        var decoder = new HpackDecoder(DefaultHeaderTableSize);
        var flow = new H2FlowControl();
        var streams = new ConcurrentDictionary<int, H2StreamState>();
        int continuationStreamId = 0;
        // CONTINUATION frames in the open header block. The byte cap alone does not stop a peer
        // sending endless empty ones (CVE-2024-27316 class), each resetting the idle timer.
        int continuationFrames = 0;
        int lastClientStreamId = 0;

        // Advertise SETTINGS: HEADER_TABLE_SIZE=4096, MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=1 MiB, MAX_FRAME_SIZE=16384.
        byte[] initSettings = new byte[24];
        BinaryPrimitives.WriteUInt16BigEndian(initSettings.AsSpan(0, 2), 0x0001);
        BinaryPrimitives.WriteUInt32BigEndian(initSettings.AsSpan(2, 4), DefaultHeaderTableSize);
        BinaryPrimitives.WriteUInt16BigEndian(initSettings.AsSpan(6, 2), 0x0003);
        BinaryPrimitives.WriteUInt32BigEndian(initSettings.AsSpan(8, 4), MaxConcurrentStreamsPerConn);
        BinaryPrimitives.WriteUInt16BigEndian(initSettings.AsSpan(12, 2), 0x0004);
        BinaryPrimitives.WriteUInt32BigEndian(initSettings.AsSpan(14, 4), 1024 * 1024);
        BinaryPrimitives.WriteUInt16BigEndian(initSettings.AsSpan(18, 2), 0x0005);
        BinaryPrimitives.WriteUInt32BigEndian(initSettings.AsSpan(20, 4), DefaultMaxFrameSize);
        await WriteFrameAsync(stream, writeLock, 0x04, 0x00, 0, initSettings, connCt).ConfigureAwait(false);

        byte[] frameHdr = new byte[9];
        var activeTasks = new List<Task>();

        try
        {
            while (!connCt.IsCancellationRequested)
            {
                // Keep a single pending 1-byte read across idle ticks so we never cancel an
                // in-flight SslStream read, while still reaping idle connections (including after
                // an async upstream request finishes and empties `streams`). Active streams that
                // already sent END_STREAM are allowed to wait beyond _idleReadTimeout.
                Task<int> firstByteTask = stream.ReadAsync(frameHdr, 0, 1, connCt);
                int b0;
                bool wasWaitingOnClient = streams.IsEmpty || continuationStreamId != 0 ||
                    streams.Values.Any(s => !s.EndStreamReceived);
                while (true)
                {
                    using var tickCts = CancellationTokenSource.CreateLinkedTokenSource(connCt);
                    Task delayTask = Task.Delay(_idleReadTimeout, tickCts.Token);
                    Task winner = await Task.WhenAny(firstByteTask, delayTask).ConfigureAwait(false);
                    if (winner == firstByteTask)
                    {
                        tickCts.Cancel();
                        b0 = await firstByteTask.ConfigureAwait(false);
                        break;
                    }
                    bool waitingOnClient = streams.IsEmpty || continuationStreamId != 0 ||
                        streams.Values.Any(s => !s.EndStreamReceived);
                    if (connCt.IsCancellationRequested || (wasWaitingOnClient && waitingOnClient))
                    {
                        _ = firstByteTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                        b0 = 0;
                        break;
                    }
                    wasWaitingOnClient = waitingOnClient;
                }
                if (b0 == 0) break;
                int rest = await ReadExactWithTimeoutAsync(stream, frameHdr.AsMemory(1, 8), connCt).ConfigureAwait(false);
                if (rest != 8) break;
                int len = (frameHdr[0] << 16) | (frameHdr[1] << 8) | frameHdr[2];
                byte type = frameHdr[3];
                byte flags = frameHdr[4];
                int streamId = BinaryPrimitives.ReadInt32BigEndian(frameHdr.AsSpan(5, 4)) & 0x7FFF_FFFF;

                if (len > DefaultMaxFrameSize)
                {
                    await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x06, connCt).ConfigureAwait(false); // FRAME_SIZE_ERROR
                    break;
                }

                byte[] payload = len == 0 ? Array.Empty<byte>() : new byte[len];
                if (len > 0 && await ReadExactWithTimeoutAsync(stream, payload, connCt).ConfigureAwait(false) != len)
                    break;

                if (continuationStreamId != 0 && (type != 0x09 || streamId != continuationStreamId))
                {
                    await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false); // PROTOCOL_ERROR
                    break;
                }

                switch (type)
                {
                    case 0x04: // SETTINGS
                        if ((flags & 0x01) == 0)
                        {
                            if (len % 6 != 0)
                            {
                                await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x06, connCt).ConfigureAwait(false);
                                return;
                            }
                            for (int off = 0; off < len; off += 6)
                            {
                                ushort id = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(off, 2));
                                uint val = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(off + 2, 4));
                                if (id == 0x0004) // INITIAL_WINDOW_SIZE
                                {
                                    if (!flow.UpdatePeerInitialWindowSize(val, streams.Values))
                                    {
                                        await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x03, connCt).ConfigureAwait(false); // FLOW_CONTROL_ERROR
                                        return;
                                    }
                                }
                                else if (id == 0x0005) // MAX_FRAME_SIZE
                                {
                                    if (val < DefaultMaxFrameSize || val > 16_777_215)
                                    {
                                        await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false);
                                        return;
                                    }
                                    flow.SetPeerMaxFrameSize((int)val);
                                }
                            }
                            await WriteFrameAsync(stream, writeLock, 0x04, 0x01, 0, ReadOnlyMemory<byte>.Empty, connCt).ConfigureAwait(false);
                        }
                        break;

                    case 0x06: // PING
                        if ((flags & 0x01) == 0 && len == 8)
                            await WriteFrameAsync(stream, writeLock, 0x06, 0x01, 0, payload, connCt).ConfigureAwait(false);
                        break;

                    case 0x07: // GOAWAY
                        return;

                    case 0x08: // WINDOW_UPDATE
                        if (len != 4)
                        {
                            await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x06, connCt).ConfigureAwait(false);
                            return;
                        }
                        uint inc = BinaryPrimitives.ReadUInt32BigEndian(payload) & 0x7FFF_FFFF;
                        if (inc == 0)
                        {
                            if (streamId == 0)
                            {
                                await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false); // PROTOCOL_ERROR
                                return;
                            }
                            if (streams.TryRemove(streamId, out var zst))
                            {
                                try { zst.StreamCts.Cancel(); } catch { }
                                if (!zst.EndStreamReceived) zst.Dispose();
                                flow.ReleaseWaiters();
                            }
                            await SendRstStreamAsync(stream, writeLock, streamId, 0x01, connCt).ConfigureAwait(false);
                            break;
                        }
                        if (streamId == 0)
                        {
                            if (!flow.AddConnectionWindow(inc))
                            {
                                await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x03, connCt).ConfigureAwait(false);
                                return;
                            }
                        }
                        else if (streams.TryGetValue(streamId, out var wst))
                        {
                            if (!flow.AddStreamWindow(wst, inc))
                            {
                                streams.TryRemove(streamId, out _);
                                try { wst.StreamCts.Cancel(); } catch { }
                                if (!wst.EndStreamReceived) wst.Dispose();
                                flow.ReleaseWaiters();
                                await SendRstStreamAsync(stream, writeLock, streamId, 0x03, connCt).ConfigureAwait(false);
                            }
                        }
                        break;

                    case 0x02: // PRIORITY
                        break;

                    case 0x03: // RST_STREAM
                        if (streams.TryRemove(streamId, out var reset))
                        {
                            try { reset.StreamCts.Cancel(); } catch { }
                            if (!reset.EndStreamReceived) reset.Dispose();
                            flow.ReleaseWaiters();
                        }
                        break;

                    case 0x01: // HEADERS
                    {
                        if (streamId == 0 || (streamId & 1) == 0)
                        {
                            await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false);
                            return;
                        }

                        int offset = 0;
                        int padLen = 0;
                        if ((flags & 0x08) != 0)
                        {
                            if (len < 1) { await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false); return; }
                            padLen = payload[offset++];
                        }
                        if ((flags & 0x20) != 0) offset += 5; // PRIORITY
                        int blockLen = len - offset - padLen;
                        if (blockLen < 0) { await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false); return; }

                        H2StreamState st;
                        if (streams.TryGetValue(streamId, out var existing))
                        {
                            // Trailing HEADERS frame on an already-open stream (must carry END_STREAM).
                            if (!existing.HeadersComplete || existing.EndStreamReceived || (flags & 0x01) == 0)
                            {
                                await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false);
                                return;
                            }
                            st = existing;
                        }
                        else
                        {
                            if (streamId <= lastClientStreamId)
                            {
                                await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false);
                                return;
                            }
                            lastClientStreamId = streamId;
                            st = new H2StreamState(flow.PeerInitialStreamWindow, connCt)
                            {
                                Refused = streams.Count >= MaxConcurrentStreamsPerConn
                            };
                            streams[streamId] = st;
                        }

                        if (st.HeaderBlock.Length + blockLen > MaxInboundHeaderBlockBytes)
                        {
                            await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x0B, connCt).ConfigureAwait(false); // ENHANCE_YOUR_CALM
                            return;
                        }
                        st.HeaderBlock.Write(payload, offset, blockLen);
                        if ((flags & 0x01) != 0) st.EndStreamAfterHeaders = true;

                        if ((flags & 0x04) != 0) // END_HEADERS
                        {
                            if (!await ProcessCompleteHeaderBlockAsync(stream, writeLock, flow, decoder, streams, streamId, st, activeTasks, connCt).ConfigureAwait(false))
                                return;
                        }
                        else
                        {
                            continuationStreamId = streamId;
                            continuationFrames = 0;
                        }
                        break;
                    }

                    case 0x09: // CONTINUATION
                    {
                        if (continuationStreamId == 0 || streamId != continuationStreamId || !streams.TryGetValue(streamId, out var st))
                        {
                            await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false);
                            return;
                        }
                        if (st.HeaderBlock.Length + len > MaxInboundHeaderBlockBytes || ++continuationFrames > MaxContinuationFrames)
                        {
                            await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x0B, connCt).ConfigureAwait(false); // ENHANCE_YOUR_CALM
                            return;
                        }
                        st.HeaderBlock.Write(payload, 0, len);
                        if ((flags & 0x04) != 0)
                        {
                            continuationStreamId = 0;
                            if (!await ProcessCompleteHeaderBlockAsync(stream, writeLock, flow, decoder, streams, streamId, st, activeTasks, connCt).ConfigureAwait(false))
                                return;
                        }
                        break;
                    }

                    case 0x00: // DATA
                    {
                        if (streamId == 0)
                        {
                            await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false);
                            return;
                        }
                        int offset = 0;
                        int padLen = 0;
                        if ((flags & 0x08) != 0)
                        {
                            if (len < 1) { await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false); return; }
                            padLen = payload[offset++];
                        }
                        int dataLen = len - offset - padLen;
                        if (dataLen < 0) { await SendGoAwayAsync(stream, writeLock, lastClientStreamId, 0x01, connCt).ConfigureAwait(false); return; }

                        if (len > 0)
                        {
                            byte[] win = new byte[4];
                            BinaryPrimitives.WriteUInt32BigEndian(win, (uint)len);
                            await WriteFrameAsync(stream, writeLock, 0x08, 0x00, 0, win, connCt).ConfigureAwait(false);
                        }

                        if (!streams.TryGetValue(streamId, out var st) || st.EndStreamReceived) break;

                        bool endStream = (flags & 0x01) != 0;
                        if (len > 0 && !endStream)
                        {
                            byte[] win = new byte[4];
                            BinaryPrimitives.WriteUInt32BigEndian(win, (uint)len);
                            await WriteFrameAsync(stream, writeLock, 0x08, 0x00, streamId, win, connCt).ConfigureAwait(false);
                        }

                        if (st.Body.Length + dataLen > _maxRequestBodyBytes)
                        {
                            streams.TryRemove(streamId, out _);
                            st.Dispose();
                            // Send a headers-only 413 with END_STREAM so the frame-reader loop
                            // never blocks on outbound flow control, then RST_STREAM(NO_ERROR)
                            // if the client has not finished sending (RFC 9113 §8.1).
                            byte[] hdr413 = HpackEncoder.Encode(new KeyValuePair<string, string>[]
                            {
                                new(":status", "413"),
                                new("content-length", "0")
                            });
                            await WriteHeaderBlockFramesAsync(stream, writeLock, flow.PeerMaxFrameSize, streamId, hdr413, endStream: true, connCt).ConfigureAwait(false);
                            if (!endStream)
                                await SendRstStreamAsync(stream, writeLock, streamId, 0x00, connCt).ConfigureAwait(false);
                            break;
                        }
                        if (dataLen > 0) st.Body.Write(payload, offset, dataLen);

                        if (endStream)
                        {
                            st.EndStreamReceived = true;
                            activeTasks.Add(DispatchH2StreamAsync(stream, writeLock, flow, streams, streamId, st));
                        }
                        break;
                    }
                }

                if (activeTasks.Count > 32)
                    activeTasks.RemoveAll(t => t.IsCompleted);
            }
        }
        finally
        {
            try { connCts.Cancel(); } catch { }
            flow.ReleaseWaiters();
            if (activeTasks.Count > 0)
                try { await Task.WhenAll(activeTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { }
            foreach (var st in streams.Values) st.Dispose();
            streams.Clear();
        }
    }

    private async Task<bool> ProcessCompleteHeaderBlockAsync(
        Stream stream, WriteGate writeLock, H2FlowControl flow, HpackDecoder decoder,
        ConcurrentDictionary<int, H2StreamState> streams, int streamId, H2StreamState st,
        List<Task> activeTasks, CancellationToken connCt)
    {
        bool isTrailer = st.HeadersComplete;
        // RFC 9113 §4.3: ALWAYS decode the HPACK block even for refused streams so connection-wide
        // dynamic table state never desynchronizes across subsequent streams.
        if (!FinalizeH2Headers(decoder, st, isTrailer))
        {
            await SendGoAwayAsync(stream, writeLock, streamId, 0x09, connCt).ConfigureAwait(false); // COMPRESSION_ERROR
            return false;
        }
        if (st.Refused)
        {
            streams.TryRemove(streamId, out _);
            st.Dispose();
            await SendRstStreamAsync(stream, writeLock, streamId, 0x07, connCt).ConfigureAwait(false); // REFUSED_STREAM
            return true;
        }
        if (st.EndStreamAfterHeaders)
        {
            st.EndStreamReceived = true;
            activeTasks.Add(DispatchH2StreamAsync(stream, writeLock, flow, streams, streamId, st));
        }
        return true;
    }

    private static bool FinalizeH2Headers(HpackDecoder decoder, H2StreamState st, bool isTrailer)
    {
        try
        {
            var decoded = decoder.Decode(st.HeaderBlock.GetBuffer().AsSpan(0, (int)st.HeaderBlock.Length));
            st.HeaderBlock.SetLength(0);
            if (decoded.Count > MaxHeaderFieldsPerRequest) return false;

            if (isTrailer)
            {
                // RFC 9113 §8.1 & §8.2.1: trailers MUST NOT contain pseudo-headers or invalid header chars.
                foreach (var (name, value) in decoded)
                    if (name.StartsWith(':') || !IsValidH2HeaderField(name, value)) return false;
                return true;
            }

            bool seenRegular = false;
            bool seenMethod = false, seenPath = false, seenAuthority = false, seenScheme = false;
            foreach (var (name, value) in decoded)
            {
                if (name.StartsWith(':'))
                {
                    if (seenRegular || !IsValidH2HeaderValue(value)) return false;
                    switch (name)
                    {
                        case ":method":
                            if (seenMethod) return false;
                            seenMethod = true;
                            st.Method = value;
                            break;
                        case ":path":
                            if (seenPath) return false;
                            seenPath = true;
                            st.Path = value;
                            break;
                        case ":authority":
                            if (seenAuthority) return false;
                            seenAuthority = true;
                            st.Authority = value;
                            break;
                        case ":scheme":
                            if (seenScheme) return false;
                            seenScheme = true;
                            break;
                        default: return false;
                    }
                }
                else
                {
                    if (!IsValidH2HeaderField(name, value)) return false;
                    seenRegular = true;
                    if (name.Equals("cookie", StringComparison.Ordinal))
                        st.Cookies.Add(value);
                    else
                    {
                        if (name.Equals("content-type", StringComparison.Ordinal))
                            st.ContentType = value;
                        st.Headers.Add(new(name, value));
                    }
                }
            }
            if (st.Cookies.Count > 0)
                st.Headers.Add(new("cookie", string.Join("; ", st.Cookies)));
            st.HeadersComplete = true;
            return !string.IsNullOrEmpty(st.Method) && !string.IsNullOrEmpty(st.Path);
        }
        catch { return false; }
    }

    private static bool IsValidH2HeaderField(string name, string value)
    {
        if (string.IsNullOrEmpty(name)) return false;
        foreach (char c in name)
        {
            if (c is >= 'A' and <= 'Z' or '\r' or '\n' or '\0' or ' ' or '\t')
                return false;
        }
        return IsValidH2HeaderValue(value);
    }

    private static bool IsValidH2HeaderValue(string value)
    {
        foreach (char c in value)
        {
            if (c is '\r' or '\n' or '\0') return false;
        }
        return true;
    }

    /// <summary>Forward with the headers the --routes file sets for the request's site, as the other
    /// listener does. A target that is refused is refused here, with the exceptions a forward throws.</summary>
    private Task<GatewayResponse> ForwardAsync(GatewayRequest request, CancellationToken ct)
    {
        var site = _gateway.ResolveTarget(request.PathAndQuery, out _, out _);
        return _gateway.ForwardAsync(request with { Headers = MtlsGateway.WithSiteHeaders(request.Headers, site) }, ct);
    }

    private async Task DispatchH2StreamAsync(
        Stream stream, WriteGate writeLock, H2FlowControl flow,
        ConcurrentDictionary<int, H2StreamState> streams, int streamId, H2StreamState st)
    {
        var ct = st.StreamCts.Token;
        bool answering = false;
        try
        {
            var hostHeaders = st.Headers.Where(h => h.Key.Equals("host", StringComparison.Ordinal)).Select(h => h.Value).ToList();
            if (hostHeaders.Count > 1 ||
                (st.Authority is not null && hostHeaders.Count == 1 && !st.Authority.Equals(hostHeaders[0], StringComparison.OrdinalIgnoreCase)))
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 400, "Bad Request: conflicting :authority and host headers.", ct).ConfigureAwait(false);
                return;
            }
            string? hostHeader = st.Authority ?? (hostHeaders.Count == 1 ? hostHeaders[0] : null);
            if (!IsAllowedHostHeader(hostHeader))
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 421, "Misdirected Request: loopback Host required.", ct).ConfigureAwait(false);
                return;
            }
            if (!AuthorizeToken(st.Headers))
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 401, "Unauthorized: gateway token required.", ct).ConfigureAwait(false);
                return;
            }
            if (RefuseCrossSite(st.Method, st.Headers) is { } crossSite)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 403, $"Forbidden: {crossSite}.", ct).ConfigureAwait(false);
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
                resp = await ForwardAsync(gwReq, ct).ConfigureAwait(false);
            }
            catch (GatewayRouteNotFoundException ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 404, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (GatewayHostNotAllowedException ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 403, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (GatewayTargetException ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 400, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                await SendH2SimpleStatusAsync(stream, writeLock, flow, st, streamId, 502, ex.Message, ct).ConfigureAwait(false);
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
                answering = true;
                await WriteHeaderBlockFramesAsync(stream, writeLock, flow.PeerMaxFrameSize, streamId, headerBlock, endStream: false, ct).ConfigureAwait(false);

                byte[] buf = ArrayPool<byte>.Shared.Rent(DefaultMaxFrameSize);
                try
                {
                    int n;
                    while ((n = await resp.Body.ReadAsync(buf.AsMemory(0, DefaultMaxFrameSize), ct).ConfigureAwait(false)) > 0)
                    {
                        await WriteFlowControlledDataAsync(stream, writeLock, flow, st, streamId, buf.AsMemory(0, n), endStream: false, ct).ConfigureAwait(false);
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
                    await WriteHeaderBlockFramesAsync(stream, writeLock, flow.PeerMaxFrameSize, streamId, trailerBlock, endStream: true, ct).ConfigureAwait(false);
                }
                else
                {
                    await WriteFrameAsync(stream, writeLock, 0x00, 0x01, streamId, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
                }
            }
        }
        catch (Exception) when (answering && !ct.IsCancellationRequested)
        {
            // The site broke off in the middle of its answer. Without a reset the client would wait
            // for the rest of a stream that nobody writes to any more.
            try { await SendRstStreamAsync(stream, writeLock, streamId, 0x02, writeLock.Connection).ConfigureAwait(false); } // INTERNAL_ERROR
            catch { /* the connection is gone as well */ }
        }
        catch { /* closed or reset client stream */ }
        finally
        {
            streams.TryRemove(streamId, out _);
            st.Dispose();
        }
    }

    private static async Task WriteHeaderBlockFramesAsync(
        Stream stream, WriteGate writeLock, int maxFrameSize, int streamId, byte[] block, bool endStream, CancellationToken ct)
    {
        int limit = Math.Max(DefaultMaxFrameSize, maxFrameSize);
        if (block.Length <= limit)
        {
            byte flags = (byte)(0x04 | (endStream ? 0x01 : 0x00)); // END_HEADERS [| END_STREAM]
            await WriteFrameAsync(stream, writeLock, 0x01, flags, streamId, block, ct).ConfigureAwait(false);
            return;
        }

        // Split across HEADERS + CONTINUATION frames while holding writeLock so no other stream
        // interleaves between them (RFC 9113 §6.10).
        await writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            int pos = 0;
            bool first = true;
            while (pos < block.Length)
            {
                int chunk = Math.Min(limit, block.Length - pos);
                bool last = pos + chunk == block.Length;
                byte type = first ? (byte)0x01 : (byte)0x09;
                byte flags = 0;
                if (first && endStream) flags |= 0x01;
                if (last) flags |= 0x04;
                await WriteFrameUnlockedAsync(stream, type, flags, streamId, block.AsMemory(pos, chunk), writeLock.Connection).ConfigureAwait(false);
                pos += chunk;
                first = false;
            }
        }
        finally { writeLock.Release(); }
    }

    private static async Task WriteFlowControlledDataAsync(
        Stream stream, WriteGate writeLock, H2FlowControl flow, H2StreamState st,
        int streamId, ReadOnlyMemory<byte> data, bool endStream, CancellationToken ct)
    {
        if (data.IsEmpty)
        {
            if (endStream)
                await WriteFrameAsync(stream, writeLock, 0x00, 0x01, streamId, ReadOnlyMemory<byte>.Empty, ct).ConfigureAwait(false);
            return;
        }
        int offset = 0;
        while (offset < data.Length)
        {
            int grant = await flow.AcquireAsync(st, data.Length - offset, ct).ConfigureAwait(false);
            bool last = endStream && (offset + grant == data.Length);
            try { await writeLock.WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                // Not sent, so the client will never give this part of the shared window back.
                flow.AddConnectionWindow((uint)grant);
                throw;
            }
            try { await WriteFrameUnlockedAsync(stream, 0x00, last ? (byte)0x01 : (byte)0x00, streamId, data.Slice(offset, grant), writeLock.Connection).ConfigureAwait(false); }
            finally { writeLock.Release(); }
            offset += grant;
        }
    }

    private static async Task SendH2SimpleStatusAsync(
        Stream stream, WriteGate writeLock, H2FlowControl flow, H2StreamState st,
        int streamId, int status, string message, CancellationToken ct)
    {
        byte[] body = Encoding.UTF8.GetBytes(message);
        byte[] hdrs = HpackEncoder.Encode(new KeyValuePair<string, string>[]
        {
            new(":status", status.ToString(CultureInfo.InvariantCulture)),
            new("content-type", "text/plain; charset=utf-8"),
            new("content-length", body.Length.ToString(CultureInfo.InvariantCulture))
        });
        await WriteHeaderBlockFramesAsync(stream, writeLock, flow.PeerMaxFrameSize, streamId, hdrs, endStream: body.Length == 0, ct).ConfigureAwait(false);
        if (body.Length > 0)
            await WriteFlowControlledDataAsync(stream, writeLock, flow, st, streamId, body, endStream: true, ct).ConfigureAwait(false);
    }

    private static Task SendRstStreamAsync(Stream stream, WriteGate writeLock, int streamId, uint errorCode, CancellationToken ct)
    {
        byte[] payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, errorCode);
        return WriteFrameAsync(stream, writeLock, 0x03, 0x00, streamId, payload, ct);
    }

    private static Task SendGoAwayAsync(Stream stream, WriteGate writeLock, int lastStreamId, uint errorCode, CancellationToken ct)
    {
        byte[] payload = new byte[8];
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(0, 4), lastStreamId & 0x7FFF_FFFF);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4, 4), errorCode);
        return WriteFrameAsync(stream, writeLock, 0x07, 0x00, 0, payload, ct);
    }

    private static async Task WriteFrameAsync(Stream stream, WriteGate writeLock, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        await writeLock.WaitAsync(ct).ConfigureAwait(false);
        try { await WriteFrameUnlockedAsync(stream, type, flags, streamId, payload, writeLock.Connection).ConfigureAwait(false); }
        finally { writeLock.Release(); }
    }

    private static async Task WriteFrameUnlockedAsync(Stream stream, byte type, byte flags, int streamId, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        byte[] hdr = new byte[9];
        int len = payload.Length;
        hdr[0] = (byte)(len >> 16);
        hdr[1] = (byte)(len >> 8);
        hdr[2] = (byte)len;
        hdr[3] = type;
        hdr[4] = flags;
        BinaryPrimitives.WriteInt32BigEndian(hdr.AsSpan(5, 4), streamId & 0x7FFF_FFFF);
        await stream.WriteAsync(hdr, ct).ConfigureAwait(false);
        if (!payload.IsEmpty)
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    // ---- HTTP/1.1 Fallback Handler (same TLS/TCP port, streaming response) ----

    /// <summary>Requests one after another on one connection, as HTTP/1.1 clients expect: a new
    /// connection for each would cost them a TLS handshake every time.</summary>
    private async Task ServeHttp11Async(TcpClient tcp, Stream stream, ReadOnlyMemory<byte> prefetched, CancellationToken ct)
    {
        while (await ServeHttp11RequestAsync(tcp, stream, prefetched, ct).ConfigureAwait(false))
            prefetched = ReadOnlyMemory<byte>.Empty;
    }

    /// <summary>One request and its response. True when the connection can carry another: only after a
    /// plain, complete exchange whose end both sides agree on; anything unusual closes it.</summary>
    private async Task<bool> ServeHttp11RequestAsync(TcpClient tcp, Stream stream, ReadOnlyMemory<byte> prefetched, CancellationToken ct)
    {
        using var headerMs = new MemoryStream();
        if (!prefetched.IsEmpty) headerMs.Write(prefetched.Span);
        byte[] tmp = new byte[4096];
        int headerEnd;
        while ((headerEnd = FindCrlfCrlf(headerMs.GetBuffer().AsSpan(0, (int)headerMs.Length))) < 0)
        {
            if (headerMs.Length > MaxInboundHeaderBlockBytes)
            {
                await WriteHttp11SimpleAsync(stream, 431, "Request Header Fields Too Large", "Headers exceed limit.", ct).ConfigureAwait(false);
                return false;
            }
            int n = await ReadChunkWithTimeoutAsync(stream, tmp, ct).ConfigureAwait(false);
            if (n == 0) return false;
            headerMs.Write(tmp, 0, n);
        }

        string headText = Encoding.ASCII.GetString(headerMs.GetBuffer(), 0, headerEnd);
        string[] lines = headText.Split("\r\n");
        if (lines.Length == 0) return false;
        string[] parts = lines[0].Split(' ');
        if (parts.Length < 2) return false;
        string method = parts[0];
        string path = parts[1];

        var headers = new List<KeyValuePair<string, string>>();
        string? contentType = null;
        string? hostHeader = null;
        long? contentLength = null;
        bool hasChunkedTe = false;
        bool keepAlive = parts.Length == 3 && parts[2] == "HTTP/1.1";
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0 || lines[i][0] is ' ' or '\t') keepAlive = false;
            if (colon <= 0) continue;
            string k = lines[i][..colon].Trim();
            string v = lines[i][(colon + 1)..].Trim();
            if (k.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                if (hostHeader is not null)
                {
                    await WriteHttp11SimpleAsync(stream, 400, "Bad Request", "Duplicate Host header.", ct).ConfigureAwait(false);
                    return false;
                }
                hostHeader = v;
            }
            else if (k.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) contentType = v;
            else if (k.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     v.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                hasChunkedTe = true;
            else if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                if (!long.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out long parsedCl) || parsedCl < 0)
                {
                    await WriteHttp11SimpleAsync(stream, 400, "Bad Request", "Invalid Content-Length.", ct).ConfigureAwait(false);
                    return false;
                }
                if (contentLength is { } prevCl && prevCl != parsedCl)
                {
                    await WriteHttp11SimpleAsync(stream, 400, "Bad Request", "Conflicting Content-Length.", ct).ConfigureAwait(false);
                    return false;
                }
                contentLength = parsedCl;
            }
            if (k.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) || k.Equals("Upgrade", StringComparison.OrdinalIgnoreCase) ||
                (k.Equals("Connection", StringComparison.OrdinalIgnoreCase) && !v.Equals("keep-alive", StringComparison.OrdinalIgnoreCase)))
                keepAlive = false;
            headers.Add(new(k, v));
        }

        if (!IsAllowedHostHeader(hostHeader))
        {
            await WriteHttp11SimpleAsync(stream, 421, "Misdirected Request", "Misdirected Request: loopback Host required.", ct).ConfigureAwait(false);
            return false;
        }
        if (!AuthorizeToken(headers))
        {
            await WriteHttp11SimpleAsync(stream, 401, "Unauthorized", "Unauthorized: gateway token required.", ct).ConfigureAwait(false);
            return false;
        }
        if (RefuseCrossSite(method, headers) is { } crossSite)
        {
            await WriteHttp11SimpleAsync(stream, 403, "Forbidden", $"Forbidden: {crossSite}.", ct).ConfigureAwait(false);
            return false;
        }
        if (hasChunkedTe)
        {
            await WriteHttp11SimpleAsync(stream, 501, "Not Implemented", "Chunked HTTP/1.1 request bodies are not supported on the HTTP/2 listener; send Content-Length or use HTTP/2.", ct).ConfigureAwait(false);
            return false;
        }

        long expectedLen = contentLength ?? 0;
        if (expectedLen > _maxRequestBodyBytes)
        {
            await WriteHttp11SimpleAsync(stream, 413, "Payload Too Large", "Request body too large.", ct).ConfigureAwait(false);
            return false;
        }

        using var bodyMs = new MemoryStream();
        int bodyStart = headerEnd + 4;
        int extra = (int)headerMs.Length - bodyStart;
        if (extra > expectedLen) keepAlive = false;   // sent ahead of the response: dropped, as before
        if (extra > 0 && expectedLen > 0)
            bodyMs.Write(headerMs.GetBuffer(), bodyStart, (int)Math.Min(extra, expectedLen));
        while (bodyMs.Length < expectedLen)
        {
            int toRead = (int)Math.Min(tmp.Length, expectedLen - bodyMs.Length);
            int n = await ReadChunkWithTimeoutAsync(stream, tmp.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n == 0) return false; // Client disconnected mid-body; do not forward truncated payload.
            bodyMs.Write(tmp, 0, n);
        }
        bodyMs.Position = 0;

        Interlocked.Increment(ref _requestsServed);
        var gwReq = new GatewayRequest(method, path, StripTokenHeader(headers), bodyMs.Length > 0 ? bodyMs : null, contentType)
        {
            ContentLength = bodyMs.Length > 0 ? bodyMs.Length : null
        };

        // A caller that has closed its connection is not read from while its response is relayed, so
        // this is what notices it. As on the other listener, a request that may change something is
        // left to reach the site.
        using var caller = _gateway.Callers.Watch(tcp.Client.LocalEndPoint, tcp.Client.RemoteEndPoint, ct);
        bool onlyReads = method.Equals("GET", StringComparison.OrdinalIgnoreCase) || method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        GatewayResponse resp;
        try { resp = await ForwardAsync(gwReq, onlyReads ? caller.Token : ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (caller.Left) { return false; }
        catch (GatewayRouteNotFoundException ex) { await WriteHttp11SimpleAsync(stream, 404, "Not Found", ex.Message, ct).ConfigureAwait(false); return false; }
        catch (GatewayHostNotAllowedException ex) { await WriteHttp11SimpleAsync(stream, 403, "Forbidden", ex.Message, ct).ConfigureAwait(false); return false; }
        catch (GatewayTargetException ex) { await WriteHttp11SimpleAsync(stream, 400, "Bad Request", ex.Message, ct).ConfigureAwait(false); return false; }
        catch (Exception ex) { await WriteHttp11SimpleAsync(stream, 502, "Bad Gateway", ex.Message, ct).ConfigureAwait(false); return false; }

        using (resp.Lifetime)
        {
            string? declaredCl = resp.Headers.FirstOrDefault(h => h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)).Value;
            bool useChunked = declaredCl is null && !method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) && resp.StatusCode is not (204 or 304);

            bool noBody = method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) || resp.StatusCode is 204 or 304;
            long declared = -1, sent = 0;
            // An open connection keeps its slot while it waits for the next request: past half of them,
            // each is closed after its response, so idle ones never keep a new caller out.
            if (_connSlots.CurrentCount <= _connCap / 2) keepAlive = false;
            if (resp.StatusCode < 200 || (!noBody && !useChunked && !long.TryParse(declaredCl, NumberStyles.None, CultureInfo.InvariantCulture, out declared)))
                keepAlive = false;

            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(resp.StatusCode).Append(' ').Append(resp.ReasonPhrase ?? "OK").Append("\r\n");
            foreach (var h in resp.Headers)
            {
                if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                    h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                    continue;
                sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
            }
            if (useChunked) sb.Append("Transfer-Encoding: chunked\r\n");
            sb.Append(keepAlive ? "\r\n" : "Connection: close\r\n\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct).ConfigureAwait(false);

            if (!method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) && resp.StatusCode is not (204 or 304))
            {
                byte[] copyBuf = ArrayPool<byte>.Shared.Rent(16_384);
                try
                {
                    int n;
                    while ((n = await resp.Body.ReadAsync(copyBuf.AsMemory(0, 16_384), caller.Token).ConfigureAwait(false)) > 0)
                    {
                        if (useChunked)
                        {
                            byte[] hex = Encoding.ASCII.GetBytes(n.ToString("x", CultureInfo.InvariantCulture) + "\r\n");
                            await stream.WriteAsync(hex, ct).ConfigureAwait(false);
                            await stream.WriteAsync(copyBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                            await stream.WriteAsync("\r\n"u8.ToArray(), ct).ConfigureAwait(false);
                        }
                        else
                        {
                            await stream.WriteAsync(copyBuf.AsMemory(0, n), ct).ConfigureAwait(false);
                            sent += n;
                        }
                        await stream.FlushAsync(ct).ConfigureAwait(false);
                        caller.Reached();
                    }
                    if (useChunked)
                    {
                        await stream.WriteAsync("0\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
                        await stream.FlushAsync(ct).ConfigureAwait(false);
                    }
                }
                finally { ArrayPool<byte>.Shared.Return(copyBuf); }
            }
            else
            {
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }
            return keepAlive && (noBody || useChunked || sent == declared);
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

    private bool IsAllowedHostHeader(string? host)
    {
        if (!_enforceLoopbackHost) return true;
        if (string.IsNullOrWhiteSpace(host)) return false;
        string h = host.Trim();
        if (h.StartsWith('['))
        {
            int close = h.IndexOf(']');
            if (close <= 1) return false;
            if (close < h.Length - 1)
            {
                if (h[close + 1] != ':' || !IsValidPort(h[(close + 2)..])) return false;
            }
            h = h[1..close];
        }
        else
        {
            int firstColon = h.IndexOf(':');
            if (firstColon >= 0)
            {
                if (firstColon == 0 || h.IndexOf(':', firstColon + 1) >= 0 || !IsValidPort(h[(firstColon + 1)..]))
                    return false;
                h = h[..firstColon];
            }
        }
        return h.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
               h.Equals("127.0.0.1", StringComparison.Ordinal) ||
               h.Equals("::1", StringComparison.Ordinal);
    }

    private static bool IsValidPort(string s) =>
        int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int port) && port is >= 1 and <= 65535;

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

    private async Task<int> ReadChunkWithTimeoutAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        rCts.CancelAfter(_idleReadTimeout);
        return await s.ReadAsync(dst, rCts.Token).ConfigureAwait(false);
    }

    private async Task<int> ReadExactWithTimeoutAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        int total = 0;
        while (total < dst.Length)
        {
            int n = await ReadChunkWithTimeoutAsync(s, dst[total..], ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    private async Task<int> ReadAtLeastWithTimeoutAsync(Stream s, Memory<byte> dst, int minBytes, CancellationToken ct)
    {
        int total = 0;
        while (total < minBytes)
        {
            int n = await ReadChunkWithTimeoutAsync(s, dst[total..], ct).ConfigureAwait(false);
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
        Task[] conns;
        lock (_connLock) conns = _inFlightConns.Values.ToArray();
        if (conns.Length > 0)
            try { await Task.WhenAll(conns).WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch { }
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
            if (value < max) { ms.WriteByte((byte)(firstBytePrefix | value)); return; }
            ms.WriteByte((byte)(firstBytePrefix | max));
            value -= max;
            while (value >= 128) { ms.WriteByte((byte)((value & 0x7F) | 0x80)); value >>= 7; }
            ms.WriteByte((byte)value);
        }
    }

    internal sealed class HpackDecoder
    {
        private readonly List<(string Name, string Value)> _dynamic = new();
        private readonly int _settingsMaxTableSize;
        private int _dynamicSize;
        private int _maxDynamicSize;

        public HpackDecoder(int settingsMaxTableSize = DefaultHeaderTableSize)
        {
            _settingsMaxTableSize = settingsMaxTableSize;
            _maxDynamicSize = settingsMaxTableSize;
        }

        public List<(string Name, string Value)> Decode(ReadOnlySpan<byte> data)
        {
            var result = new List<(string, string)>();
            int pos = 0;
            bool allowSizeUpdate = true;
            while (pos < data.Length)
            {
                byte b = data[pos];
                if ((b & 0x80) != 0) // Indexed Header Field
                {
                    allowSizeUpdate = false;
                    int idx = ReadInt(data, ref pos, 7);
                    result.Add(GetEntry(idx));
                }
                else if ((b & 0x40) != 0) // Literal with Incremental Indexing
                {
                    allowSizeUpdate = false;
                    int idx = ReadInt(data, ref pos, 6);
                    string name = idx == 0 ? ReadString(data, ref pos) : GetEntry(idx).Name;
                    string val = ReadString(data, ref pos);
                    AddDynamic(name, val);
                    result.Add((name, val));
                }
                else if ((b & 0x20) != 0) // Dynamic Table Size Update (RFC 7541 §4.2 & §6.3)
                {
                    if (!allowSizeUpdate) throw new InvalidDataException("HPACK size update after header field");
                    int newMax = ReadInt(data, ref pos, 5);
                    if (newMax > _settingsMaxTableSize) throw new InvalidDataException("HPACK size update exceeds SETTINGS_HEADER_TABLE_SIZE");
                    _maxDynamicSize = newMax;
                    Evict();
                }
                else // Literal without Indexing (0x00) or Never Indexed (0x10)
                {
                    allowSizeUpdate = false;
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
            long value = data[pos++] & mask;
            if (value < mask) return (int)value;
            int shift = 0;
            while (pos < data.Length)
            {
                byte b = data[pos++];
                if (shift > 28) throw new InvalidDataException("HPACK int overflow");
                long add = (long)(b & 0x7F) << shift;
                value += add;
                if (value > int.MaxValue) throw new InvalidDataException("HPACK int overflow");
                if ((b & 0x80) == 0) return (int)value;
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

    internal static class HpackHuffman
    {
        private sealed class Node { public Node? Zero; public Node? One; public int Symbol = -1; }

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

        // Below both tables: static fields are set in the order they are written.
        private static readonly Node Root = BuildTree();
    }
}
