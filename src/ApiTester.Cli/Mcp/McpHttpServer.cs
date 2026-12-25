using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Mcp;

/// <summary>Zero-admin loopback-only MCP Streamable HTTP transport (<c>127.0.0.1</c> only) built on
/// raw <see cref="TcpListener"/> (zero Windows URL-ACL or administrator privileges required).
/// Enforces strict loopback <c>Host</c> and <c>Origin</c> checks, constant-time bearer-token
/// authentication, <c>Mcp-Session-Id</c> tracking, and JSON-RPC dispatch returning
/// either <c>application/json</c> or <c>text/event-stream</c> (SSE).
/// <para>Messages are divided as over stdio: tool calls and resource reads take turns, because they
/// share the session's captured state, and everything else (ping, listings, cancellation) is served
/// at once beside them. A call ends early when it is cancelled or its client disconnects.</para></summary>
public sealed class McpHttpServer : IAsyncDisposable
{
    public const int MaxHeaderBytes = 32 * 1024;
    public const int MaxBodyBytes = 2 * 1024 * 1024;
    public const int MaxConcurrentConnections = 32;
    private static readonly TimeSpan WriteTimeout = TimeSpan.FromSeconds(15);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly McpServer _server;
    private readonly byte[] _expectedTokenHash;
    private readonly object _sessionLock = new();
    /// <summary>The session of the first client, and of one that sends no session id.</summary>
    private volatile string _sessionId = NewId();
    private bool _firstGiven;
    /// <summary>A session for each further client, so that one that ends its own ends no other. The
    /// oldest goes when there are too many: its client gets a 404 and starts a new one.</summary>
    private readonly List<string> _moreSessions = new();
    private const int MaxSessions = 256;
    private readonly TcpListener _listener;
    /// <summary>The turn of a message that <see cref="McpServer.NeedsWorker"/> describes.</summary>
    private readonly SemaphoreSlim _callTurn = new(1, 1);
    /// <summary>Held while any other message is served: two of those never run at once either, as
    /// they never do over stdio.</summary>
    private readonly object _quickLock = new();
    /// <summary>The calls that run or wait for their turn; also the lock for this list.</summary>
    private readonly List<(string Caller, string? Key, CancellationTokenSource Cts)> _calls = new();
    private readonly SemaphoreSlim _connectionSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly TextWriter _log;
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptLoop;
    private bool _disposed;

    public int Port { get; private set; }
    public string SessionId => _sessionId;
    public string EndpointUrl => $"http://127.0.0.1:{Port}/mcp";

    public McpHttpServer(McpServer server, int port, string bearerToken, TextWriter? log = null)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (string.IsNullOrWhiteSpace(bearerToken))
            throw new ArgumentException("Bearer token must not be empty.", nameof(bearerToken));
        if (port is < 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 0 and 65535.");

        _server = server;
        _expectedTokenHash = SHA256.HashData(Utf8NoBom.GetBytes(bearerToken));
        _log = log ?? TextWriter.Null;
        _listener = new TcpListener(IPAddress.Loopback, port);
    }

    public static string GenerateToken() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public void Start()
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    public async Task RunUntilCancelledAsync(CancellationToken ct)
    {
        Start();
        using var reg = ct.Register(() =>
        {
            try { _cts.Cancel(); _listener.Stop(); } catch { }
        });
        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _connectionSlots.WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }

            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { _connectionSlots.Release(); break; }
            catch (SocketException) when (ct.IsCancellationRequested) { _connectionSlots.Release(); break; }
            catch (ObjectDisposedException) { _connectionSlots.Release(); break; }
            catch (Exception ex)
            {
                _connectionSlots.Release();
                WriteLog($"mcp http accept error: {ex.Message}");
                continue;
            }

            _ = Task.Run(async () =>
            {
                try { await HandleClientAsync(client, ct).ConfigureAwait(false); }
                finally
                {
                    try { _connectionSlots.Release(); } catch (ObjectDisposedException) { }
                }
            }, CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            client.ReceiveTimeout = 15_000;
            client.SendTimeout = 15_000;
            try
            {
                using var stream = client.GetStream();
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(TimeSpan.FromSeconds(15));

                var req = await ReadRequestAsync(stream, readCts.Token).ConfigureAwait(false);
                if (req is null) return;
                if (req.ErrorStatus is { } errStatus)
                {
                    await WriteResponseAsync(stream, errStatus, req.ErrorReason ?? "Bad Request",
                        "application/json; charset=utf-8",
                        $"{{\"error\":\"{EscapeJson(req.ErrorBody ?? "Bad request")}\"}}",
                        extraHeaders: null, ct).ConfigureAwait(false);
                    await UnreadRequest.EndAsync(stream, ct).ConfigureAwait(false);
                    return;
                }

                // 1. Strict loopback Host header check (blocks DNS rebinding)
                if (!req.Headers.TryGetValue("host", out string? host) || !IsLoopbackHostHeader(host))
                {
                    await WriteJsonErrorAsync(stream, 403, "Forbidden", "Forbidden Host header (loopback only).", ct).ConfigureAwait(false);
                    return;
                }

                // 2. Strict Origin validation (blocks cross-site browser requests)
                if (req.Headers.TryGetValue("origin", out string? origin) && !IsLoopbackOrigin(origin))
                {
                    await WriteJsonErrorAsync(stream, 403, "Forbidden", "Forbidden Origin header (loopback only).", ct).ConfigureAwait(false);
                    return;
                }

                string path = req.Target;
                int q = path.IndexOf('?');
                if (q >= 0) path = path[..q];

                // Unauthenticated minimal liveness endpoint (exposes zero secrets/policy)
                if (req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
                    path.Equals("/mcp/health", StringComparison.Ordinal))
                {
                    await WriteResponseAsync(stream, 200, "OK", "application/json; charset=utf-8",
                        "{\"status\":\"ok\",\"transport\":\"streamable-http\"}", null, ct).ConfigureAwait(false);
                    return;
                }

                if (!path.Equals("/mcp", StringComparison.Ordinal))
                {
                    await WriteJsonErrorAsync(stream, 404, "Not Found", "Not found. Use POST /mcp.", ct).ConfigureAwait(false);
                    return;
                }

                // 3. Constant-time Bearer authentication
                if (!req.Headers.TryGetValue("authorization", out string? auth) || !VerifyBearer(auth))
                {
                    await WriteResponseAsync(stream, 401, "Unauthorized", "application/json; charset=utf-8",
                        "{\"error\":\"Unauthorized: missing or invalid Bearer token.\"}",
                        new[] { "WWW-Authenticate: Bearer realm=\"certapi-mcp\"" }, ct).ConfigureAwait(false);
                    return;
                }

                if (req.Method.Equals("DELETE", StringComparison.OrdinalIgnoreCase))
                {
                    if (!req.Headers.TryGetValue("mcp-session-id", out string? delSid) ||
                        string.IsNullOrWhiteSpace(delSid) || !EndSession(delSid.Trim()))
                    {
                        await WriteJsonErrorAsync(stream, 404, "Not Found", "Unknown or missing Mcp-Session-Id.", ct).ConfigureAwait(false);
                        return;
                    }
                    await WriteResponseAsync(stream, 204, "No Content", null, null, null, ct).ConfigureAwait(false);
                    return;
                }

                if (!req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(stream, 405, "Method Not Allowed", "application/json; charset=utf-8",
                        "{\"error\":\"Method not allowed. Use POST /mcp.\"}",
                        new[] { "Allow: POST, DELETE" }, ct).ConfigureAwait(false);
                    return;
                }

                if (!req.Headers.TryGetValue("content-type", out string? contentType) ||
                    !contentType.TrimStart().StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
                {
                    await WriteJsonErrorAsync(stream, 415, "Unsupported Media Type", "Content-Type must be application/json.", ct).ConfigureAwait(false);
                    return;
                }

                string? currentSid = req.Headers.TryGetValue("mcp-session-id", out string? clientSid) &&
                    !string.IsNullOrWhiteSpace(clientSid) ? clientSid.Trim() : null;
                if (currentSid is not null && !KnowsSession(currentSid))
                {
                    await WriteJsonErrorAsync(stream, 404, "Not Found", "Unknown Mcp-Session-Id.", ct).ConfigureAwait(false);
                    return;
                }

                string bodyText;
                try { bodyText = StrictUtf8.GetString(req.Body); }
                catch (DecoderFallbackException)
                {
                    await WriteJsonErrorAsync(stream, 400, "Bad Request", "Request body must be valid UTF-8.", ct).ConfigureAwait(false);
                    return;
                }

                if (string.IsNullOrWhiteSpace(bodyText))
                {
                    await WriteJsonErrorAsync(stream, 400, "Bad Request", "Request body is empty.", ct).ConfigureAwait(false);
                    return;
                }

                bool wantsSse = req.Headers.TryGetValue("accept", out string? accept) &&
                                accept.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase);

                IReadOnlyList<string> notifications = Array.Empty<string>();
                // Every client numbers its own requests, mostly from the same first number, so the id
                // alone does not say whose call it is. The program's name narrows it down.
                string caller = req.Headers.GetValueOrDefault("user-agent") ?? "";
                bool starts = false;
                // Events go out as they come. The first one takes the head of the response with it.
                bool streaming = false;
                void SendEvent(string line)
                {
                    try
                    {
                        if (!streaming) stream.Write(Head(200, "OK", "text/event-stream; charset=utf-8", null, SessionHeaders()));
                        streaming = true;
                        stream.Write(Utf8NoBom.GetBytes("event: message\ndata: " + line + "\n\n"));
                    }
                    catch (IOException) { /* the client is gone, which ends the call too */ }
                }
                string[] SessionHeaders() => [$"Mcp-Session-Id: {currentSid ?? (starts ? StartSession() : _sessionId)}"];
                if (McpServer.Parse(bodyText, out string? response) is { } message)
                {
                    starts = message.ValueKind == JsonValueKind.Object && message.TryGetProperty("method", out var asked) &&
                             asked.ValueKind == JsonValueKind.String && asked.ValueEquals("initialize");
                    if (message.ValueKind == JsonValueKind.Object && McpServer.IsCancellation(message, out string? cancelled))
                        CancelCall(caller, cancelled);
                    else if (McpServer.NeedsWorker(message))
                        (notifications, response) = await CallAsync(message, caller, stream, wantsSse ? SendEvent : null, ct).ConfigureAwait(false);
                    else
                        lock (_quickLock) (notifications, response) = _server.ServeSingle(message, ct);
                }

                if (streaming)
                {
                    if (response is not null) SendEvent(response);
                    return;
                }
                var sessionHeaders = SessionHeaders();

                // JSON-RPC notifications return 202 Accepted with no body
                if (response is null && notifications.Count == 0)
                {
                    await WriteResponseAsync(stream, 202, "Accepted", null, null, sessionHeaders, ct).ConfigureAwait(false);
                    return;
                }

                if (wantsSse)
                {
                    var sse = new StringBuilder();
                    foreach (var n in notifications)
                    {
                        sse.Append("event: message\ndata: ").Append(n).Append("\n\n");
                    }
                    if (response is not null)
                    {
                        sse.Append("event: message\ndata: ").Append(response).Append("\n\n");
                    }
                    await WriteResponseAsync(stream, 200, "OK", "text/event-stream; charset=utf-8",
                        sse.ToString(), sessionHeaders, ct).ConfigureAwait(false);
                }
                else
                {
                    await WriteResponseAsync(stream, 200, "OK", "application/json; charset=utf-8",
                        response ?? "{}", sessionHeaders, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            catch (Exception ex)
            {
                WriteLog($"mcp http error: {ex.Message}");
            }
        }
    }

    private static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    private static bool Same(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Utf8NoBom.GetBytes(a), Utf8NoBom.GetBytes(b));

    private bool KnowsSession(string id)
    {
        lock (_sessionLock) return Same(id, _sessionId) || _moreSessions.Exists(s => Same(id, s));
    }

    private string StartSession()
    {
        lock (_sessionLock)
        {
            if (!_firstGiven)
            {
                _firstGiven = true;
                return _sessionId;
            }
            if (_moreSessions.Count >= MaxSessions) _moreSessions.RemoveAt(0);
            _moreSessions.Add(NewId());
            return _moreSessions[^1];
        }
    }

    private bool EndSession(string id)
    {
        lock (_sessionLock)
        {
            if (!Same(id, _sessionId)) return _moreSessions.RemoveAll(s => Same(id, s)) > 0;
            _sessionId = NewId();
            _firstGiven = false;
            return true;
        }
    }

    /// <summary>Serves a message that takes its turn. It ends early on <c>notifications/cancelled</c>,
    /// when its client disconnects, and when the server stops, also while it waits.</summary>
    private async Task<(IReadOnlyList<string> Notifications, string? Response)> CallAsync(
        JsonElement message, string caller, NetworkStream client, Action<string>? notify, CancellationToken ct)
    {
        using var call = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var answered = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var entry = (caller, message.ValueKind == JsonValueKind.Object ? McpServer.KeyOf(message) : null, call);
        lock (_calls) _calls.Add(entry);
        var watch = CancelOnDisconnectAsync(client, call, answered.Token);
        bool started = false;
        try
        {
            await _callTurn.WaitAsync(call.Token).ConfigureAwait(false);
            try
            {
                started = !call.IsCancellationRequested;
                var served = started ? _server.ServeSingle(message, call.Token, notify) : default;
                if (!call.IsCancellationRequested) return served;
            }
            finally { _callTurn.Release(); }
        }
        catch (OperationCanceledException) when (call.IsCancellationRequested) { }
        finally
        {
            lock (_calls) _calls.Remove(entry);
            answered.Cancel();
            await watch.ConfigureAwait(false);
        }
        ct.ThrowIfCancellationRequested();
        return (Array.Empty<string>(), McpServer.CancelledReply(message, started));
    }

    /// <summary>Cancels the call a <c>notifications/cancelled</c> names. When two clients of the same
    /// program have a call with that id, neither is touched: ending the wrong one is worse than
    /// letting a cancelled one finish, which the protocol allows.</summary>
    private void CancelCall(string caller, string? key)
    {
        if (key is null) return;
        CancellationTokenSource call;
        lock (_calls)
        {
            var named = _calls.FindAll(c => c.Key == key && c.Caller == caller);
            if (named.Count != 1)
            {
                if (named.Count > 1) WriteLog($"mcp http: not cancelling request {key}: {named.Count} calls have that id");
                return;
            }
            call = named[0].Cts;
        }
        // Outside the lock, because what waits for the cancellation may run right here.
        try { call.Cancel(); } catch (ObjectDisposedException) { /* it has just finished */ }
    }

    /// <summary>Cancels <paramref name="call"/> when its client closes the connection before the answer.</summary>
    private static async Task CancelOnDisconnectAsync(NetworkStream client, CancellationTokenSource call, CancellationToken answered)
    {
        byte[] ignored = new byte[256];   // one request per connection: whatever else comes is not read as one
        try
        {
            while (await client.ReadAsync(ignored, answered).ConfigureAwait(false) > 0) { }
            call.Cancel();
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            try { call.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private bool VerifyBearer(string authHeader)
    {
        if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return false;
        string candidate = authHeader[7..].Trim();
        if (candidate.Length == 0) return false;
        byte[] hash = SHA256.HashData(Utf8NoBom.GetBytes(candidate));
        return CryptographicOperations.FixedTimeEquals(hash, _expectedTokenHash);
    }

    internal static bool IsLoopbackHostHeader(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string h = host.Trim();
        if (h.StartsWith('['))
        {
            int end = h.IndexOf(']');
            if (end <= 1) return false;
            string addr = h[1..end];
            if (addr != "::1") return false;
            if (end == h.Length - 1) return true;
            return h[end + 1] == ':' && int.TryParse(h[(end + 2)..], out int p) && p is >= 1 and <= 65535;
        }
        int colon = h.IndexOf(':');
        string name = colon >= 0 ? h[..colon] : h;
        if (colon >= 0 && (!int.TryParse(h[(colon + 1)..], out int port) || port is < 1 or > 65535))
            return false;
        return name.Equals("127.0.0.1", StringComparison.Ordinal) ||
               name.Equals("localhost", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsLoopbackOrigin(string? origin)
    {
        if (string.IsNullOrWhiteSpace(origin)) return false;
        if (!Uri.TryCreate(origin.Trim(), UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        return uri.Host.Equals("127.0.0.1", StringComparison.Ordinal) ||
               uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
               uri.Host.Equals("::1", StringComparison.Ordinal) ||
               uri.Host.Equals("[::1]", StringComparison.Ordinal);
    }

    private sealed class ParsedHttpRequest
    {
        public string Method = "";
        public string Target = "";
        public Dictionary<string, string> Headers = new(StringComparer.OrdinalIgnoreCase);
        public byte[] Body = Array.Empty<byte>();
        public int? ErrorStatus;
        public string? ErrorReason;
        public string? ErrorBody;
    }

    private static async Task<ParsedHttpRequest?> ReadRequestAsync(NetworkStream stream, CancellationToken ct)
    {
        var buffer = new MemoryStream();
        byte[] chunk = new byte[4096];
        int headerEnd = -1;

        while (headerEnd < 0)
        {
            int n = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (n == 0) return buffer.Length == 0 ? null : new ParsedHttpRequest { ErrorStatus = 400, ErrorReason = "Bad Request", ErrorBody = "Incomplete HTTP request." };
            buffer.Write(chunk, 0, n);
            headerEnd = FindHeaderTerminator(buffer.GetBuffer(), (int)buffer.Length);
            if (headerEnd > MaxHeaderBytes || (headerEnd < 0 && buffer.Length > MaxHeaderBytes))
                return new ParsedHttpRequest { ErrorStatus = 431, ErrorReason = "Request Header Fields Too Large", ErrorBody = "HTTP headers exceed 32 KiB limit." };
        }

        byte[] raw = buffer.GetBuffer();
        int totalRead = (int)buffer.Length;
        string headerBlock = Encoding.ASCII.GetString(raw, 0, headerEnd);
        string[] lines = headerBlock.Split("\r\n");
        if (lines.Length == 0) return new ParsedHttpRequest { ErrorStatus = 400, ErrorReason = "Bad Request", ErrorBody = "Empty request line." };

        string[] reqParts = lines[0].Split(' ');
        if (reqParts.Length != 3 || !reqParts[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
            return new ParsedHttpRequest { ErrorStatus = 400, ErrorReason = "Bad Request", ErrorBody = "Malformed HTTP request line." };

        var req = new ParsedHttpRequest { Method = reqParts[0], Target = reqParts[1] };
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            string k = lines[i][..colon].Trim();
            string v = lines[i][(colon + 1)..].Trim();
            if (req.Headers.ContainsKey(k))
                req.Headers[k] = req.Headers[k] + ", " + v;
            else
                req.Headers[k] = v;
        }

        int bodyOffset = headerEnd + 4;
        int alreadyReadBody = totalRead - bodyOffset;

        if (req.Headers.TryGetValue("transfer-encoding", out string? te) &&
            te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
        {
            var bodyStream = new MemoryStream();
            var residual = new MemoryStream();
            if (alreadyReadBody > 0) residual.Write(raw, bodyOffset, alreadyReadBody);
            residual.Position = 0;

            var (ok, status, reason, err) = await ReadChunkedBodyAsync(residual, stream, bodyStream, ct).ConfigureAwait(false);
            if (!ok) return new ParsedHttpRequest { ErrorStatus = status, ErrorReason = reason, ErrorBody = err };
            req.Body = bodyStream.ToArray();
            return req;
        }

        int contentLength = 0;
        if (req.Headers.TryGetValue("content-length", out string? clRaw))
        {
            if (!int.TryParse(clRaw.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out contentLength) || contentLength < 0)
                return new ParsedHttpRequest { ErrorStatus = 400, ErrorReason = "Bad Request", ErrorBody = "Invalid Content-Length." };
            if (contentLength > MaxBodyBytes)
                return new ParsedHttpRequest { ErrorStatus = 413, ErrorReason = "Payload Too Large", ErrorBody = "Request body exceeds 2 MiB limit." };
        }

        if (contentLength > 0)
        {
            byte[] body = new byte[contentLength];
            int copied = Math.Min(alreadyReadBody, contentLength);
            if (copied > 0) Buffer.BlockCopy(raw, bodyOffset, body, 0, copied);
            while (copied < contentLength)
            {
                int n = await stream.ReadAsync(body.AsMemory(copied, contentLength - copied), ct).ConfigureAwait(false);
                if (n == 0) return new ParsedHttpRequest { ErrorStatus = 400, ErrorReason = "Bad Request", ErrorBody = "Unexpected EOF in request body." };
                copied += n;
            }
            req.Body = body;
        }

        return req;
    }

    private static async Task<(bool Ok, int Status, string Reason, string Error)> ReadChunkedBodyAsync(
        MemoryStream residual, NetworkStream stream, MemoryStream output, CancellationToken ct)
    {
        var readerBuf = new List<byte>();
        byte[] tmp = new byte[4096];

        async Task<string?> ReadLineAsync()
        {
            while (true)
            {
                for (int i = 0; i < readerBuf.Count - 1; i++)
                {
                    if (readerBuf[i] == '\r' && readerBuf[i + 1] == '\n')
                    {
                        string line = Encoding.ASCII.GetString(readerBuf.GetRange(0, i).ToArray());
                        readerBuf.RemoveRange(0, i + 2);
                        return line;
                    }
                }
                if (readerBuf.Count > 4096) return null;
                int n = residual.Position < residual.Length
                    ? residual.Read(tmp, 0, tmp.Length)
                    : await stream.ReadAsync(tmp, ct).ConfigureAwait(false);
                if (n == 0) return null;
                for (int i = 0; i < n; i++) readerBuf.Add(tmp[i]);
            }
        }

        async Task<bool> ReadExactAsync(byte[] dest, int count)
        {
            int filled = 0;
            if (readerBuf.Count > 0)
            {
                int take = Math.Min(readerBuf.Count, count);
                readerBuf.CopyTo(0, dest, 0, take);
                readerBuf.RemoveRange(0, take);
                filled += take;
            }
            while (filled < count)
            {
                int n = residual.Position < residual.Length
                    ? residual.Read(dest, filled, count - filled)
                    : await stream.ReadAsync(dest.AsMemory(filled, count - filled), ct).ConfigureAwait(false);
                if (n == 0) return false;
                filled += n;
            }
            return true;
        }

        while (true)
        {
            string? sizeLine = await ReadLineAsync().ConfigureAwait(false);
            if (sizeLine is null) return (false, 400, "Bad Request", "Malformed chunked transfer encoding.");
            int semi = sizeLine.IndexOf(';');
            string hex = (semi >= 0 ? sizeLine[..semi] : sizeLine).Trim();
            if (!int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int chunkSize) || chunkSize < 0)
                return (false, 400, "Bad Request", "Invalid chunk size.");
            if (chunkSize == 0)
            {
                // Drain trailing CRLF
                _ = await ReadLineAsync().ConfigureAwait(false);
                return (true, 200, "OK", "");
            }
            if (output.Length + chunkSize > MaxBodyBytes)
                return (false, 413, "Payload Too Large", "Request body exceeds 2 MiB limit.");

            byte[] data = new byte[chunkSize];
            if (!await ReadExactAsync(data, chunkSize).ConfigureAwait(false))
                return (false, 400, "Bad Request", "Unexpected EOF in chunk.");
            output.Write(data, 0, chunkSize);

            byte[] crlf = new byte[2];
            if (!await ReadExactAsync(crlf, 2).ConfigureAwait(false) || crlf[0] != '\r' || crlf[1] != '\n')
                return (false, 400, "Bad Request", "Missing CRLF after chunk.");
        }
    }

    private static int FindHeaderTerminator(byte[] buf, int len)
    {
        for (int i = 0; i <= len - 4; i++)
        {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                return i;
        }
        return -1;
    }

    private static Task WriteJsonErrorAsync(NetworkStream stream, int status, string reason, string message, CancellationToken ct) =>
        WriteResponseAsync(stream, status, reason, "application/json; charset=utf-8",
            $"{{\"error\":\"{EscapeJson(message)}\"}}", null, ct);

    private static async Task WriteResponseAsync(
        NetworkStream stream, int status, string reason, string? contentType,
        string? body, IReadOnlyList<string>? extraHeaders, CancellationToken ct)
    {
        byte[] payload = body is not null ? Utf8NoBom.GetBytes(body) : Array.Empty<byte>();
        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        writeCts.CancelAfter(WriteTimeout);
        await stream.WriteAsync(Head(status, reason, contentType, payload.Length, extraHeaders), writeCts.Token).ConfigureAwait(false);
        if (payload.Length > 0)
            await stream.WriteAsync(payload, writeCts.Token).ConfigureAwait(false);
        await stream.FlushAsync(writeCts.Token).ConfigureAwait(false);
    }

    /// <summary>The head of a response. One whose length is not known yet ends with its connection.</summary>
    private static byte[] Head(int status, string reason, string? contentType, int? length, IReadOnlyList<string>? extraHeaders)
    {
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 ").Append(status).Append(' ').Append(reason).Append("\r\n");
        if (contentType is not null) sb.Append("Content-Type: ").Append(contentType).Append("\r\n");
        if (length is { } bytes) sb.Append("Content-Length: ").Append(bytes).Append("\r\n");
        sb.Append("Cache-Control: no-store\r\n");
        sb.Append("X-Content-Type-Options: nosniff\r\n");
        sb.Append("Connection: close\r\n");
        if (extraHeaders is not null)
        {
            foreach (var h in extraHeaders) sb.Append(h).Append("\r\n");
        }
        sb.Append("\r\n");

        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static string EscapeJson(string s) =>
        s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);

    private void WriteLog(string message)
    {
        try { lock (_log) { _log.WriteLine(message); _log.Flush(); } }
        catch (ObjectDisposedException) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { }
        }
        _cts.Dispose();
        _callTurn.Dispose();
        _connectionSlots.Dispose();
    }
}
