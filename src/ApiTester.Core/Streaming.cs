using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.WebSockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>One Server-Sent Event parsed from a <c>text/event-stream</c>: the optional event name,
/// the (possibly multi-line) data payload, and the optional id and retry hint as the server sent them.</summary>
public sealed record SseEvent(string? Event, string Data, string? Id, string? Retry);

/// <summary>Streams Server-Sent Events from an endpoint, authenticating with an optional client
/// certificate (mTLS). Parses the event-stream format per the WHATWG spec: <c>event:</c>, <c>data:</c>
/// (joined with newlines), <c>id:</c>, and <c>retry:</c> fields, blank line dispatches, and <c>:</c> comments.</summary>
public static class SseClient
{
    private const string EventStream = "text/event-stream";

    /// <summary>How long a server may take to send its response headers. Ten times what a WebSocket
    /// handshake gets, because some servers send them only with the first event. It is about where
    /// browsers give up on an EventSource, so a stream that works in a page works here.</summary>
    public static readonly TimeSpan DefaultAnswerWithin = TimeSpan.FromSeconds(300);

    /// <param name="answerWithin">How long to wait for the response headers;
    /// <see cref="DefaultAnswerWithin"/> when null.</param>
    /// <param name="connectWithin">How long the server may stay silent during the TLS handshake.</param>
    /// <param name="answered">Called when the headers have arrived, before the first event.</param>
    /// <param name="answerHint">Added to the error when <paramref name="answerWithin"/> runs out.</param>
    public static async IAsyncEnumerable<SseEvent> StreamAsync(
        string url,
        X509Certificate2? clientCertificate = null,
        IEnumerable<KeyValuePair<string, string>>? headers = null,
        bool ignoreServerCertificateErrors = false,
        TransportOptions? transport = null,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        [EnumeratorCancellation] CancellationToken ct = default,
        Func<string, string?>? allowRedirect = null,
        TimeSpan? answerWithin = null,
        TimeSpan? connectWithin = null,
        Action? answered = null,
        string answerHint = "")
    {
        var options = transport ?? new TransportOptions();
        if (ignoreServerCertificateErrors) options = options with { IgnoreServerCertificateErrors = true };
        using var connection = new StreamConnection(clientCertificate, options, trustServerCertificate,
            Uri.TryCreate(url, UriKind.Absolute, out var destination) ? destination : null)
        {
            AnswerWithin = answerWithin ?? DefaultAnswerWithin,
            ConnectWithin = connectWithin ?? WebSocketSession.DefaultAnswerWithin,
            AnswerHint = answerHint
        };
        using var http = new HttpClient(connection.Handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        // Redirects are followed here, by hand, and only within the origin asked for.
        var asked = new Uri(url);
        var current = asked;
        HttpResponseMessage response;
        for (int hops = 0; ; hops++)
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, current);
            message.Headers.TryAddWithoutValidation("Accept", EventStream);
            message.Headers.TryAddWithoutValidation("Cache-Control", "no-cache");
            if (headers is not null)
                foreach (var h in headers)
                    if (!IsHostOfAnother(h.Key, asked, current)) message.Headers.TryAddWithoutValidation(h.Key, h.Value);
            if (AddressCredentials.Authorization(url, headers) is { } signIn)
                message.Headers.TryAddWithoutValidation("Authorization", signIn);

            response = await connection.AskAsync("the request",
                () => http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct), ct);
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308) || response.Headers.Location is not { } location)
                break;
            var next = location.IsAbsoluteUri ? location : new Uri(current, location);
            response.Dispose();
            if (!SameOriginOrUpgrade(current, next))
                throw new HttpRequestException(
                    $"The stream redirected to another origin ({next.GetLeftPart(UriPartial.Authority)}); it is not followed, because " +
                    "the request's headers and client certificate would go with it. Connect to that URL directly if it is the right one.");
            if (allowRedirect is not null)
            {
                string orig = location.OriginalString;
                string rawTarget;
                if (location.IsAbsoluteUri)
                    rawTarget = orig;
                else if (orig.StartsWith("//", StringComparison.Ordinal))
                    rawTarget = current.Scheme + ":" + orig;
                else if (orig.StartsWith('/'))
                    rawTarget = current.GetLeftPart(UriPartial.Authority) + orig;
                else
                {
                    string curPath = current.AbsolutePath;
                    int lastSlash = curPath.LastIndexOf('/');
                    string dirPrefix = lastSlash >= 0 ? curPath[..(lastSlash + 1)] : "/";
                    rawTarget = current.GetLeftPart(UriPartial.Authority) + dirPrefix + orig;
                }
                if (allowRedirect(rawTarget) is { } rawBlocked)
                    throw new HttpRequestException($"The stream redirected to a blocked URL: {rawBlocked}");
                if (allowRedirect(next.AbsoluteUri) is { } nextBlocked)
                    throw new HttpRequestException($"The stream redirected to a blocked URL: {nextBlocked}");
            }
            if (hops >= 10) throw new HttpRequestException("The stream redirected more than 10 times.");
            current = next;
        }
        using var _response = response;
        response.EnsureSuccessStatusCode();
        answered?.Invoke();

        // A login page or a JSON error with status 200 is not a stream that happened to be empty.
        // What the body holds decides, not the content type alone: a stream sent as text/plain is
        // still a stream.
        string? type = response.Content.Headers.ContentType?.MediaType;
        bool isStream = EventStream.Equals(type, StringComparison.OrdinalIgnoreCase);
        var stray = new StringBuilder();

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var lines = new EventStreamLines(stream);

        var data = new StringBuilder();
        string? eventName = null, id = null, retry = null;

        while (!ct.IsCancellationRequested)
        {
            string? line = await lines.NextAsync(ct);
            if (line is null)                           // stream closed
            {
                if (!isStream && (type is not null || stray.Length > 0)) throw NotAnEventStream(type, stray);
                break;
            }

            if (line.Length == 0)                       // blank line dispatches the pending event
            {
                // Only an event with data is dispatched (the WHATWG rule): a block of just "retry:"
                // or "id:" sets state for the stream, it is not a message. Its retry rides along
                // on the next real event so it is still reported.
                if (data.Length > 0)
                {
                    string payload = data.ToString();
                    if (payload.EndsWith('\n')) payload = payload[..^1];   // trim the trailing separator
                    yield return new SseEvent(eventName, payload, id, retry);
                    retry = null;
                }
                data.Clear();
                eventName = null;
                continue;
            }
            if (line[0] == ':') { isStream = true; continue; }   // comment / keep-alive heartbeat

            int colon = line.IndexOf(':');
            string field = colon < 0 ? line : line[..colon];
            string value = colon < 0 ? "" : line[(colon + 1)..];
            if (value.StartsWith(' ')) value = value[1..];   // one optional leading space is stripped

            if (!isStream)
            {
                if (field is "event" or "data" or "id" or "retry") isStream = true;
                else if (stray.Append(line).Append(' ').Length > ExcerptLength) throw NotAnEventStream(type, stray);
            }
            switch (field)
            {
                case "event": eventName = value; break;
                case "data": data.Append(value).Append('\n'); break;
                case "id": id = value; break;
                case "retry": retry = value; break;
                // unknown fields are ignored per the spec
            }
        }
    }

    private const int ExcerptLength = 200;

    private static HttpRequestException NotAnEventStream(string? type, StringBuilder start) =>
        new($"the server answered with {type ?? "a response without a content type"}, not an event stream" +
            (start.Length == 0 ? "" : ": " + StreamTransport.Excerpt(start.ToString(), ExcerptLength)));

    /// <summary>A redirect the stream follows: the same scheme, host and port, or the same host
    /// moving from http to https (on 443 or the same port) — an upgrade, never a downgrade.</summary>
    internal static bool SameOriginOrUpgrade(Uri from, Uri to)
    {
        if (!string.Equals(from.Host, to.Host, StringComparison.OrdinalIgnoreCase)) return false;
        if (string.Equals(from.Scheme, to.Scheme, StringComparison.OrdinalIgnoreCase)) return from.Port == to.Port;
        return from.Scheme == Uri.UriSchemeHttp && to.Scheme == Uri.UriSchemeHttps && (to.Port == 443 || to.Port == from.Port);
    }

    /// <summary>Whether this is the Host header typed for the address asked for, and a redirect has led
    /// to another: that server is known by its own name.</summary>
    internal static bool IsHostOfAnother(string header, Uri asked, Uri current) =>
        header.Equals("Host", StringComparison.OrdinalIgnoreCase) &&
        !string.Equals(ApiClient.OriginKeyOf(asked), ApiClient.OriginKeyOf(current), StringComparison.Ordinal);
}

/// <summary>The lines of an event stream, which is UTF-8 and ends its lines with CR, LF or both, each as soon as
/// it has arrived. StreamReader waits for more when the bytes that came fill its buffer, and its ReadLineAsync
/// after a CR to see whether an LF follows: a complete event would not be seen before the next one.</summary>
internal sealed class EventStreamLines(Stream stream)
{
    private readonly byte[] _bytes = new byte[4096];
    private readonly char[] _chars = new char[4096 + 2];
    private readonly Decoder _utf8 = Encoding.UTF8.GetDecoder();
    private readonly StringBuilder _line = new();
    private int _at, _length;
    private bool _started, _afterCr, _ended;

    /// <summary>The next line, or null at the end of the stream.</summary>
    public async ValueTask<string?> NextAsync(CancellationToken ct)
    {
        while (true)
        {
            while (_at < _length)
            {
                char c = _chars[_at++];
                bool mark = !_started && c == '\uFEFF';
                _started = true;
                if (mark) continue;
                bool secondHalf = _afterCr && c == '\n';
                _afterCr = c == '\r';
                if (secondHalf) continue;
                if (c is '\r' or '\n') return Take();
                _line.Append(c);
            }
            if (_ended) return _line.Length > 0 ? Take() : null;

            int read = await stream.ReadAsync(_bytes, ct).ConfigureAwait(false);
            _ended = read == 0;
            _length = _utf8.GetChars(_bytes, 0, read, _chars, 0, flush: _ended);
            _at = 0;
        }
    }

    private string Take()
    {
        string line = _line.ToString();
        _line.Clear();
        return line;
    }
}

/// <summary>A message received over a WebSocket: text or binary payload, or a close notification.</summary>
public sealed record WebSocketMessage(bool IsText, string Text, byte[] Bytes, bool IsClose, string? CloseDescription)
{
    /// <summary>The status code of a close notification, or null when it carried none.</summary>
    public int? CloseCode { get; init; }

    /// <summary>The server ended the conversation as planned (1000), is going away (1001) or gave no
    /// status (1005). Every other code says something went wrong.</summary>
    public bool ClosedCleanly => IsClose && CloseCode is null or 1000 or 1001 or 1005;

    /// <summary>A close notification in words: "1008 policy violation: token expired".</summary>
    public string CloseSummary
    {
        get
        {
            string? name = CloseCode switch
            {
                1000 => "normal closure",
                1001 => "going away",
                1002 => "protocol error",
                1003 => "unsupported data",
                1007 => "invalid data",
                1008 => "policy violation",
                1009 => "message too big",
                1010 => "missing extension",
                1011 => "internal server error",
                1012 => "service restart",
                1013 => "try again later",
                1014 => "bad gateway",
                _ => null
            };
            string code = CloseCode is { } c ? name is null ? $"{c}" : $"{c} {name}" : "no status";
            return string.IsNullOrWhiteSpace(CloseDescription) ? code : $"{code}: {StreamTransport.Excerpt(CloseDescription)}";
        }
    }
}

/// <summary>A client WebSocket connection with optional mTLS. Wraps <see cref="ClientWebSocket"/> so the
/// GUI and CLI share one send/receive surface: connect (with a client certificate and custom headers),
/// send text, receive whole messages, and close cleanly.</summary>
public sealed class WebSocketSession : IAsyncDisposable
{
    private readonly ClientWebSocket _ws = new();

    public WebSocketState State => _ws.State;

    /// <summary>How long the server may stay silent, during the TLS handshake and then before it
    /// answers the WebSocket one. A smart card's PIN prompt does not count: see
    /// <see cref="StreamConnection"/>.</summary>
    public TimeSpan AnswerWithin { get; init; } = DefaultAnswerWithin;

    public static readonly TimeSpan DefaultAnswerWithin = TimeSpan.FromSeconds(30);

    /// <summary>How long the server gets to answer a close. By then the caller has what it came for,
    /// so the connection is dropped after that.</summary>
    public TimeSpan CloseWithin { get; init; } = TimeSpan.FromSeconds(5);

    public async Task ConnectAsync(
        string url,
        X509Certificate2? clientCertificate = null,
        IEnumerable<KeyValuePair<string, string>>? headers = null,
        bool ignoreServerCertificateErrors = false,
        TransportOptions? transport = null,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        CancellationToken ct = default,
        IEnumerable<string>? subProtocols = null)
    {
        // A sub-protocol typed as a header is offered the way .NET offers one: it refuses a server that
        // accepts a sub-protocol it does not know was asked for.
        var offered = new List<string>();
        void Offer(string protocols)
        {
            foreach (var p in protocols.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (!offered.Contains(p, StringComparer.OrdinalIgnoreCase)) offered.Add(p);
        }
        if (subProtocols is not null)
            foreach (var p in subProtocols) Offer(p);
        if (headers is not null)
            foreach (var h in headers)
            {
                if (h.Key.Equals("Sec-WebSocket-Protocol", StringComparison.OrdinalIgnoreCase)) Offer(h.Value);
                else _ws.Options.SetRequestHeader(h.Key, h.Value);
            }
        if (AddressCredentials.Authorization(url, headers) is { } signIn) _ws.Options.SetRequestHeader("Authorization", signIn);
        try { foreach (var p in offered) _ws.Options.AddSubProtocol(p); }
        catch (ArgumentException ex) { throw new WebSocketException(WebSocketError.UnsupportedProtocol, "Sec-WebSocket-Protocol: " + ex.Message, ex); }
        // So a refused handshake can say what the server answered instead of 101.
        _ws.Options.CollectHttpResponseDetails = true;

        // The handshake goes through an invoker built on the shared stream-transport handler
        // rather than ClientWebSocketOptions' own certificate/validation knobs: the invoker owns
        // the whole transport, which is what lets a WebSocket honor the same proxy, revocation,
        // and trust-pin settings as every other connection this product opens. (When an invoker
        // is supplied, ClientWebSocket refuses those options anyway — they must live here.)
        var options = transport ?? new TransportOptions();
        if (ignoreServerCertificateErrors) options = options with { IgnoreServerCertificateErrors = true };
        _connection = new StreamConnection(clientCertificate, options, trustServerCertificate,
            Uri.TryCreate(url, UriKind.Absolute, out var destination) ? destination : null)
        {
            ConnectWithin = AnswerWithin,
            AnswerWithin = AnswerWithin
        };
        // Kept for the session's lifetime, not a using: the upgraded connection still belongs to
        // the invoker's handler, so disposing it here would tear down the socket under the session.
        // A WebSocket handshake answered with a redirect is a failed handshake, never a hop to
        // wherever the Location names with this request's headers and certificate.
        _invoker = new HttpMessageInvoker(_closeCode = new WebSocketCloseCode(_connection.Handler), disposeHandler: true);
        try
        {
            await _connection.AskAsync("the WebSocket handshake", async () =>
            {
                await _ws.ConnectAsync(new Uri(url), _invoker, ct);
                return true;
            }, ct);
        }
        catch (HttpRequestException ex) { throw new WebSocketException(WebSocketError.Faulted, ex.Message, ex); }
    }

    private StreamConnection? _connection;
    private HttpMessageInvoker? _invoker;
    private WebSocketCloseCode? _closeCode;

    /// <summary>Why the stream stopped when the connection broke rather than closing — a reset, an
    /// abort — so a caller can tell that from a clean close; null otherwise.</summary>
    public string? Fault { get; private set; }

    public Task SendTextAsync(string text, CancellationToken ct = default) =>
        _ws.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, endOfMessage: true, ct);

    public Task SendBinaryAsync(ReadOnlyMemory<byte> bytes, CancellationToken ct = default) =>
        _ws.SendAsync(bytes, WebSocketMessageType.Binary, endOfMessage: true, ct).AsTask();

    /// <summary>The status the server answered the handshake with (101 when accepted), when known.</summary>
    public int? HandshakeStatus => _ws.HttpStatusCode == 0 ? null : (int)_ws.HttpStatusCode;

    /// <summary>The subprotocol the server accepted in the handshake, or null.</summary>
    public string? SubProtocol => _ws.SubProtocol;

    /// <summary>Yield each whole message as it arrives until the peer closes, the token cancels, or the
    /// socket faults. A fragmented message is reassembled before it is yielded.</summary>
    public async IAsyncEnumerable<WebSocketMessage> ReceiveAllAsync([EnumeratorCancellation] CancellationToken ct = default)
    {
        var buffer = new byte[8192];
        while (_ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            using var ms = new MemoryStream();
            WebSocketReceiveResult? result = null;
            bool faulted = false;
            do
            {
                // yield can't appear inside try/catch, so a fault sets a flag and we break out to yield after.
                try { result = await _ws.ReceiveAsync(buffer, ct); }
                catch (WebSocketException ex) { faulted = true; Fault = ex.Message; }
                catch (OperationCanceledException ex)
                {
                    faulted = true;
                    if (!ct.IsCancellationRequested) Fault = ex.Message;
                }
                if (faulted) break;
                if (result!.MessageType == WebSocketMessageType.Close) break;
                ms.Write(buffer, 0, result.Count);
            } while (!result!.EndOfMessage);

            if (faulted) yield break;
            if (result!.MessageType == WebSocketMessageType.Close)
            {
                yield return new WebSocketMessage(false, "", Array.Empty<byte>(), true, _ws.CloseStatusDescription)
                {
                    CloseCode = _closeCode?.Refused ?? (int?)_ws.CloseStatus
                };
                yield break;
            }

            var bytes = ms.ToArray();
            bool isText = result.MessageType == WebSocketMessageType.Text;
            yield return new WebSocketMessage(isText, isText ? Encoding.UTF8.GetString(bytes) : "", bytes, false, null);
        }
        // A send that failed takes the socket down between two receives, where no receive reports it.
        if (_ws.State == WebSocketState.Aborted && !ct.IsCancellationRequested) Fault ??= "the connection was aborted";
    }

    public async Task CloseAsync(CancellationToken ct = default)
    {
        if (_ws.State is WebSocketState.Open or WebSocketState.CloseReceived)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(CloseWithin);
            try { await _ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", limit.Token); }
            catch { /* best effort — the peer may already be gone */ }
        }
    }

    public ValueTask DisposeAsync()
    {
        _ws.Dispose();
        _invoker?.Dispose();
        return ValueTask.CompletedTask;
    }
}
