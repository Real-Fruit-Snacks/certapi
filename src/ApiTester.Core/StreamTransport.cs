using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

/// <summary>The one handler factory for connections that live outside <see cref="ApiClient"/>'s
/// request pipeline — Server-Sent Event streams, WebSocket handshakes, and OAuth token fetches.
/// Each of those used to build its own bare <see cref="SocketsHttpHandler"/> with none of the
/// transport work the rest of the product carries; this routes them through the same three shared
/// tables everything else uses (<see cref="ProxyConfiguration.Apply"/>,
/// <see cref="RevocationCheck.Apply"/>, <see cref="RevocationCheck.Decide"/>), so a proxy,
/// revocation, or trust-pin setting honored on `send` can no longer be silently ignored on a
/// stream. Retries, redirects, and HTTP-version pinning stay out on purpose: a stream re-subscribe
/// has side effects a retry must not hide, and those belong to the request pipeline that owns
/// them.</summary>
public static class StreamTransport
{
    /// <param name="trustServerCertificate">Consulted when the server's certificate fails ordinary
    /// validation, so a host pinned with `certapi trust add` is reachable without --insecure — the
    /// same seam <see cref="ApiClient"/> uses.</param>
    /// <param name="refused">Told why, in words, when the server's certificate is refused: the
    /// exception that follows names only a .NET callback.</param>
    public static SocketsHttpHandler CreateHandler(
        X509Certificate2? clientCertificate,
        TransportOptions options,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        Uri? destination = null,
        Action<string>? refused = null)
    {
        var handler = new SocketsHttpHandler
        {
            DefaultProxyCredentials = ProxyConfiguration.SignedInUser,
            // The handler would take every header (an X-Api-Key, a Cookie), the body and the client
            // certificate to whatever host a redirect names. Who wants to follow one does it by hand.
            AllowAutoRedirect = false
        };
        // A stream, an upgrade or a token fetch has one destination, so the system proxy's own
        // failover list survives for a host the bypass list does not match.
        ProxyConfiguration.Apply(handler, options, destination);

        var ssl = new SslClientAuthenticationOptions
        {
            // Always installed, not only under --insecure: with RevocationMode.None, no strict
            // flag, and no pin, Decide accepts exactly when the ordinary rules would have, so the
            // default path is behaviorally the platform's own validation.
            RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
            {
                string? host = TrustContext.HostOf(sender, options.Sni);
                // After a redirect to another host the port is not known here; most use the default one.
                var server = destination is not null && (host is null || host.Equals(destination.IdnHost, StringComparison.OrdinalIgnoreCase))
                    ? (destination.IdnHost, destination.Port) : (host ?? "<host>", 443);
                return Judge(options, host, server, cert, chain, errors, trustServerCertificate, refused);
            }
        };
        RevocationCheck.Apply(ssl, options);
        TlsPolicy.Apply(ssl, options with { Sni = null });
        if (options.ConnectTimeout is { } connect) handler.ConnectTimeout = connect;
        if (clientCertificate is not null)
            ssl.ClientCertificates = new X509CertificateCollection { clientCertificate };
        handler.SslOptions = ssl;
        // --resolve, --connect-to, --interface, -4/-6 and the sockets that are no network at all.
        if (options.CustomDial || options.Resolve.Count > 0 || options.AddressFamily != AddressFamilyPreference.Any)
            handler.ConnectCallback = async (context, ct) => await ConnectionDialer.DialAsync(options, context.DnsEndPoint, ct);
        LoopbackConnect.Install(handler);
        Http10Connections.Install(handler);
        return handler;
    }

    /// <summary>A raw TLS connection (no HTTP) under the same rules every stream follows: dialled
    /// through <see cref="ConnectionDialer"/> (so --connect-to, --resolve and --interface apply),
    /// validated by the same revocation/pin/trust table, presenting the client certificate. Used by
    /// protocols that are not HTTP at all, such as MQTT over TLS.</summary>
    /// <param name="answerWithin">How long the server may stay silent during the handshake, 30
    /// seconds when null. <c>--connect-timeout</c>, when given, is the limit instead.</param>
    public static async Task<Stream> OpenTlsAsync(
        string host, int port, X509Certificate2? clientCertificate, TransportOptions options,
        Func<X509Certificate2?, bool>? trustServerCertificate, IEnumerable<string>? alpn, CancellationToken ct,
        TimeSpan? answerWithin = null)
    {
        using var limit = ConnectLimit(options, ct);
        try
        {
            return await OpenTlsCoreAsync(host, port, clientCertificate, options, trustServerCertificate, alpn,
                answerWithin ?? WebSocketSession.DefaultAnswerWithin, limit?.Token ?? ct);
        }
        catch (OperationCanceledException) when (limit is not null && !ct.IsCancellationRequested)
        {
            throw NotConnected(host, port, options);
        }
    }

    /// <summary>A plain connection under the same rules, <c>--connect-timeout</c> included.</summary>
    public static async Task<Stream> OpenPlainAsync(string host, int port, TransportOptions options, CancellationToken ct,
        TimeSpan? answerWithin = null)
    {
        using var limit = ConnectLimit(options, ct);
        try { return await DialAsync(host, port, options, answerWithin ?? WebSocketSession.DefaultAnswerWithin, limit?.Token ?? ct); }
        catch (OperationCanceledException) when (limit is not null && !ct.IsCancellationRequested)
        {
            throw NotConnected(host, port, options);
        }
    }

    /// <summary>Why a connection that is not HTTP cannot go the way <c>--proxy</c> says, or null when
    /// it can: only an http:// proxy opens a tunnel for any protocol that this client can ask for.</summary>
    public static string? CannotTunnel(string scheme, string host, int port, TransportOptions options) =>
        ConnectionDialer.ExplicitProxy(options, new DnsEndPoint(host, port)) is { } proxy && proxy.Scheme != Uri.UriSchemeHttp
            ? $"{scheme}:// can go through an http:// proxy only, not {proxy.Scheme}://. Use the broker's wss:// address, which goes through any proxy, or --no-proxy to connect directly."
            : null;

    private static async Task<Stream> DialAsync(string host, int port, TransportOptions options, TimeSpan answerWithin, CancellationToken ct)
    {
        var target = new DnsEndPoint(host, port);
        if (ConnectionDialer.ExplicitProxy(options, target) is not { } proxy) return await ConnectionDialer.DialAsync(options, target, ct);
        if (CannotTunnel("this protocol", host, port, options) is { } problem) throw new InvalidOperationException(problem);
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (options.ConnectTimeout is null) wait.CancelAfter(answerWithin);
        try { return await ConnectionDialer.TunnelAsync(options, proxy, target, wait.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new IOException($"no answer from the proxy {proxy.Host}:{proxy.Port} within {answerWithin.TotalSeconds:0.###} s (--connect-timeout <s> waits longer)");
        }
    }

    /// <summary>The TLS handshake of a connection the handler asked for, naming <paramref name="sni"/>:
    /// the handler itself takes the name from the URL and has no setting for another. Everything else is
    /// the handler's own: certificate, protocols and validation. It uses a stream that is already TLS as
    /// it is.</summary>
    internal static async Task<Stream> HandshakeAsync(Stream network, string sni, SslClientAuthenticationOptions tls, CancellationToken ct)
    {
        var ssl = new SslStream(network, leaveInnerStreamOpen: false);
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = sni,
            RemoteCertificateValidationCallback = tls.RemoteCertificateValidationCallback,
            ClientCertificates = tls.ClientCertificates,
            LocalCertificateSelectionCallback = tls.LocalCertificateSelectionCallback,
            EnabledSslProtocols = tls.EnabledSslProtocols,
            CertificateRevocationCheckMode = tls.CertificateRevocationCheckMode,
            CertificateChainPolicy = tls.CertificateChainPolicy,
            // What asks for these connections speaks HTTP/1.1; offering only that keeps ALPN honest.
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        };
        try { await ssl.AuthenticateAsClientAsync(options, ct); }
        catch { await ssl.DisposeAsync(); throw; }
        return ssl;
    }

    private static CancellationTokenSource? ConnectLimit(TransportOptions options, CancellationToken ct)
    {
        if (options.ConnectTimeout is not { } within) return null;
        var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(within);
        return limit;
    }

    private static IOException NotConnected(string host, int port, TransportOptions options) =>
        new(NoConnection($"{host}:{port}", options));

    internal static string NoConnection(string server, TransportOptions options) =>
        $"no connection to {server} within {options.ConnectTimeout!.Value.TotalSeconds:0.###} s (--connect-timeout)";

    internal static string NoTlsAnswer(TimeSpan within) =>
        $"no answer to the TLS handshake within {within.TotalSeconds:0.###} s (--connect-timeout <s> waits longer)";

    private static async Task<Stream> OpenTlsCoreAsync(
        string host, int port, X509Certificate2? clientCertificate, TransportOptions options,
        Func<X509Certificate2?, bool>? trustServerCertificate, IEnumerable<string>? alpn, TimeSpan answerWithin, CancellationToken ct)
    {
        bool shakingHands = options.ConnectTimeout is null;
        string? refused = null;
        var network = new AnswerLimitStream(await DialAsync(host, port, options, answerWithin, ct),
            () => shakingHands ? answerWithin : null, () => NoTlsAnswer(answerWithin));
        var ssl = new SslStream(network, leaveInnerStreamOpen: false);
        var auth = new SslClientAuthenticationOptions
        {
            TargetHost = options.Sni ?? host,
            RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
                Judge(options, options.Sni ?? host, (host, port), cert, chain, errors, trustServerCertificate, why => refused = why)
        };
        if (alpn is not null)
            auth.ApplicationProtocols = alpn.Select(a => new SslApplicationProtocol(a)).ToList();
        RevocationCheck.Apply(auth, options);
        TlsPolicy.Apply(auth, options with { Sni = null });
        if (clientCertificate is not null)
            auth.ClientCertificates = new X509CertificateCollection { clientCertificate };
        try
        {
            await ssl.AuthenticateAsClientAsync(auth, ct);
        }
        catch (Exception ex)
        {
            await ssl.DisposeAsync();
            if (refused is not null) throw new AuthenticationException(refused, ex);
            throw;
        }
        shakingHands = false;
        return ssl;
    }

    /// <summary>One validation for every stream: the user's extra roots (--ca-file) reconsidered
    /// first, then the shared revocation/pin table, then <c>--pinnedpubkey</c>. A refusal is put
    /// into words for <paramref name="refused"/>.</summary>
    /// <param name="host">The name the certificate has to be for.</param>
    /// <param name="server">Where the user would look at the certificate.</param>
    internal static bool Judge(TransportOptions options, string? host, (string Host, int Port) server, X509Certificate? cert, X509Chain? chain,
        SslPolicyErrors errors, Func<X509Certificate2?, bool>? trustServerCertificate, Action<string>? refused, string? acceptWith = null)
    {
        var (judgedErrors, judgedFlags) = ExtraRoots.Reconsider(
            errors, RevocationCheck.ChainFlagsOf(chain), cert, chain, options.ExtraRoots);
        var decision = RevocationCheck.Decide(
            options.Revocation, options.RevocationStrict, options.IgnoreServerCertificateErrors,
            judgedErrors, judgedFlags,
            trustServerCertificate is null
                ? null
                : () => TrustContext.Run(chain, judgedErrors, host, () => trustServerCertificate(cert as X509Certificate2)));
        if (decision.Accepted && ApiClient.PinAllows(options, cert)) return true;
        refused?.Invoke(
            decision.Accepted ? ApiClient.PinRefusedMessage
            : decision.RefusedByRevocation is { } status
                ? status == RevocationStatus.Revoked ? RevocationCheck.RevokedMessage : RevocationCheck.StrictUnknownMessage
            : UntrustedServer.Describe(cert, judgedFlags, judgedErrors, host, acceptWith)(server.Host, server.Port));
        return false;
    }

    /// <summary>The start of a text a server sent, on one line and without control characters: it
    /// goes into an error message, and that to a terminal.</summary>
    internal static string Excerpt(string text, int max = 200)
    {
        var line = new System.Text.StringBuilder();
        foreach (char ch in text)
        {
            if (line.Length >= max) return line.Append('…').ToString();
            if (!char.IsWhiteSpace(ch)) line.Append(char.IsControl(ch) ? '?' : ch);
            else if (line.Length > 0 && line[^1] != ' ') line.Append(' ');
        }
        return line.ToString().TrimEnd();
    }
}

/// <summary>The HTTP connection of one streaming command: the shared handler, an end to the wait for
/// a server that accepts the connection and never answers, and errors that say what went wrong
/// where the platform says "see inner exception".
/// <para>The wait is measured on the network, below TLS, and only while a read is outstanding. That
/// is what tells a silent server from a smart card asking for its PIN: the prompt comes up between
/// two reads, so it may take as long as the user needs.</para></summary>
public sealed class StreamConnection : IDisposable
{
    private readonly TransportOptions _options;
    private volatile bool _connected, _asking, _viaProxy;
    private volatile string _question = "", _dialled = "";
    private volatile string? _failure;

    public StreamConnection(X509Certificate2? clientCertificate, TransportOptions options,
        Func<X509Certificate2?, bool>? trustServerCertificate, Uri? destination)
    {
        _options = options;
        var handler = StreamTransport.CreateHandler(clientCertificate, options, trustServerCertificate, destination,
            why => _failure = why);
        handler.RequestHeaderEncodingSelector = ApiClient.HeaderEncoding;
        handler.PooledConnectionIdleTimeout = Timeout.InfiniteTimeSpan;
        Handler = new TypedHostHandler(handler);
        var dial = handler.ConnectCallback;
        handler.ConnectCallback = async (context, ct) =>
        {
            _connected = false;
            _dialled = $"{context.DnsEndPoint.Host}:{context.DnsEndPoint.Port}";
            _viaProxy = context.InitialRequestMessage is var first &&
                        (first.Method == HttpMethod.Connect || first.RequestUri is { } to &&
                         (to.Port != context.DnsEndPoint.Port || !to.IdnHost.Equals(context.DnsEndPoint.Host.Trim('[', ']'), StringComparison.OrdinalIgnoreCase)));
            Stream network = dial is not null
                ? await dial(context, ct)
                : new NetworkStream(await LoopbackConnect.ConnectAsync(
                    () => new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true }, context.DnsEndPoint, ct), ownsSocket: true);
            network = new AnswerLimitStream(network, Limit, GiveUp);
            return options.Sni is { } sni && !_viaProxy && destination is { Scheme: "https" or "wss" } &&
                   context.DnsEndPoint.Port == destination.Port && destination.IdnHost.Equals(context.DnsEndPoint.Host.Trim('[', ']'), StringComparison.OrdinalIgnoreCase)
                ? await StreamTransport.HandshakeAsync(network, sni, handler.SslOptions, ct) : network;
        };
        var filter = handler.PlaintextStreamFilter!;
        handler.PlaintextStreamFilter = (context, ct) =>
        {
            // The connection to a proxy passes here too, before the tunnel's own TLS.
            if (context.InitialRequestMessage.Method != HttpMethod.Connect) _connected = true;
            return filter(context, ct);
        };
    }

    /// <summary>For one request at a time. It follows no redirect.</summary>
    public HttpMessageHandler Handler { get; }

    /// <summary>How long the server, or a proxy on the way to it, may stay silent before the
    /// connection is up. <c>--connect-timeout</c>, when given, is the limit instead.</summary>
    public TimeSpan ConnectWithin { get; init; } = WebSocketSession.DefaultAnswerWithin;

    /// <summary>How long the server may stay silent once it has the request.</summary>
    public TimeSpan AnswerWithin { get; init; } = WebSocketSession.DefaultAnswerWithin;

    /// <summary>What to add to the error when <see cref="AnswerWithin"/> runs out: the option that
    /// waits longer, where there is one.</summary>
    public string AnswerHint { get; init; } = "";

    /// <summary>Runs <paramref name="ask"/>, a request over <see cref="Handler"/>, up to its answer.
    /// The limits hold only until then: what arrives after may be as far apart as it likes.</summary>
    /// <param name="question">What the server is asked, for the error when it does not answer.</param>
    /// <exception cref="HttpRequestException">The request failed and there is a better account of it
    /// than the platform's; other failures pass through as they are.</exception>
    public async Task<T> AskAsync<T>(string question, Func<Task<T>> ask, CancellationToken ct)
    {
        _question = question;
        _failure = null;
        _asking = true;
        try { return await ask(); }
        catch (Exception ex) when (!ct.IsCancellationRequested && Explain(ex) is { } why)
        {
            throw new HttpRequestException(why, ex);
        }
        finally { _asking = false; }
    }

    private TimeSpan? Limit() =>
        !_asking ? null : _connected ? AnswerWithin : _options.ConnectTimeout is null ? ConnectWithin : null;

    private string GiveUp() => _failure =
        _connected ? $"no answer to {_question} within {AnswerWithin.TotalSeconds:0.###} s{AnswerHint}"
        : _viaProxy ? $"no answer from the proxy {_dialled}, or from the server through it, within {ConnectWithin.TotalSeconds:0.###} s (--connect-timeout <s> waits longer)"
        : StreamTransport.NoTlsAnswer(ConnectWithin);

    private string? Explain(Exception ex)
    {
        if (_failure is { } known) return known;
        if (_options.ConnectTimeout is not null && !_connected)
            for (Exception? e = ex; e is not null; e = e.InnerException)
                if (e is TimeoutException) return StreamTransport.NoConnection(_dialled, _options);

        // Two messages of the platform say nothing by themselves: "Unable to connect to the remote
        // server", and an HTTP error around a failed handshake or a broken connection.
        var telling = ex;
        while (telling is WebSocketException or HttpRequestException { InnerException: AuthenticationException or IOException } &&
               telling.InnerException is { } inner)
            telling = inner;
        return ReferenceEquals(telling, ex) ? null : telling.Message;
    }

    public void Dispose() => Handler.Dispose();
}

/// <summary>A network stream whose reads end when nothing arrives within a limit, for as long as
/// there is one.</summary>
/// <param name="limit">The limit in force, asked at every read; null for none.</param>
/// <param name="giveUp">Called when it has run out, for the message of the error.</param>
internal sealed class AnswerLimitStream(Stream inner, Func<TimeSpan?> limit, Func<string> giveUp) : Stream
{
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (limit() is not { } within) return await inner.ReadAsync(buffer, ct).ConfigureAwait(false);
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(within);
        try { return await inner.ReadAsync(buffer, wait.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Lifted while this read was waiting: the answer is in, and this is what follows it.
            if (limit() is null) return await inner.ReadAsync(buffer, ct).ConfigureAwait(false);
            throw new IOException(giveUp());
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => inner.WriteAsync(buffer, ct);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => inner.WriteAsync(buffer, offset, count, ct);
    public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
    public override void Flush() => inner.Flush();
    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing) inner.Dispose();
        base.Dispose(disposing);
    }
}
