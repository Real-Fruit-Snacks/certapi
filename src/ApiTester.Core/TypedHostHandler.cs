using System.Net.Http;

namespace ApiTester.Core;

/// <summary>Keeps a Host header the user typed out of TLS. Where the HTTP stack makes the handshake
/// itself, it takes the server name it sends, and checks the certificate against, from that header,
/// and has no setting for another. So the header comes off while the stack chooses the connection,
/// which then is the URL's, and goes back on when the server's certificate arrives: before anything
/// of the request is written.
/// <para>For one request at a time. Its connections are not kept, because a kept one has no handshake
/// left in which the header could go back.</para></summary>
internal sealed class TypedHostHandler : DelegatingHandler
{
    private readonly SocketsHttpHandler _inner;
    private volatile HttpRequestMessage? _message;
    private string? _host;

    /// <summary>Takes over <paramref name="inner"/>'s certificate callback, so the handler's TLS
    /// options have to be complete.</summary>
    public TypedHostHandler(SocketsHttpHandler inner) : base(inner)
    {
        _inner = inner;
        var judge = inner.SslOptions.RemoteCertificateValidationCallback!;
        inner.SslOptions.RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
        {
            if (_message is { } message)
            {
                _message = null;
                message.Headers.TryAddWithoutValidation("Host", _host);
            }
            return judge(sender, certificate, chain, errors);
        };
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri is { Scheme: "https" or "wss" } && request.Headers.Host is { Length: > 0 } host)
        {
            if (_host is null) _inner.PooledConnectionLifetime = TimeSpan.Zero;
            _host = host;
            request.Headers.Host = null;
            _message = request;
        }
        return base.SendAsync(request, cancellationToken);
    }
}
