namespace ApiTester.Core;

public enum ApiErrorKind
{
    None,
    CertificateRefused,
    ServerCertificateUntrusted,
    Network,
    Timeout,
    Unknown,
    // Appended so the string values already written into saved workspaces keep their meaning.
    TooManyRedirects,
    ProxyFailure,
    NameResolution,
    ConnectionRefused,
    ConnectionReset,
    // A revoked certificate is a different finding than a merely untrusted one -- separating the
    // two is the entire point of the revocation-checking feature that added this value -- so it
    // gets its own kind rather than folding into ServerCertificateUntrusted above. Appended for the
    // same reason as every value above it since the comment was written: the string already saved
    // into a workspace must keep meaning what it meant when it was written.
    ServerCertificateRevoked
}

/// <summary>One link of a failure's InnerException chain. The useful facts about a refused client
/// certificate — the AuthenticationException and the SChannel status code — are never in the
/// outermost message, so the chain is kept rather than flattened to a single string.</summary>
public sealed record ErrorDetail(string ExceptionType, string Message, int? NativeErrorCode);

public sealed record ApiError(
    ApiErrorKind Kind,
    string Message,
    IReadOnlyList<ErrorDetail>? Detail = null,
    System.Net.Sockets.SocketError? SocketErrorCode = null)
{
    public override string ToString() => $"{Kind}: {Message}";
}

/// <summary>One hop of a redirect chain. <paramref name="AuthorizationDropped"/> and
/// <paramref name="SchemeDowngrade"/> are the facts a user cannot otherwise see: a cross-origin
/// redirect strips the Authorization header and presents the client certificate somewhere the
/// user never named.</summary>
public sealed record RedirectHop(
    int StatusCode,
    string From,
    string To,
    bool AuthorizationDropped,
    bool SchemeDowngrade)
{
    /// <summary>How long this hop itself took — the request that answered with the 3xx, not the
    /// whole chain. Default zero keeps every existing construction site compiling and truthful
    /// (an unmeasured hop claims nothing); <see cref="ApiClient"/> sets it for real.</summary>
    public TimeSpan Elapsed { get; init; }

    /// <summary>The headers the redirect came with. Empty when nobody kept them.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; }
        = Array.Empty<KeyValuePair<string, string>>();

    /// <summary>The body the redirect came with. Null when it was not read, or not kept.</summary>
    public byte[]? Body { get; init; }

    /// <summary>When the certificate of the server that redirected ends. Null when it was not asked over TLS.</summary>
    public DateTime? ServerCertificateNotAfter { get; init; }
}

public sealed record ApiResponse
{
    public int? StatusCode { get; init; }
    /// <summary>The server's own words, without the control characters it may have put in them: this goes
    /// to a terminal next to the status.</summary>
    public string? ReasonPhrase { get; init => field = Printable(value); }

    /// <summary>Text from a server with a question mark for each control character in it.</summary>
    [return: System.Diagnostics.CodeAnalysis.NotNullIfNotNull(nameof(text))]
    public static string? Printable(string? text) =>
        text is null || !text.Any(char.IsControl) ? text : string.Concat(text.Select(ch => char.IsControl(ch) ? '?' : ch));

    /// <summary>The same for what may have tabs and several lines: header values, and reports that quote
    /// them. The line ends stay, but no carriage return that goes back over a line.</summary>
    [return: System.Diagnostics.CodeAnalysis.NotNullIfNotNull(nameof(text))]
    public static string? PrintableText(string? text)
    {
        if (text is null || !text.Any(char.IsControl)) return text;
        var kept = text.ToCharArray();
        for (int i = 0; i < kept.Length; i++)
            if (char.IsControl(kept[i]) && kept[i] is not ('\t' or '\n') && !(kept[i] == '\r' && i + 1 < kept.Length && kept[i + 1] == '\n'))
                kept[i] = '?';
        return new string(kept);
    }

    /// <summary>The headers as they came: a server can put control characters in them, and what prints one
    /// for a person passes it through <see cref="PrintableText"/>.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; }
        = Array.Empty<KeyValuePair<string, string>>();
    public byte[] Body { get; init; } = Array.Empty<byte>();
    /// <summary>Total bytes streamed directly to <see cref="ApiRequest.ResponseStreamSink"/> when
    /// zero-copy response streaming was used (in which case <see cref="Body"/> stays empty).</summary>
    public long StreamedBytes { get; init; }
    /// <summary>Effective byte length of the response body whether buffered or streamed.</summary>
    public long BodyLength => StreamedBytes > 0 ? StreamedBytes : Body.LongLength;
    /// <summary>True when the body was cut at <see cref="TransportOptions.MaxResponseBytes"/>; the
    /// server sent more than <see cref="Body"/> holds.</summary>
    public bool BodyTruncated { get; init; }
    public string? ContentType { get; init; }
    public TimeSpan Elapsed { get; init; }
    /// <summary>How long the last request's body took to arrive, from its response headers to the last
    /// byte read. Null when no headers arrived, or when nobody measured it.</summary>
    public TimeSpan? BodyElapsed { get; init; }
    public ApiError? Error { get; init; }
    public ConnectionInfo? Connection { get; init; }

    /// <summary>The redirects followed to reach this response, oldest first. Empty when the first
    /// response was final.</summary>
    public IReadOnlyList<RedirectHop> Redirects { get; init; } = Array.Empty<RedirectHop>();

    /// <summary>Where this response came from: the last redirect's target, or the URL asked for
    /// when nothing redirected. A token captured from it belongs to that origin.</summary>
    public string FinalUrl(string requestedUrl) => Redirects.Count > 0 ? Redirects[^1].To : requestedUrl;

    /// <summary>How many attempts this result took. 1 when no retry happened, which is every response
    /// this client produced before retry existed.</summary>
    public int Attempts { get; init; } = 1;

    /// <summary>True when partial response bytes may already have been written to a caller-supplied
    /// non-rewindable <see cref="ApiRequest.ResponseStreamSink"/>, so retrying would concatenate
    /// partial and retried bodies.</summary>
    internal bool SuppressRetry { get; init; }

    public bool IsSuccess => Error is null && StatusCode is >= 200 and < 300;
}

/// <summary>Transport-level diagnostics captured during the request.</summary>
public sealed record ConnectionInfo
{
    public bool ViaProxy { get; init; }

    /// <summary>The proxy the request actually went through, null when the connection was direct.
    /// Naming it is what lets a user work out where a client certificate got stripped.</summary>
    public string? ProxyUri { get; init; }

    /// <summary>Where this request actually went, and why. Set together with <see cref="ViaProxy"/>
    /// by <see cref="ApiClient"/> — <see cref="ViaProxy"/> is true exactly when this is
    /// <see cref="ApiTester.Core.ProxyDisposition.Proxied"/>. Defaults to
    /// <see cref="ApiTester.Core.ProxyDisposition.Direct"/> so every other construction site in the
    /// repo stays truthful without change.</summary>
    public ProxyDisposition ProxyDisposition { get; init; } = ProxyDisposition.Direct;

    /// <summary>The bypass rule that sent this request direct, e.g. ".corp" — null unless
    /// <see cref="ProxyDisposition"/> is <see cref="ApiTester.Core.ProxyDisposition.BypassedByRule"/>.</summary>
    public string? ProxyBypassRule { get; init; }
    public string? TlsProtocol { get; init; }
    public string? CipherSuite { get; init; }
    public string? HttpVersion { get; init; }
    public bool ClientCertificateSent { get; init; }
    public string? ClientCertificateSubject { get; init; }
    /// <summary>The server asked for a client certificate and the one given was not sent, because no
    /// issuer the server accepts is in its chain.</summary>
    public bool ClientCertificateWithheld { get; init; }
    public string? ServerCertificateSubject { get; init; }
    public string? ServerCertificateIssuer { get; init; }
    public string? ServerCertificateThumbprint { get; init; }
    /// <summary>The thumbprint of the certificate directly above the leaf in the presented chain
    /// — null for a self-signed leaf. What `trust add --ca` pins.</summary>
    public string? ServerCertificateIssuerThumbprint { get; init; }
    /// <summary>Base64 SHA-256 of the leaf's SubjectPublicKeyInfo. What `trust add --spki` pins.</summary>
    public string? ServerCertificateSpkiSha256 { get; init; }
    public DateTime? ServerCertificateNotAfter { get; init; }
    public IReadOnlyList<string> ServerCertificateChain { get; init; } = Array.Empty<string>();

    /// <summary>Which revocation checking this send asked for: <see cref="ApiTester.Core.RevocationMode.None"/>
    /// (the default), <see cref="ApiTester.Core.RevocationMode.Offline"/>, or
    /// <see cref="ApiTester.Core.RevocationMode.Online"/>. Set together with
    /// <see cref="RevocationStatus"/> by <see cref="ApiClient"/> — mirrors how <see cref="ViaProxy"/>
    /// and <see cref="ProxyDisposition"/> are set together above. Defaults to
    /// <see cref="ApiTester.Core.RevocationMode.None"/> so every other construction site in the
    /// repo stays truthful without change.</summary>
    public RevocationMode RevocationMode { get; init; } = RevocationMode.None;

    /// <summary>What the check actually came back with — checked-and-good, revoked, unknown, or not
    /// checked at all. Reported whether or not checking ran, because "was revocation actually
    /// verified?" must be answerable without guessing rather than only ever appearing on a refusal.
    /// Defaults to <see cref="ApiTester.Core.RevocationStatus.NotChecked"/>, matching
    /// <see cref="RevocationMode"/>'s default of <see cref="ApiTester.Core.RevocationMode.None"/>,
    /// so every other construction site in the repo stays truthful without change.</summary>
    public RevocationStatus RevocationStatus { get; init; } = RevocationStatus.NotChecked;
}
