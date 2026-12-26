using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;

namespace ApiTester.Core;

public sealed partial class ApiClient
{
    // What a send reports of its connection, and the answer for each way it can fail.
    private sealed partial class SingleSend
    {
        // observed overrides what a completed handshake recorded — used by the HttpRequestException
        // catch below, where a server-certificate refusal means the handshake never completed and
        // so never reached RecordHandshake at all; every other caller leaves it null and gets
        // whatever the connection this response actually used recorded, or NotChecked if none did.
        private ConnectionInfo BuildConnection(RevocationStatus? observed = null, string? httpVersion = null)
        {
            // Scan backwards: the most recent visited origin that has a recorded handshake is the
            // one that established the connection this response actually came back over. Never an
            // unrelated origin's data, because only origins this same send visited are ever
            // considered.
            HandshakeInfo? info = null;
            for (int i = visitedOrigins.Count - 1; i >= 0 && info is null; i--)
                info = sendTransport.LookupHandshake(visitedOrigins[i]);

            bool withheld = false;
            if (visitedOrigins.Count > 0)
            {
                string key = sendTransport.CertificateKey(visitedOrigins[^1]);
                if (clientCertificate is not null) withheld = sendTransport.Entry.CertificateWanted(key);
                else if (httpVersion is not null) sendTransport.Entry.CertificateNotNeeded(key);
            }

            return new()
            {
                ViaProxy = viaProxy,
                ProxyUri = viaProxy ? ProxyUriFor(request.Url, transport) : null,
                ProxyDisposition = disposition,
                ProxyBypassRule = bypassRule,
                TlsProtocol = info?.TlsProtocol,
                CipherSuite = info?.CipherSuite,
                HttpVersion = httpVersion,
                ClientCertificateSent = info?.ClientCertificateSent ?? false,
                ClientCertificateSubject = clientCertificate?.Subject,
                ClientCertificateWithheld = withheld,
                ServerCertificateSubject = info?.ServerCertificateSubject,
                ServerCertificateIssuer = info?.ServerCertificateIssuer,
                ServerCertificateThumbprint = info?.ServerCertificateThumbprint,
                ServerCertificateIssuerThumbprint = info?.ServerCertificateIssuerThumbprint,
                ServerCertificateSpkiSha256 = info?.ServerCertificateSpkiSha256,
                ServerCertificateNotAfter = info?.ServerCertificateNotAfter,
                ServerCertificateChain = info?.ServerCertificateChain ?? Array.Empty<string>(),
                RevocationMode = transport.Revocation,
                RevocationStatus = observed ?? info?.RevocationStatus ?? RevocationStatus.NotChecked
            };
        }

        private ApiResponse TimedOut(TaskCanceledException ex)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                BodyElapsed = BodyElapsed(),
                Error = new ApiError(ApiErrorKind.Timeout, "The request timed out.", Flatten(ex)),
                Redirects = hops,
                Connection = BuildConnection()
            };
        }

        private ApiResponse Cancelled()
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                Error = new ApiError(ApiErrorKind.None, "Request cancelled."),
                Redirects = hops
            };
        }

        private ApiResponse NotDelivered(HttpRequestException ex)
        {
            stopwatch.Stop();
            var socketError = FirstSocketError(ex);
            bool serverUntrusted = false, pinRefused = false;
            RevocationStatus? proxiedRefusal = null;
            var revocationStatus = RevocationStatus.NotChecked;
            string? untrustedReason = null;
            // A handler-driven handshake (proxy tunnel, QUIC) records its refusal on the shared
            // entry, per host: read back here for the hop that failed, and only for a failure that
            // is a TLS authentication failure, so an unrelated error is never reported as one.
            if (HasInner<AuthenticationException>(ex) && visitedOrigins.Count > 0 &&
                sendTransport.LookupRefusal?.Invoke(visitedOrigins[^1]) is { } recorded)
            {
                serverUntrusted = true;
                pinRefused = recorded.PinMismatch;
                untrustedReason = recorded.Reason?.Invoke(HostOfOriginKey(visitedOrigins[^1]), PortOfOriginKey(visitedOrigins[^1]));
                proxiedRefusal = recorded.RevocationRefusal;
                revocationStatus = recorded.Status;
            }
            // The shared direct-path handler has no per-request state to set a flag in, so it
            // reports a server-certificate refusal through an exception instead — refusal is how
            // that fact reaches this block. proxiedRefusal is the proxied path's own equivalent.
            var refusal = FirstInner<IServerCertificateRefusal>(ex);
            // Non-null exactly when revocation itself is what refused the connection (a genuine
            // revocation, or a strict-mode unknown status) — null for an ordinary trust refusal,
            // even one that also carries a (non-fatal) revocation status of its own.
            var refusedByRevocation = proxiedRefusal ?? (refusal as ServerCertificateRevokedException)?.RevocationStatus;
            // What to report on the failing response's Connection regardless of *why* it failed:
            // the proxied path's Validate already recorded this in revocationStatus even on an
            // ordinary trust refusal; the direct path's exception carries the same fact when there
            // is one, and NotChecked (revocationStatus's untouched default for that path) otherwise.
            var observedRevocation = refusal?.RevocationStatus ?? revocationStatus;
            // A server that has other HTTP versions than the pinned one may say so in the handshake.
            const int noCommonProtocol = unchecked((int)0x80090367);
            bool otherVersionsOnly = transport.Version != HttpVersionMode.Auto &&
                FirstInner<System.ComponentModel.Win32Exception>(ex)?.NativeErrorCode == noCommonProtocol;
            var kind =
                // Checked FIRST, before the ordinary server-certificate-refusal branch below: both
                // ServerCertificateRevokedException and ServerCertificateUntrustedException derive
                // from AuthenticationException on purpose (see their own remarks), so the
                // AuthenticationException branch further down would otherwise misclassify a
                // revocation refusal as a merely-refused client certificate — the same trap the
                // comment there already warns about for an ordinary trust refusal.
                refusedByRevocation == RevocationStatus.Revoked ? ApiErrorKind.ServerCertificateRevoked
                // serverUntrusted is the proxied path's own per-request flag (always false on the
                // direct path); refusal is how the shared direct-path handler reports either kind of
                // server-certificate refusal instead, including a strict-unknown refusal (ruling 2
                // asks for exactly one new error kind, not two).
                : serverUntrusted || refusal is not null ? ApiErrorKind.ServerCertificateUntrusted
                : otherVersionsOnly ? ApiErrorKind.Network
                : HasInner<AuthenticationException>(ex) ? ApiErrorKind.CertificateRefused
                : socketError switch
                {
                    SocketError.ConnectionRefused => ApiErrorKind.ConnectionRefused,
                    SocketError.ConnectionReset => ApiErrorKind.ConnectionReset,
                    SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData
                        => ApiErrorKind.NameResolution,
                    _ => ex.HttpRequestError == HttpRequestError.ProxyTunnelError
                        ? ApiErrorKind.ProxyFailure
                        : ApiErrorKind.Network
                };
            // The platform's wrapped text for a revocation refusal is not guaranteed to say
            // anything about revocation at all, let alone stay stable across releases (ruling 9),
            // so these two cases use the repo's own constants instead of ex.Message. Gated on kind
            // (not merely on the observed status) so an unrelated failure that happens to follow a
            // successful-but-Unknown/NotEnforced handshake on this same connection is never
            // misreported as a strict-unknown refusal.
            var message =
                kind == ApiErrorKind.ServerCertificateRevoked ? RevocationCheck.RevokedMessage
                : kind == ApiErrorKind.ServerCertificateUntrusted && refusedByRevocation == RevocationStatus.Unknown
                    ? RevocationCheck.StrictUnknownMessage
                : kind == ApiErrorKind.ServerCertificateUntrusted && pinRefused ? PinRefusedMessage
                : kind == ApiErrorKind.ServerCertificateUntrusted
                    ? untrustedReason ?? FirstInner<ServerCertificateUntrustedException>(ex)?.Message ?? ex.Message
                : otherVersionsOnly
                    ? $"The server does not speak {(transport.Version == HttpVersionMode.Http2 ? "HTTP/2" : "HTTP/1.1")}, which this request is limited to."
                // The kind stays what the failure was: a server that only offers to take a
                // certificate can drop a connection for reasons of its own. One that does not speak
                // the pinned HTTP version dropped nothing: this end gave up on it.
                : kind is ApiErrorKind.Network or ApiErrorKind.ConnectionReset or ApiErrorKind.CertificateRefused
                    ? ex.HttpRequestError != HttpRequestError.VersionNegotiationError && visitedOrigins.Count > 0 && sendTransport.Entry.CertificateWanted(sendTransport.CertificateKey(visitedOrigins[^1]))
                        ? clientCertificate is null
                            ? CertificateWantedMessage
                            : "The connection was closed: " + CertificateWithheldMessage(clientCertificate.Subject)
                        : WithCause(ex)
                : ex.Message;
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                BodyElapsed = BodyElapsed(),
                Error = new ApiError(kind, message, Flatten(ex), socketError),
                Redirects = hops,
                Connection = BuildConnection(observedRevocation)
            };
        }

        /// <summary>A multipart file part that cannot be read.</summary>
        private ApiResponse UnreadableFile(IOException ex)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                Error = new ApiError(ApiErrorKind.Unknown, "Could not read a request file: " + ex.Message, Flatten(ex)),
                Redirects = hops
            };
        }

        private ApiResponse NotUnpacked(Exception ex, HttpResponseMessage answered)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                StatusCode = (int)answered!.StatusCode,
                ReasonPhrase = answered.ReasonPhrase,
                Headers = answeredHeaders,
                Elapsed = stopwatch.Elapsed,
                BodyElapsed = BodyElapsed(),
                Error = new ApiError(ApiErrorKind.Unknown,
                    "The server answered, but its body does not decompress: " + ex.Message.TrimEnd('.') +
                    ". Its Content-Encoding may be wrong; --no-decompress returns the bytes as they were sent.", Flatten(ex)),
                Redirects = hops,
                Connection = BuildConnection(httpVersion: answered.Version?.ToString())
            };
        }

        private ApiResponse InvalidRequest(Exception ex)
        {
            stopwatch.Stop();
            return new ApiResponse
            {
                Elapsed = stopwatch.Elapsed,
                Error = new ApiError(ApiErrorKind.Unknown, "Invalid request: " + ex.Message, Flatten(ex)),
                Redirects = hops
            };
        }
    }
}
