using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>Plain-text protocols that upgrade to TLS on the same connection.</summary>
public enum StartTls { None, Smtp, Imap, Pop3, Ftp, Ldap, Postgres }

/// <summary>What a TLS handshake with any service showed: the protocol and cipher agreed, the
/// server's chain, whether it asked for a client certificate and which issuers it would accept.</summary>
public sealed record TlsProbeResult
{
    public string Host { get; init; } = "";
    public int Port { get; init; }
    public string? RemoteAddress { get; init; }
    public bool Connected { get; init; }
    public string? Error { get; init; }
    public string? Protocol { get; init; }
    public string? Cipher { get; init; }
    public string? Alpn { get; init; }
    public bool ClientCertificateRequested { get; init; }
    public IReadOnlyList<string> AcceptableIssuers { get; init; } = Array.Empty<string>();
    public string? ClientCertificateSent { get; init; }
    /// <summary>Set when the server, having asked for a certificate, ended the connection just
    /// after the handshake: it refused the one sent, or refused the connection without one. A TLS
    /// client finishes its side of the handshake before the server has judged its certificate, so
    /// this — not the handshake — is where an mTLS refusal shows.</summary>
    public string? RefusedAfterHandshake { get; init; }
    public bool ServerTrusted { get; init; }
    [System.Text.Json.Serialization.JsonIgnore]
    public bool ServerRevoked { get; init; }
    public string? TrustProblem { get; init; }
    /// <summary><see cref="TrustProblem"/> in words, for a person.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? TrustReason { get; init; }
    public IReadOnlyList<TlsCertificateInfo> Chain { get; init; } = Array.Empty<TlsCertificateInfo>();
    public TimeSpan Elapsed { get; init; }
    public TlsFingerprintInfo? Fingerprint { get; init; }
    public PostQuantumProbeResult? PostQuantum { get; init; }
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<string>? ChainPems { get; init; }
}

public sealed record TlsCertificateInfo(string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter,
    string Thumbprint, string SpkiSha256, string KeyAlgorithm, int KeySize, IReadOnlyList<string> SubjectAlternativeNames);

/// <summary>Handshakes with any TLS service — HTTPS, LDAPS, SMTPS, a database — or upgrades a plain
/// one with STARTTLS first, and reports what it saw. The issuer list is the server's own
/// CertificateRequest, which is the answer to "which of my certificates will this server take?".</summary>
public static class TlsProbe
{
    public static async Task<TlsProbeResult> ProbeAsync(string host, int port, StartTls startTls, string? sni,
        X509Certificate2? clientCertificate, IReadOnlyList<string> alpn, TransportOptions transport, TimeSpan timeout,
        CancellationToken ct = default, bool probePostQuantum = false,
        Func<X509Certificate2?, bool>? trustPredicate = null, bool useProxy = false)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        if (transport.Version == HttpVersionMode.Http3)
            return await ProbeQuicAsync(host, port, sni, clientCertificate, alpn, transport, timeout, ct, trustPredicate).ConfigureAwait(false);

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        Stream? network = null;
        string? remote = null;
        TimeSpan connected = TimeSpan.Zero;
        try
        {
            var target = new DnsEndPoint(host, port);
            network = useProxy && ConnectionDialer.ExplicitProxy(transport, target) is { Scheme: "http" } proxy
                ? await ConnectionDialer.TunnelAsync(transport, proxy, target, limit.Token)
                : await ConnectionDialer.DialAsync(transport with { Proxy = ProxyMode.None }, target, limit.Token);
            connected = clock.Elapsed;
            if (network is NetworkStream ns) remote = ns.Socket.RemoteEndPoint?.ToString();
            if (startTls != StartTls.None) await UpgradeAsync(network, startTls, host, limit.Token);
        }
        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException or InvalidOperationException)
        {
            if (network is not null) await network.DisposeAsync();
            return new TlsProbeResult
            {
                Host = host, Port = port, Elapsed = clock.Elapsed,
                Error = ex is OperationCanceledException && !ct.IsCancellationRequested ? $"no answer within {timeout.TotalSeconds:0} s" : ex.Message
            };
        }

        bool requested = false;
        var issuers = new List<string>();
        var chain = new List<TlsCertificateInfo>();
        var chainPems = new List<string>();
        string? trustProblem = null, trustReason = null;
        bool trusted = false;
        bool serverRevoked = false;

        X509Certificate SelectCertificate(object sender, string targetHost, X509CertificateCollection local, X509Certificate? remoteCert, string[] acceptable)
        {
            // Called once the server's CertificateRequest has arrived (and, on some stacks, before
            // it with an empty list): only a call carrying issuers proves the request.
            if (acceptable.Length > 0) { requested = true; issuers.Clear(); issuers.AddRange(acceptable); }
            else if (remoteCert is not null) requested = true;
            return clientCertificate!;
        }

        bool Validate(object sender, X509Certificate? cert, X509Chain? x509Chain, SslPolicyErrors errors)
        {
            if (x509Chain is not null)
            {
                foreach (var element in x509Chain.ChainElements)
                {
                    chain.Add(Describe(element.Certificate));
                    try { chainPems.Add(element.Certificate.ExportCertificatePem()); } catch { }
                }
            }
            else if (cert is not null)
            {
                using var x2 = new X509Certificate2(cert);
                chain.Add(Describe(x2));
                try { chainPems.Add(x2.ExportCertificatePem()); } catch { }
            }
            var (judged, judgedFlags) = EvaluateProbeTrust(cert, x509Chain, errors, transport, trustPredicate, sni ?? host,
                out trusted, out serverRevoked, out trustProblem, out trustReason);
            _ = judged;
            _ = judgedFlags;
            return true;   // a probe looks at a bad certificate rather than stopping at it
        }

        var options = new SslClientAuthenticationOptions
        {
            TargetHost = sni ?? host,
            // In a resumed session the server does not ask for a client certificate again.
            AllowTlsResume = false,
            RemoteCertificateValidationCallback = Validate,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = alpn.Count == 0 ? null : alpn.Select(a => new SslApplicationProtocol(a)).ToList()
        };
        if (clientCertificate is not null) options.LocalCertificateSelectionCallback = SelectCertificate;
        else options.LocalCertificateSelectionCallback = (s, t, l, r, acceptable) =>
        {
            // As above: the call that comes once the server's certificate is known is the one its
            // request caused. Windows servers send that request with no issuer list by default
            // (SendTrustedIssuerList is off), so an empty list proves nothing either way.
            if (acceptable.Length > 0) { requested = true; issuers.Clear(); issuers.AddRange(acceptable); }
            else if (r is not null) requested = true;
            return null!;
        };
        TlsPolicy.Apply(options, transport with { Sni = null });
        RevocationCheck.Apply(options, transport);

        var capture = new TlsWireFingerprint.CapturingStream(network);
        var ssl = new SslStream(capture, leaveInnerStreamOpen: false);
        try
        {
            await ssl.AuthenticateAsClientAsync(options, limit.Token);
            capture.StopCapturing();
            var fingerprint = TlsWireFingerprint.ComputeFromCaptured(
                capture.OutboundBytes, capture.InboundBytes, chain, trusted, trustProblem, alpn);
            // One short read after the handshake, for two things only the server's next move shows:
            //  - a TLS 1.3 server may ask for a certificate after its Finished (post-handshake), and
            //    the read nudges that request through;
            //  - a server that asked judges the certificate (or its absence) only after the client
            //    has finished, and refuses by ending the connection — with an alert or without.
            // As long as either could take to arrive: two round trips, judged by the connect, and
            // a margin — a wider one when a certificate was asked for, since the server is then
            // judging it, chain and revocation checks included, before it answers. A server that
            // asked for nothing over TLS 1.2 has nothing to show, so no wait.
            string? refused = null;
            if (startTls == StartTls.None && (requested || ssl.SslProtocol == SslProtocols.Tls13))
            {
                using var nudge = CancellationTokenSource.CreateLinkedTokenSource(limit.Token);
                nudge.CancelAfter(requested ? JudgementWait(connected) : PostHandshakeWait(connected));
                bool closed = false;
                string? alert = null;
                try { closed = await ssl.ReadAsync(new byte[1], nudge.Token) == 0; }
                catch (OperationCanceledException) { /* nothing arrived: the connection stands */ }
                catch (Exception ex) when (ex is IOException or AuthenticationException or System.ComponentModel.Win32Exception)
                {
                    alert = ex.InnerException?.Message is { Length: > 0 } inner ? inner : ex.Message;
                }
                if ((closed || alert is not null) && (requested || ssl.LocalCertificate is not null))
                    refused = alert is null ? "the server closed the connection" : $"the server ended the connection with an alert ({alert.TrimEnd('.')})";
            }
            var handshakeElapsed = clock.Elapsed;
            // Run optional PQ probe AFTER the primary handshake + mTLS judgement read so a slow or
            // blackholed 0x11ec probe never skews handshake Elapsed or causes false idle-timeout refusal.
            PostQuantumProbeResult? pqResult = probePostQuantum && startTls == StartTls.None
                ? await TlsWireFingerprint.ProbePostQuantumAsync(host, port, sni, transport, TimeSpan.FromSeconds(Math.Min(10, Math.Max(3, timeout.TotalSeconds))), limit.Token)
                : null;
            return new TlsProbeResult
            {
                Host = host, Port = port, RemoteAddress = remote, Connected = true, Elapsed = handshakeElapsed,
                Protocol = Name(ssl.SslProtocol),
                Cipher = ssl.NegotiatedCipherSuite.ToString(),
                Alpn = ssl.NegotiatedApplicationProtocol.Protocol.Length == 0 ? null : ssl.NegotiatedApplicationProtocol.ToString(),
                // A certificate is only ever sent when one was asked for, whatever the callback saw.
                ClientCertificateRequested = requested || ssl.LocalCertificate is not null,
                AcceptableIssuers = issuers.Distinct().ToList(),
                ClientCertificateSent = ssl.LocalCertificate is { } sent ? sent.Subject : null,
                RefusedAfterHandshake = refused,
                ServerTrusted = trusted, ServerRevoked = serverRevoked, TrustProblem = trustProblem, TrustReason = trustReason, Chain = chain,
                ChainPems = chainPems.Count > 0 ? chainPems : null,
                Fingerprint = fingerprint,
                PostQuantum = pqResult
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            capture.StopCapturing();
            var fingerprint = TlsWireFingerprint.ComputeFromCaptured(
                capture.OutboundBytes, capture.InboundBytes, chain, trusted, trustProblem, alpn);
            return new TlsProbeResult
            {
                Host = host, Port = port, RemoteAddress = remote, Connected = true, Elapsed = clock.Elapsed,
                Error = "TLS handshake failed: " + (ex.InnerException?.Message is { } inner ? $"{ex.Message} ({inner})" : ex.Message),
                ClientCertificateRequested = requested, AcceptableIssuers = issuers.Distinct().ToList(),
                ServerTrusted = trusted, ServerRevoked = serverRevoked, TrustProblem = trustProblem, TrustReason = trustReason, Chain = chain,
                ChainPems = chainPems.Count > 0 ? chainPems : null,
                Fingerprint = fingerprint
            };
        }
        finally { await ssl.DisposeAsync(); }
    }

    private static (SslPolicyErrors Judged, X509ChainStatusFlags Flags) EvaluateProbeTrust(
        X509Certificate? cert,
        X509Chain? x509Chain,
        SslPolicyErrors errors,
        TransportOptions transport,
        Func<X509Certificate2?, bool>? trustPredicate,
        string name,
        out bool trusted,
        out bool serverRevoked,
        out string? trustProblem,
        out string? trustReason)
    {
        var rawFlags = RevocationCheck.ChainFlagsOf(x509Chain);
        var (judged, judgedFlags) = ExtraRoots.Reconsider(errors, rawFlags, cert, x509Chain, transport.ExtraRoots);

        // When --ca-file supplied custom roots and revocation checking was requested, run a custom-root
        // revocation build across the full presented chain so private-CA CRL/OCSP endpoints are checked.
        if (transport.Revocation != RevocationMode.None &&
            transport.ExtraRoots is { Count: > 0 } extraRoots &&
            !judgedFlags.HasFlag(X509ChainStatusFlags.Revoked) &&
            cert is not null)
        {
            using var revChain = new X509Chain();
            revChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            foreach (var rootCert in extraRoots.Certificates) revChain.ChainPolicy.CustomTrustStore.Add(rootCert);
            revChain.ChainPolicy.RevocationMode = RevocationCheck.ToX509Mode(transport.Revocation);
            revChain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            if (x509Chain is not null)
            {
                foreach (var el in x509Chain.ChainElements)
                    revChain.ChainPolicy.ExtraStore.Add(el.Certificate);
            }
            using var leafCopy = new X509Certificate2(cert);
            try
            {
                revChain.Build(leafCopy);
                var customFlags = RevocationCheck.ChainFlagsOf(revChain);
                if (customFlags.HasFlag(X509ChainStatusFlags.Revoked))
                    judgedFlags |= X509ChainStatusFlags.Revoked;
            }
            catch { }
        }

        Func<bool>? pinMatch = null;
        if (trustPredicate is not null && cert is not null)
        {
            pinMatch = () =>
            {
                X509Certificate2? owned = cert is X509Certificate2 ? null : new X509Certificate2(cert);
                try
                {
                    var leafRef = cert as X509Certificate2 ?? owned!;
                    return TrustContext.Run(x509Chain, judged, () => trustPredicate(leafRef));
                }
                finally { owned?.Dispose(); }
            };
        }

        var decision = RevocationCheck.Decide(
            transport.Revocation, transport.RevocationStrict, insecure: false,
            judged, judgedFlags, pinMatch);
        serverRevoked = decision.Status == RevocationStatus.Revoked;
        trusted = decision.Accepted;
        trustProblem = serverRevoked
            ? "Certificate revoked"
            : !trusted
                ? (decision.RefusedByRevocation == RevocationStatus.Unknown ? "RevocationStatusUnknown" : judged.ToString())
                : null;
        trustReason = serverRevoked ? "it was revoked"
            : trusted ? null
            : decision.RefusedByRevocation == RevocationStatus.Unknown ? "whether it was revoked could not be found out"
            : cert is null ? "the server presented no certificate"
            : UntrustedServer.Reasons(cert, judgedFlags, judged, name, out _);
        return (judged, judgedFlags);
    }

    /// <summary>Probes a QUIC / HTTP/3 (UDP) endpoint using <see cref="System.Net.Quic.QuicConnection"/>,
    /// reporting negotiated TLS 1.3 cipher, ALPN (<c>h3</c>), and server certificate chain.</summary>
    public static async Task<TlsProbeResult> ProbeQuicAsync(
        string host, int port, string? sni, X509Certificate2? clientCertificate,
        IReadOnlyList<string> alpn, TransportOptions transport, TimeSpan timeout, CancellationToken ct,
        Func<X509Certificate2?, bool>? trustPredicate = null)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        string cleanHost = host.Trim().Trim('[', ']');
        if (ApiClient.CheckHttp3Available() is { } noQuic)
        {
            return new TlsProbeResult
            {
                Host = cleanHost, Port = port, Connected = false, Elapsed = clock.Elapsed,
                Error = noQuic
            };
        }

        if (!(OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()))
        {
            return new TlsProbeResult
            {
                Host = cleanHost, Port = port, Connected = false, Elapsed = clock.Elapsed,
                Error = "--http3 / QUIC is not supported on this operating system."
            };
        }

        var chain = new List<TlsCertificateInfo>();
        var chainPems = new List<string>();
        string? trustProblem = null, trustReason = null;
        bool trusted = false;
        bool serverRevoked = false;
        bool requested = false;
        bool localSelected = false;
        var issuers = new List<string>();

        var protocols = alpn.Count == 0
            ? new List<SslApplicationProtocol> { SslApplicationProtocol.Http3 }
            : alpn.Select(a => new SslApplicationProtocol(a)).ToList();

        var sslOpts = new SslClientAuthenticationOptions
        {
            TargetHost = sni ?? cleanHost,
            ApplicationProtocols = protocols,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, cert, x509Chain, errors) =>
            {
                if (x509Chain is not null)
                {
                    foreach (var el in x509Chain.ChainElements)
                    {
                        chain.Add(Describe(el.Certificate));
                        try { chainPems.Add(el.Certificate.ExportCertificatePem()); } catch { }
                    }
                }
                else if (cert is not null)
                {
                    using var x2 = new X509Certificate2(cert);
                    chain.Add(Describe(x2));
                    try { chainPems.Add(x2.ExportCertificatePem()); } catch { }
                }
                var (_, _) = EvaluateProbeTrust(cert, x509Chain, errors, transport, trustPredicate, sni ?? host,
                    out trusted, out serverRevoked, out trustProblem, out trustReason);
                return true;
            },
            LocalCertificateSelectionCallback = (_, _, _, r, acceptable) =>
            {
                if (acceptable.Length > 0) { requested = true; issuers.Clear(); issuers.AddRange(acceptable); }
                else if (r is not null) requested = true;
                if (clientCertificate is not null) localSelected = true;
                return clientCertificate!;
            }
        };
        RevocationCheck.Apply(sslOpts, transport);
        if (clientCertificate is not null)
            sslOpts.ClientCertificates = new X509CertificateCollection { clientCertificate };

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);

        try
        {
            var quicOpts = new System.Net.Quic.QuicClientConnectionOptions
            {
                RemoteEndPoint = new DnsEndPoint(cleanHost, port),
                DefaultStreamErrorCode = 0,
                DefaultCloseErrorCode = 0,
                ClientAuthenticationOptions = sslOpts
            };
            await using var conn = await System.Net.Quic.QuicConnection.ConnectAsync(quicOpts, limit.Token).ConfigureAwait(false);
            string negotiatedAlpn = conn.NegotiatedApplicationProtocol.Protocol.Length == 0
                ? "h3"
                : conn.NegotiatedApplicationProtocol.ToString();
            string? cipher = conn.NegotiatedCipherSuite.ToString();
            if (chain.Count == 0 && conn.RemoteCertificate is { } rc)
            {
                using var x2 = new X509Certificate2(rc);
                chain.Add(Describe(x2));
                try { chainPems.Add(x2.ExportCertificatePem()); } catch { }
            }
            string? remoteAddr = conn.RemoteEndPoint?.ToString();
            try { await conn.CloseAsync(0, limit.Token).ConfigureAwait(false); } catch { }
            return new TlsProbeResult
            {
                Host = cleanHost,
                Port = port,
                RemoteAddress = remoteAddr,
                Connected = true,
                Elapsed = clock.Elapsed,
                Protocol = "QUIC / TLS 1.3",
                Cipher = cipher,
                Alpn = negotiatedAlpn,
                ClientCertificateRequested = requested,
                AcceptableIssuers = issuers.Distinct().ToList(),
                ClientCertificateSent = clientCertificate is not null && (requested || localSelected) ? clientCertificate.Subject : null,
                ServerTrusted = trusted,
                ServerRevoked = serverRevoked,
                TrustProblem = trustProblem,
                TrustReason = trustReason,
                Chain = chain,
                ChainPems = chainPems.Count > 0 ? chainPems : null
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new TlsProbeResult
            {
                Host = cleanHost,
                Port = port,
                Connected = false,
                Elapsed = clock.Elapsed,
                Error = ex is OperationCanceledException
                    ? $"QUIC handshake timed out after {timeout.TotalSeconds:0} s"
                    : "QUIC/HTTP/3 handshake failed: " + (ex.InnerException?.Message is { Length: > 0 } inner ? $"{ex.Message} ({inner})" : ex.Message),
                ClientCertificateRequested = requested,
                AcceptableIssuers = issuers.Distinct().ToList(),
                ServerTrusted = trusted,
                ServerRevoked = serverRevoked,
                TrustProblem = trustProblem,
                TrustReason = trustReason,
                Chain = chain
            };
        }
    }

    /// <summary>How long to wait for a post-handshake certificate request: two round trips (the
    /// connect is one) and 50 ms, between 50 and 400 ms.</summary>
    internal static TimeSpan PostHandshakeWait(TimeSpan connect) =>
        TimeSpan.FromMilliseconds(Math.Clamp(connect.TotalMilliseconds * 2 + 50, 50, 400));

    /// <summary>How long to wait for a server that asked for a certificate to refuse it: two round
    /// trips and half a second for its own checks, at most 1.5 s.</summary>
    internal static TimeSpan JudgementWait(TimeSpan connect) =>
        TimeSpan.FromMilliseconds(Math.Clamp(connect.TotalMilliseconds * 2 + 500, 500, 1500));

    private static string Name(SslProtocols p) => p switch
    {
        SslProtocols.Tls13 => "TLS 1.3",
        SslProtocols.Tls12 => "TLS 1.2",
#pragma warning disable SYSLIB0039
        SslProtocols.Tls11 => "TLS 1.1",
        SslProtocols.Tls => "TLS 1.0",
#pragma warning restore SYSLIB0039
        _ => p.ToString()
    };

    internal static TlsCertificateInfo Describe(X509Certificate2 c)
    {
        var sans = new List<string>();
        foreach (var ext in c.Extensions)
            if (ext is X509SubjectAlternativeNameExtension san)
            {
                sans.AddRange(san.EnumerateDnsNames().Select(d => "DNS:" + d));
                sans.AddRange(san.EnumerateIPAddresses().Select(i => "IP:" + i));
            }
        string algorithm = c.PublicKey.Oid.FriendlyName ?? c.PublicKey.Oid.Value ?? "?";
        int size = c.GetRSAPublicKey()?.KeySize ?? c.GetECDsaPublicKey()?.KeySize ?? 0;
        return new TlsCertificateInfo(c.Subject, c.Issuer, c.NotBefore, c.NotAfter, c.Thumbprint,
            TrustService.SpkiSha256(c), algorithm, size, sans);
    }

    /// <summary>The plain-text dialogue that turns a connection into a TLS one.</summary>
    internal static async Task UpgradeAsync(Stream s, StartTls protocol, string host, CancellationToken ct)
    {
        switch (protocol)
        {
            case StartTls.Smtp:
                await Expect(s, "220", ct, multiline: true);
                await Send(s, "EHLO certapi\r\n", ct);
                await Expect(s, "250", ct, multiline: true);
                await Send(s, "STARTTLS\r\n", ct);
                await Expect(s, "220", ct, multiline: true);
                break;
            case StartTls.Imap:
                await Expect(s, "* OK", ct);
                await Send(s, "a1 STARTTLS\r\n", ct);
                await Expect(s, "a1 OK", ct, skipUntagged: true);
                break;
            case StartTls.Pop3:
                await Expect(s, "+OK", ct);
                await Send(s, "STLS\r\n", ct);
                await Expect(s, "+OK", ct);
                break;
            case StartTls.Ftp:
                await Expect(s, "220", ct, multiline: true);
                await Send(s, "AUTH TLS\r\n", ct);
                await Expect(s, "234", ct, multiline: true);
                break;
            case StartTls.Ldap:
            {
                // ExtendedRequest, messageID 1, requestName 1.3.6.1.4.1.1466.20037 (RFC 4511 §4.14).
                byte[] oid = Encoding.ASCII.GetBytes("1.3.6.1.4.1.1466.20037");
                byte[] request = [0x30, (byte)(oid.Length + 7), 0x02, 0x01, 0x01, 0x77, (byte)(oid.Length + 2), 0x80, (byte)oid.Length, .. oid];
                await s.WriteAsync(request, ct);
                if (!AcceptsStartTls(await ReadLdapMessage(s, ct))) throw new IOException("The LDAP server refused StartTLS.");
                break;
            }
            case StartTls.Postgres:
            {
                await s.WriteAsync(new byte[] { 0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f }, ct);
                var one = new byte[1];
                if (await s.ReadAsync(one, ct) != 1 || one[0] != (byte)'S')
                    throw new IOException("The PostgreSQL server does not accept TLS on this port.");
                break;
            }
        }
    }

    /// <summary>One whole message, by the length it starts with: it can arrive in pieces.</summary>
    private static async Task<byte[]> ReadLdapMessage(Stream s, CancellationToken ct)
    {
        var head = new byte[6];
        await s.ReadExactlyAsync(head.AsMemory(0, 2), ct);
        int length = head[1], more = 0;
        if (length > 0x80)   // the length itself is in the next 1 to 4 bytes
        {
            more = length & 0x7f;
            if (more > 4) throw new IOException("The LDAP server's answer is not an LDAP message.");
            await s.ReadExactlyAsync(head.AsMemory(2, more), ct);
            length = 0;
            for (int i = 0; i < more; i++) length = length << 8 | head[2 + i];
        }
        if (length is < 0 or > 65536) throw new IOException("The LDAP server's answer is too long.");
        var message = new byte[2 + more + length];
        head.AsSpan(0, 2 + more).CopyTo(message);
        await s.ReadExactlyAsync(message.AsMemory(2 + more), ct);
        return message;
    }

    /// <summary>Whether the message is an ExtendedResponse (RFC 4511 §4.12) with the result code 0.</summary>
    private static bool AcceptsStartTls(byte[] message)
    {
        try
        {
            var reader = new AsnReader(message, AsnEncodingRules.BER).ReadSequence();
            reader.ReadIntegerBytes();
            return reader.ReadSequence(new Asn1Tag(TagClass.Application, 24)).ReadEnumeratedBytes().Span is [0];
        }
        catch (AsnContentException) { return false; }
    }

    private static Task Send(Stream s, string line, CancellationToken ct) => s.WriteAsync(Encoding.ASCII.GetBytes(line), ct).AsTask();

    private static async Task Expect(Stream s, string prefix, CancellationToken ct, bool multiline = false, bool skipUntagged = false)
    {
        string? open = null;
        while (true)
        {
            string line = await ReadLine(s, ct);
            if (multiline)
            {
                // "220-…" opens a reply that ends at "220 …". FTP allows any text in between (RFC 959 §4.2).
                if (open is null && line.Length > 3 && char.IsAsciiDigit(line[0]) && line[3] == '-') open = line[..3];
                if (open is not null && !(line.StartsWith(open, StringComparison.Ordinal) && (line.Length == 3 || line[3] == ' '))) continue;
            }
            if (skipUntagged && line.StartsWith('*')) continue;
            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return;
            throw new IOException($"Expected '{prefix}' from the server, got: {line}");
        }
    }

    private static async Task<string> ReadLine(Stream s, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var one = new byte[1];
        while (true)
        {
            if (await s.ReadAsync(one, ct) == 0) throw new IOException("The server closed the connection.");
            if (one[0] == '\n') return sb.ToString().TrimEnd('\r');
            sb.Append((char)one[0]);
            if (sb.Length > 8192) throw new IOException("The server's line is too long.");
        }
    }
}
