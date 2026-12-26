using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>How one stage of the connection went. <see cref="Detail"/> lines are the evidence a
/// reader acts on; <see cref="Advice"/> is the one sentence worth saying out loud when the stage
/// failed or found something worth warning about.</summary>
public sealed record DoctorStage(
    string Name, bool Ok, string Summary, IReadOnlyList<string> Detail, string? Advice, TimeSpan Elapsed)
{
    public static DoctorStage Pass(string name, string summary, TimeSpan elapsed,
                                   IReadOnlyList<string>? detail = null, string? advice = null) =>
        new(name, true, summary, detail ?? Array.Empty<string>(), advice, elapsed);

    public static DoctorStage Fail(string name, string summary, TimeSpan elapsed,
                                   IReadOnlyList<string>? detail = null, string? advice = null) =>
        new(name, false, summary, detail ?? Array.Empty<string>(), advice, elapsed);
}

/// <summary>The whole triage: the stages that ran, in order, and the per-phase timings. Data only —
/// rendering (text or JSON) belongs to the caller.</summary>
public sealed record DoctorReport(
    string Url,
    IReadOnlyList<DoctorStage> Stages,
    IReadOnlyList<string>? ServerChainPems = null)
{
    /// <summary>True when every stage that ran passed.</summary>
    public bool Ok => Stages.All(s => s.Ok);

    /// <summary>The advice for a 401/403 from a server that never asked for the client certificate
    /// during the handshake. Servers that require a certificate only for some paths ask for it
    /// after the handshake instead — TLS renegotiation, which HTTP/2 forbids, or TLS 1.3
    /// post-handshake authentication, which SChannel does not do — so the request is refused while
    /// the same URL works in a browser that quietly fell back to HTTP/1.1 and TLS 1.2.</summary>
    /// <summary>Clock skew large enough to matter for certificate validity. Five minutes is the
    /// Kerberos tolerance, which is the number every corporate network already lives with.</summary>
    public static readonly TimeSpan ClockSkewTolerance = TimeSpan.FromMinutes(5);

    /// <summary>The note for a clock that disagrees with the server's <c>Date</c> header, or null
    /// when they agree within tolerance. Pure, so the wording and the threshold are testable without
    /// a connection. <paramref name="chainNotTimeValid"/> is whether the handshake reported the
    /// certificate as not yet valid or expired — on a skewed clock that is the symptom, not the
    /// cause, and the note says so.</summary>
    public static string? ClockSkewNote(DateTimeOffset local, DateTimeOffset serverDate, bool chainNotTimeValid)
    {
        var skew = local - serverDate;
        if (skew.Duration() <= ClockSkewTolerance) return null;
        string amount = skew.Duration() switch
        {
            { TotalDays: >= 1 } d => $"{d.TotalDays:0.#} days",
            { TotalHours: >= 1 } h => $"{h.TotalHours:0.#} hours",
            var m => $"{m.TotalMinutes:0} minutes"
        };
        string direction = skew > TimeSpan.Zero ? "ahead of" : "behind";
        string note = $"This machine's clock is {amount} {direction} the server's (its Date header says {serverDate:yyyy-MM-dd HH:mm:ss} UTC).";
        return chainNotTimeValid
            ? note + " The certificate was reported as not time-valid; with this much skew that is the clock, not the certificate. Fix the system time (w32tm /resync) and try again."
            : note + " Certificate validity, Kerberos and signed tokens all depend on it; expect failures until the clock is corrected.";
    }

    public const string PerPathCertificateAdvice =
        "The server did not ask for a client certificate during the handshake and then refused the request. " +
        "A server that requires the certificate only for some paths asks for it after the handshake (renegotiation), " +
        "which HTTP/2 forbids and TLS 1.3 replaces with post-handshake auth this client cannot do. " +
        "Try --http1.1 so the server can renegotiate over TLS 1.2, or ask for the certificate to be required at the connection level.";

    /// <summary>The first stage that failed — what the reader should act on.</summary>
    public DoctorStage? FirstFailure => Stages.FirstOrDefault(s => !s.Ok);

    /// <summary>Certificates in <paramref name="candidates"/> whose issuer matches one of the
    /// distinguished names the server said it accepts. Pure, so the matching rule is testable
    /// without a handshake: comparison is on the issuer's distinguished name, whitespace-normalized
    /// and case-insensitive, because a server and a store rarely spell one identically.</summary>
    public static IReadOnlyList<X509Certificate2> MatchIssuers(
        IEnumerable<X509Certificate2> candidates, IEnumerable<string> acceptableIssuers)
    {
        var wanted = acceptableIssuers.Select(Normalize).Where(s => s.Length > 0).ToHashSet();
        if (wanted.Count == 0) return Array.Empty<X509Certificate2>();
        return candidates.Where(c => wanted.Contains(Normalize(c.Issuer))).ToList();
    }

    private static string Normalize(string distinguishedName)
    {
        var sb = new StringBuilder(distinguishedName.Length);
        bool lastWasSpace = false;
        foreach (char c in distinguishedName.Trim())
        {
            // Separator and case differences are noise here: "CN=A, O=B" and "cn=A,o=B" name the
            // same issuer, and a server's spelling of its own CA list is not something to police.
            if (c is ' ' or '\t') { lastWasSpace = true; continue; }
            if (lastWasSpace && sb.Length > 0 && sb[^1] != ',') sb.Append(' ');
            lastWasSpace = false;
            sb.Append(char.ToLowerInvariant(c));
        }
        return sb.ToString();
    }

    /// <summary>Subject fragments of certificate authorities that belong to well-known TLS
    /// inspection products. A match is worth SAYING, never worth asserting: an organization may
    /// legitimately run a CA whose name resembles one of these.</summary>
    internal static readonly string[] InspectionVendors =
    {
        "zscaler", "netskope", "blue coat", "bluecoat", "palo alto", "fortinet", "fortigate",
        "forcepoint", "websense", "mcafee web gateway", "sophos", "cisco umbrella", "proxysg",
        "checkpoint", "check point", "trend micro", "barracuda", "sslinspect", "ssl inspection"
    };

    /// <summary>The note to print when a chain looks like it was issued by an interception
    /// appliance rather than the public web, or null when nothing about it stands out. Pure so the
    /// heuristics can be exercised as data.</summary>
    public static string? InterceptionNote(string rootSubject, bool rootIsLocallyTrusted)
    {
        string subject = rootSubject.ToLowerInvariant();
        string? vendor = InspectionVendors.FirstOrDefault(v => subject.Contains(v, StringComparison.Ordinal));
        if (vendor is not null)
            return $"The chain's root ({rootSubject}) matches a known TLS-inspection product. " +
                   "Traffic to this host is being decrypted and re-signed in the middle, which is " +
                   "why a client certificate cannot reach the server through it.";
        if (rootIsLocallyTrusted)
            return $"The chain's root ({rootSubject}) is trusted by this machine but is not a public " +
                   "certificate authority — consistent with SSL inspection on this network. A client " +
                   "certificate cannot traverse an intercepting proxy.";
        return null;
    }
}

/// <summary>Runs the connection this product would make, one stage at a time, and reports where it
/// broke and what was seen. Deliberately NOT built on <see cref="ApiClient"/>: it owns the socket
/// and the <see cref="SslStream"/> so it can report what a pooled, handler-managed request cannot —
/// the acceptable client-certificate authority list the server sends, the full chain as presented,
/// and honest per-phase timings.</summary>
public static class ConnectionDoctor
{
    /// <summary>Windows' own network-connectivity probe: a tiny endpoint that answers exactly
    /// "Microsoft Connect Test" over plain HTTP. Anything else answering is a captive portal.</summary>
    private const string NcsiUrl = "http://www.msftconnecttest.com/connecttest.txt";
    private const string NcsiExpected = "Microsoft Connect Test";

    public static async Task<DoctorReport> RunAsync(
        string url,
        X509Certificate2? clientCertificate,
        IReadOnlyList<X509Certificate2> storeCertificates,
        TransportOptions options,
        Func<string, Task<string?>>? probe = null,
        CancellationToken ct = default,
        bool includeJa4 = false,
        bool probePostQuantum = true,
        Func<X509Certificate2?, bool>? trustServerCertificate = null)
    {
        var stages = new List<DoctorStage>();
        var clock = Stopwatch.StartNew();

        // ---- stage 1: the URL itself ---------------------------------------------------------
        var start = clock.Elapsed;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            stages.Add(DoctorStage.Fail("url", $"'{MarkdownSecrets.RedactUrl(url)}' is not an absolute http(s) URL", clock.Elapsed - start,
                advice: "Write the whole address, scheme included: https://host/path"));
            return new DoctorReport(url, stages);
        }
        stages.Add(DoctorStage.Pass("url", $"{uri.Scheme}://{uri.Host}:{uri.Port}{uri.PathAndQuery}", clock.Elapsed - start));

        // ---- stage 2: the proxy decision -----------------------------------------------------
        // Decided BEFORE DNS on purpose: through a proxy the client never resolves the target at
        // all — the proxy does. Resolving it here anyway would fail an internal hostname that only
        // the proxy can see, and blame DNS for a connection that would have worked.
        start = clock.Elapsed;
        // A named pipe or a Unix socket stands in for the network, proxy included.
        string? local = options.NamedPipe is { } pipe ? $"the named pipe {pipe}"
            : options.UnixSocket is { } socketPath ? $"the Unix socket {socketPath}" : null;
        Uri? proxyUri = null;
        string proxyWhy = local ?? "";
        try { if (local is null) (proxyUri, proxyWhy) = DecideProxy(uri, options); }
        catch (InvalidOperationException ex)
        {
            stages.Add(DoctorStage.Fail("proxy", ex.Message, clock.Elapsed - start,
                advice: "Check the script's address, or leave --pac out to use the machine's own proxy setting."));
            return new DoctorReport(url, stages);
        }
        if (proxyUri is not null && proxyUri.Scheme != Uri.UriSchemeHttp)
        {
            // The staged probe below speaks HTTP CONNECT over plain TCP; a SOCKS proxy would read that as
            // garbage and the report would blame the proxy for a refusal that never happened, and an
            // https:// proxy would be sent its password unencrypted. `send` itself speaks both fine, so
            // point there rather than pretend.
            bool socks = proxyUri.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase);
            stages.Add(DoctorStage.Fail("proxy",
                $"{MarkdownSecrets.RedactUrl(proxyUri.ToString())} ({proxyWhy}) is {(socks ? "a SOCKS" : $"an {proxyUri.Scheme}://")} proxy, which doctor's staged probe cannot speak",
                clock.Elapsed - start,
                advice: $"Run the request with `certapi send <url> --proxy {(socks ? "socks5" : proxyUri.Scheme)}://… --debug --trace` for {(socks ? "the SOCKS" : "that")} path, or `certapi doctor` with --no-proxy from a network that reaches the host directly."));
            return new DoctorReport(url, stages);
        }
        // Redacted, because a proxy URL may carry credentials — `--proxy http://svc:pw@proxy:8080`
        // is ordinary — and this line is printed to the terminal, serialised into --json, and
        // written into the markdown note that `--md-vault` files into a folder that syncs.
        stages.Add(DoctorStage.Pass("proxy", proxyUri is null
                ? $"DIRECT ({proxyWhy})"
                : $"{MarkdownSecrets.RedactUrl(proxyUri.ToString())} ({proxyWhy})",
            clock.Elapsed - start));

        // ---- stage 3: DNS, for whichever host is actually dialled ----------------------------
        var target = proxyUri is null
            ? (Host: uri.Host, Port: uri.Port)
            : (Host: proxyUri.Host, Port: proxyUri.Port);
        string dnsWhat = proxyUri is null ? target.Host : $"{target.Host} (the proxy; the target is resolved by it, not here)";
        if (proxyUri is null && ConnectionDialer.Destination(options, uri.IdnHost, uri.Port) is var routed && routed != (uri.IdnHost, uri.Port))
        {
            target = (routed.Host.Contains(':') ? $"[{routed.Host.Trim('[', ']')}]" : routed.Host, routed.Port);
            dnsWhat = $"{target.Host} (where the options send {uri.Host}:{uri.Port})";
        }

        start = clock.Elapsed;
        if (local is not null)
        {
            stages.Add(DoctorStage.Pass("dns", $"the connection goes to {local} — no lookup needed", clock.Elapsed - start));
        }
        else if (IPAddress.TryParse(target.Host, out _))
        {
            stages.Add(DoctorStage.Pass("dns", $"{dnsWhat} is an address literal — no lookup needed",
                clock.Elapsed - start));
        }
        else
        {
            try
            {
                var addresses = await AddressSelection.ResolveAsync(target.Host, options.AddressFamily, ct);
                if (addresses.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
                stages.Add(DoctorStage.Pass("dns", $"{dnsWhat} → {addresses.Length} address{(addresses.Length == 1 ? "" : "es")}",
                    clock.Elapsed - start, addresses.Select(a => a.ToString()).ToList()));
            }
            catch (Exception ex)
            {
                stages.Add(DoctorStage.Fail("dns", $"{target.Host} did not resolve: {ex.Message}", clock.Elapsed - start,
                    advice: proxyUri is not null
                        ? "The PROXY's own hostname does not resolve — check the proxy address or the PAC script that named it."
                        : await AdviseOnReachabilityAsync(options.Offline ? OfflineProbe : probe, ct)));
                return new DoctorReport(url, stages);
            }
        }

        List<string>? serverChainPems = null;

        // ---- stage 4 (HTTP/3): QUIC handshake + HTTP/3 GET -----------------------------------
        if (options.Version == HttpVersionMode.Http3)
        {
            if (uri.Scheme != Uri.UriSchemeHttps)
            {
                stages.Add(DoctorStage.Fail("quic", "--http3 requires an https:// URL (QUIC always encrypts with TLS 1.3).", TimeSpan.Zero));
                return new DoctorReport(url, stages);
            }
            start = clock.Elapsed;
            var quicTimeout = options.ConnectTimeout ?? TimeSpan.FromSeconds(15);
            var quic = await TlsProbe.ProbeQuicAsync(
                uri.Host.Trim('[', ']'), uri.Port, options.Sni ?? uri.IdnHost,
                clientCertificate, new[] { "h3" }, options, quicTimeout, ct, trustServerCertificate).ConfigureAwait(false);
            if (quic.ChainPems is { Count: > 0 })
                serverChainPems = quic.ChainPems.ToList();
            var quicDetail = new List<string>();
            if (quic.Protocol is not null) quicDetail.Add($"protocol: {quic.Protocol}");
            if (quic.Cipher is not null) quicDetail.Add($"cipher: {quic.Cipher}");
            if (quic.Alpn is not null) quicDetail.Add($"alpn: {quic.Alpn}");
            if (quic.RemoteAddress is not null) quicDetail.Add($"remote: {quic.RemoteAddress}");
            if (quic.ClientCertificateSent is not null) quicDetail.Add($"client certificate: {quic.ClientCertificateSent}");
            bool quicNotTimeValid = false;
            if (quic.Chain.Count > 0)
            {
                var leaf = quic.Chain[0];
                quicDetail.Add($"server certificate: {leaf.Subject} (issuer: {leaf.Issuer})");
                quicDetail.Add($"trusted: {(quic.ServerTrusted ? "yes" : "no — " + quic.TrustReason)}");
                DateTime nowUtc = DateTime.UtcNow;
                if (nowUtc < leaf.NotBefore.ToUniversalTime() || nowUtc > leaf.NotAfter.ToUniversalTime())
                    quicNotTimeValid = true;
            }
            if (!quic.Connected || quic.Error is not null)
            {
                stages.Add(DoctorStage.Fail("quic", quic.Error ?? "QUIC handshake failed", clock.Elapsed - start, quicDetail));
                return new DoctorReport(url, stages, serverChainPems);
            }
            if (!quic.ServerTrusted && !options.IgnoreServerCertificateErrors)
            {
                stages.Add(DoctorStage.Fail("quic",
                    $"handshake succeeded ({quic.Protocol}, alpn {quic.Alpn ?? "h3"}) but server certificate is untrusted: {quic.TrustReason}",
                    clock.Elapsed - start, quicDetail,
                    advice: "Supply the issuing CA with --ca-file, pin the server certificate with 'certapi trust', or pass --insecure to bypass."));
                return new DoctorReport(url, stages, serverChainPems);
            }
            string quicSummary = quic.ServerTrusted
                ? $"handshake succeeded ({quic.Protocol}, alpn {quic.Alpn ?? "h3"})"
                : $"handshake succeeded ({quic.Protocol}, alpn {quic.Alpn ?? "h3"}; untrusted certificate ignored via --insecure)";
            stages.Add(DoctorStage.Pass("quic", quicSummary, clock.Elapsed - start, quicDetail));

            start = clock.Elapsed;
            using var h3Client = new ApiClient();
            var h3Resp = await h3Client.SendAsync(
                new ApiRequest { Method = System.Net.Http.HttpMethod.Get, Url = url, Timeout = TimeSpan.FromSeconds(30) },
                clientCertificate, options, trustServerCertificate, cookies: null, cancellationToken: ct).ConfigureAwait(false);
            if (h3Resp.Error is not null)
            {
                stages.Add(DoctorStage.Fail("http", $"HTTP/3 GET failed — {h3Resp.Error.Message}", clock.Elapsed - start));
                return new DoctorReport(url, stages, serverChainPems);
            }
            DateTimeOffset? serverDate = null;
            foreach (var h in h3Resp.Headers)
            {
                if (h.Key.Equals("Date", StringComparison.OrdinalIgnoreCase) &&
                    DateTimeOffset.TryParse(h.Value.Trim(), System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal, out var parsedDate))
                {
                    serverDate = parsedDate;
                    break;
                }
            }
            string? skewNote = serverDate is { } d ? DoctorReport.ClockSkewNote(DateTimeOffset.UtcNow, d, quicNotTimeValid) : null;
            var h3Detail = new List<string> { "version: 3.0", $"body: {h3Resp.Body?.Length ?? 0} bytes" };
            if (skewNote is not null) h3Detail.Add(skewNote);
            string? httpAdvice = h3Resp.StatusCode is 401 or 403
                ? (clientCertificate is not null && !quic.ClientCertificateRequested
                    ? DoctorReport.PerPathCertificateAdvice
                    : "The connection is fine; the server refused the request itself. Check the client certificate and any token.")
                : skewNote;
            stages.Add(DoctorStage.Pass("http", $"HTTP/3 {h3Resp.StatusCode} {h3Resp.ReasonPhrase}".Trim(),
                clock.Elapsed - start, h3Detail, advice: httpAdvice));
            return new DoctorReport(url, stages, serverChainPems);
        }

        // ---- stage 4: TCP --------------------------------------------------------------------
        start = clock.Elapsed;
        Stream connection;
        string where = local ?? $"{target.Host}:{target.Port}" + (options.LocalAddress is { } from ? $" from {from}" : "");
        // --connect-timeout bounds this stage as it bounds a send's connect: on a network that
        // blackholes the host, the OS's own timeout is tens of seconds to minutes.
        using var connectBudget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (options.ConnectTimeout is { } connectTimeout) connectBudget.CancelAfter(connectTimeout);
        try
        {
            if (local is not null)
                connection = await ConnectionDialer.DialAsync(options, new DnsEndPoint(uri.IdnHost, uri.Port), connectBudget.Token);
            else
                connection = new NetworkStream(options.LocalAddress is not null || options.AddressFamily != AddressFamilyPreference.Any
                    ? await ConnectionDialer.ConnectTcpAsync(options, target.Host, target.Port, stepLimit: null, connectBudget.Token)
                    : await LoopbackConnect.ConnectAsync(() => new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true },
                        LoopbackConnect.EndPointFor(target.Host, target.Port), connectBudget.Token), ownsSocket: true);
            stages.Add(DoctorStage.Pass("tcp", $"connected to {where}", clock.Elapsed - start));
        }
        catch (Exception ex)
        {
            string why = ex is OperationCanceledException && !ct.IsCancellationRequested && options.ConnectTimeout is { } t
                ? $"no answer within {t.TotalSeconds:0.#} s (--connect-timeout)"
                : ex.Message;
            stages.Add(DoctorStage.Fail("tcp", $"could not connect to {where} — {why}",
                clock.Elapsed - start,
                advice: local is not null
                    ? "Check the name, and that the program that serves it is running."
                    : proxyUri is not null
                    ? "The PROXY is what refused the connection, not the target host. Check the proxy address, or try --no-proxy."
                    : await AdviseOnReachabilityAsync(options.Offline ? OfflineProbe : probe, ct)));
            return new DoctorReport(url, stages);
        }

        try
        {
            Stream stream = connection;

            // ---- stage 5: CONNECT through the proxy, when there is one -----------------------
            if (proxyUri is not null && uri.Scheme == Uri.UriSchemeHttps)
            {
                start = clock.Elapsed;
                // --connect-timeout covers the tunnel as well. Without one a proxy that takes the
                // connection and says nothing is the finding, not a hang.
                var tunnelBudget = options.ConnectTimeout ?? TimeSpan.FromSeconds(30);
                using var tunnelDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                tunnelDeadline.CancelAfter(tunnelBudget);
                (bool ok, string summary, List<string> detail, string? advice, Stream? upgraded) tunnel;
                try { tunnel = await TunnelAsync(stream, uri, proxyUri, options, tunnelDeadline.Token); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    stages.Add(DoctorStage.Fail("connect",
                        $"no answer from the proxy within {tunnelBudget.TotalSeconds:0.#} s{(options.ConnectTimeout is null ? "" : " (--connect-timeout)")}",
                        clock.Elapsed - start,
                        advice: "The proxy accepted the connection but did not answer the CONNECT. Check that the address and port are the proxy's own, or try --no-proxy."));
                    stream.Dispose();
                    return new DoctorReport(url, stages);
                }
                var (ok, summary, detail, advice, upgraded) = tunnel;
                stages.Add(ok
                    ? DoctorStage.Pass("connect", summary, clock.Elapsed - start, detail)
                    : DoctorStage.Fail("connect", summary, clock.Elapsed - start, detail, advice));
                if (!ok) { stream.Dispose(); return new DoctorReport(url, stages); }
                stream = upgraded!;
            }

            // ---- stage 6: TLS ----------------------------------------------------------------
            // Hoisted out of the TLS block: the HTTP stage needs to know whether the server ever
            // asked for a client certificate, which is the fact that explains a per-path refusal.
            string[] acceptableIssuers = Array.Empty<string>();
            bool handshakeAskedForCertificate = false;
            bool seenChainNotTimeValid = false;
            string? certificateAdvice = null;
            if (uri.Scheme == Uri.UriSchemeHttps)
            {
                start = clock.Elapsed;
                var tlsCapture = includeJa4 ? new TlsWireFingerprint.CapturingStream(stream) : null;
                var ssl = new SslStream(tlsCapture ?? stream, leaveInnerStreamOpen: false);
                var detail = new List<string>();
                acceptableIssuers = Array.Empty<string>();
                ChainSnapshot? seenChain = null;
                CertificateVerdict verdict = default;
                bool certificateRequested = false;

                var sslOptions = new SslClientAuthenticationOptions
                {
                    // The ASCII form, which is what a certificate and SNI carry and what `send` uses.
                    TargetHost = uri.IdnHost,
                    // A resumed session is one in which the server does not ask for a certificate again.
                    AllowTlsResume = false,
                    RemoteCertificateValidationCallback = (_, remoteCert, chain, errors) =>
                    {
                        serverChainPems = CaptureChainPems(remoteCert, chain);
                        verdict = Judge(options, uri, remoteCert, chain, errors, trustServerCertificate);
                        seenChain = ChainSnapshot.Of(chain, verdict.Revocation);
                        // The handshake is finished either way, so that a refused certificate can be
                        // described; the stage fails on the verdict.
                        return true;
                    },
                    LocalCertificateSelectionCallback = (_, _, _, remote, issuers) =>
                    {
                        acceptableIssuers = issuers ?? Array.Empty<string>();
                        // The platform also calls this before the handshake: only a call that knows
                        // the server's certificate or its issuers is the server asking.
                        if (acceptableIssuers.Length > 0 || remote is not null) certificateRequested = true;
                        return clientCertificate!;
                    }
                };
                if (clientCertificate is not null)
                    sslOptions.ClientCertificates = new X509CertificateCollection { clientCertificate };
                RevocationCheck.Apply(sslOptions, options);
                TlsPolicy.Apply(sslOptions, options);

                var tlsBudget = options.ConnectTimeout is { } longer && longer > TimeSpan.FromSeconds(30) ? longer : TimeSpan.FromSeconds(30);
                using var tlsDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                tlsDeadline.CancelAfter(tlsBudget);
                try
                {
                    try { await ssl.AuthenticateAsClientAsync(sslOptions, tlsDeadline.Token); }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        stages.Add(DoctorStage.Fail("tls", $"no TLS answer within {tlsBudget.TotalSeconds:0.#} s — the port accepted the connection but never completed a handshake",
                            clock.Elapsed - start, detail,
                            "Usually something is listening that does not speak TLS here (a plain-HTTP port, the wrong service, or a device holding the connection): check the port and scheme. Less often the handshake's own checks (a revocation download, a smart-card PIN) took that long."));
                        ssl.Dispose();
                        return new DoctorReport(url, stages, serverChainPems);
                    }
                    using var presented = ssl.RemoteCertificate is { } rc ? new X509Certificate2(rc) : null;
                    detail.Add($"protocol: {ssl.SslProtocol}");
                    detail.Add($"cipher: {ssl.NegotiatedCipherSuite}");
                    if (presented is not null)
                    {
                        detail.Add($"server certificate: {presented.Subject} (issued by {presented.Issuer}, expires {presented.NotAfter:yyyy-MM-dd})");
                        if (options.Revocation != RevocationMode.None)
                            detail.Add($"revocation ({options.Revocation.ToString().ToLowerInvariant()}): " +
                                (verdict.Revocation == X509ChainStatusFlags.NoError ? "good" : verdict.Revocation.ToString().Replace(", ", "; ")));
                    }
                    detail.AddRange(DescribeChain(seenChain));
                    handshakeAskedForCertificate = certificateRequested || ssl.LocalCertificate is not null;
                    detail.Add(ssl.LocalCertificate is not null
                        ? $"client certificate presented: {ssl.LocalCertificate.Subject}"
                        : "client certificate presented: none");
                    detail.AddRange(DescribeIssuerRequest(acceptableIssuers, storeCertificates, clientCertificate,
                        asked: handshakeAskedForCertificate));
                    if (handshakeAskedForCertificate)
                        certificateAdvice = AdviseOnCertificateRequest(acceptableIssuers, clientCertificate);

                    string? note = InterceptionNoteFor(seenChain);
                    if (tlsCapture is not null)
                    {
                        tlsCapture.StopCapturing();
                        var chainInfos = seenChain is null
                            ? (presented is null ? null : new List<TlsCertificateInfo> { TlsProbe.Describe(presented) })
                            : seenChain.Elements.Select(e => new TlsCertificateInfo(
                                e.Subject,
                                e.Issuer,
                                DateTime.MinValue, DateTime.MaxValue, e.Thumbprint, "", "", 0, Array.Empty<string>())).ToList();
                        var fp = TlsWireFingerprint.ComputeFromCaptured(
                            tlsCapture.OutboundBytes, tlsCapture.InboundBytes, chainInfos, verdict.Errors == SslPolicyErrors.None,
                            verdict.Errors == SslPolicyErrors.None ? null : verdict.Errors.ToString());
                        if (fp is not null)
                        {
                            if (fp.Ja3 is not null) detail.Add($"ja3: {fp.Ja3}");
                            if (fp.Ja4 is not null) detail.Add($"ja4: {fp.Ja4}");
                            if (fp.Ja4S is not null) detail.Add($"ja4s: {fp.Ja4S}");
                            if (fp.MiddleboxSuspected)
                                detail.Add($"middlebox: suspected ({fp.MiddleboxConfidence}) — {string.Join("; ", fp.MiddleboxReasons)}");
                        }
                        if (proxyUri is null && probePostQuantum)
                        {
                            string cleanHost = uri.Host.Trim('[', ']');
                            var pq = await TlsWireFingerprint.ProbePostQuantumAsync(
                                cleanHost, uri.Port, options.Sni ?? cleanHost, options, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                            string pqStatus = !pq.Probed ? "not probed" : pq.Supported ? "supported" : "not negotiated";
                            detail.Add($"post-quantum (X25519MLKEM768): {pqStatus} — {pq.Detail}");
                        }
                        else if (proxyUri is null)
                        {
                            detail.Add("post-quantum (X25519MLKEM768): skipped (active probe disabled in safe mode)");
                        }
                    }
                    seenChainNotTimeValid = seenChain?.NotTimeValid == true;
                    if (!verdict.Accepted)
                    {
                        var (reason, remedy) = SplitRemedy(verdict.Problem ?? "The server certificate is not trusted.");
                        // Out of date by whose clock? The server's own answers that. It is asked for
                        // nothing but its headers: this server is not one to send the URL to.
                        if (seenChainNotTimeValid && await ServerClockAsync(ssl, uri, ct) is { } serverClock &&
                            DoctorReport.ClockSkewNote(DateTimeOffset.UtcNow, serverClock, chainNotTimeValid: true) is { } skew)
                            remedy = skew;
                        stages.Add(DoctorStage.Fail("tls", reason, clock.Elapsed - start, detail,
                            string.Join(" ", new[] { note, remedy }.Where(s => s is not null)) is { Length: > 0 } advice ? advice : null));
                        ssl.Dispose();
                        return new DoctorReport(url, stages, serverChainPems);
                    }
                    if (verdict.Basis is not null) detail.Add(verdict.Basis);
                    string summary = verdict.IgnoredByInsecure
                        ? $"handshake succeeded ({ssl.SslProtocol}); the certificate is not trusted, which --insecure ignores"
                        : $"handshake succeeded ({ssl.SslProtocol})";
                    stages.Add(DoctorStage.Pass("tls", summary, clock.Elapsed - start, detail, note));
                    stream = ssl;
                }
                catch (Exception ex)
                {
                    if (tlsCapture is not null)
                    {
                        tlsCapture.StopCapturing();
                        var fpFail = TlsWireFingerprint.ComputeFromCaptured(
                            tlsCapture.OutboundBytes, tlsCapture.InboundBytes);
                        if (fpFail?.Ja3 is not null) detail.Add($"ja3: {fpFail.Ja3}");
                        if (fpFail?.Ja4 is not null) detail.Add($"ja4: {fpFail.Ja4}");
                        if (fpFail?.Ja4S is not null) detail.Add($"ja4s: {fpFail.Ja4S}");
                    }
                    detail.AddRange(DescribeIssuerRequest(acceptableIssuers, storeCertificates, clientCertificate,
                        asked: certificateRequested ? true : null));
                    detail.AddRange(DescribeChain(seenChain));
                    stages.Add(DoctorStage.Fail("tls", "handshake failed — " + ex.Message, clock.Elapsed - start,
                        detail, certificateRequested
                            ? AdviseOnCertificateRequest(acceptableIssuers, clientCertificate)
                            : "The handshake failed before HTTP. If this network inspects TLS, a client certificate cannot survive the middle."));
                    ssl.Dispose();
                    return new DoctorReport(url, stages, serverChainPems);
                }
            }

            // ---- stage 7: HTTP ---------------------------------------------------------------
            start = clock.Elapsed;
            try
            {
                // The answer gets a bound too (100 s, a send's default): a server that takes the
                // request and never replies is the finding, not a hang.
                using var httpDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                httpDeadline.CancelAfter(TimeSpan.FromSeconds(100));
                (int status, string line, DateTimeOffset? serverDate) answer;
                try { answer = await GetAsync(stream, uri, viaProxy: proxyUri is not null && uri.Scheme == Uri.UriSchemeHttp, options, httpDeadline.Token); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new TimeoutException("no HTTP answer within 100 s");
                }
                var (status, line, serverDate) = answer;
                // The server's own clock, read from the response: the one way to tell a skewed
                // local clock from a genuinely expired certificate.
                string? skewNote = serverDate is { } date ? DoctorReport.ClockSkewNote(DateTimeOffset.UtcNow, date, seenChainNotTimeValid) : null;
                var httpDetail = skewNote is null ? null : new List<string> { skewNote };
                stages.Add(status == 0
                    // Over TLS 1.3 this is also how a server refuses a missing client certificate:
                    // the client's handshake is finished by the time the server has judged it.
                    ? DoctorStage.Fail("http", line.Length == 0
                            ? "the server closed the connection without an HTTP answer"
                            : $"the answer is not HTTP: {Printable(line)}",
                        clock.Elapsed - start, httpDetail, line.Length == 0 ? certificateAdvice : null)
                    : status is >= 200 and < 400
                    ? DoctorStage.Pass("http", Printable(line), clock.Elapsed - start, httpDetail, advice: skewNote)
                    : DoctorStage.Pass("http", Printable(line), clock.Elapsed - start, httpDetail,
                        advice: status == 407
                            ? "The proxy wants credentials — try --proxy-user, or check that Windows integrated authentication applies."
                            : status is 401 or 403
                                ? (clientCertificate is not null && uri.Scheme == Uri.UriSchemeHttps && !handshakeAskedForCertificate
                                    ? DoctorReport.PerPathCertificateAdvice
                                    : clientCertificate is null && certificateAdvice is not null
                                    ? certificateAdvice
                                    : "The connection is fine; the server refused the request itself. Check the client certificate and any token.")
                                : skewNote));
            }
            catch (Exception ex)
            {
                stages.Add(DoctorStage.Fail("http", "request failed — " + ex.Message, clock.Elapsed - start,
                    advice: ex is IOException ? certificateAdvice : null));
            }
            finally { stream.Dispose(); }
        }
        catch (Exception ex)
        {
            stages.Add(DoctorStage.Fail("connection", ex.Message, TimeSpan.Zero));
        }

        return new DoctorReport(url, stages, serverChainPems);
    }

    /// <summary>What `send` makes of the server's certificate with the same options.</summary>
    /// <param name="Accepted">Whether the connection would go ahead.</param>
    /// <param name="Errors">What is wrong with the certificate once --ca-file has had its say.</param>
    /// <param name="Problem">Why it is refused, or what --insecure ignores, in the words `send` uses.</param>
    /// <param name="Basis">The line that says what vouches for a certificate this machine does not trust.</param>
    /// <param name="Revocation">What is known against the certificate from its issuers: nothing, that it
    /// is revoked, or that they gave no answer.</param>
    private readonly record struct CertificateVerdict(
        bool Accepted, SslPolicyErrors Errors, string? Problem, string? Basis, bool IgnoredByInsecure, X509ChainStatusFlags Revocation);

    /// <summary>The same steps as <see cref="ApiClient"/>'s validation callback: the user's roots,
    /// then the shared table with the workspace's pins, then --pinnedpubkey.</summary>
    private static CertificateVerdict Judge(TransportOptions options, Uri uri, X509Certificate? certificate,
        X509Chain? chain, SslPolicyErrors errors, Func<X509Certificate2?, bool>? trustServerCertificate)
    {
        var (judged, flags) = ExtraRoots.Reconsider(
            errors, RevocationCheck.ChainFlagsOf(chain), certificate, chain, options.ExtraRoots);
        bool pinned = false;
        var decision = RevocationCheck.Decide(
            options.Revocation, options.RevocationStrict, options.IgnoreServerCertificateErrors, judged, flags,
            trustServerCertificate is null ? null : () => pinned = TrustContext.Run(chain, judged, uri.IdnHost, () =>
            {
                using var c = certificate is null ? null : new X509Certificate2(certificate);
                return trustServerCertificate(c);
            }));
        bool keyAllowed = ApiClient.PinAllows(options, certificate);
        string? untrusted = judged == SslPolicyErrors.None ? null
            : UntrustedServer.Describe(certificate, flags, judged, options.Sni ?? uri.IdnHost)(uri.IdnHost, uri.Port);
        string? problem = decision.RefusedByRevocation switch
        {
            RevocationStatus.Revoked => RevocationCheck.RevokedMessage,
            RevocationStatus.Unknown => RevocationCheck.StrictUnknownMessage,
            _ => decision.Accepted && !keyAllowed ? ApiClient.PinRefusedMessage : untrusted
        };
        bool ignored = options.IgnoreServerCertificateErrors && untrusted is not null;
        string? basis = ignored ? SplitRemedy(untrusted!).Reason
            : pinned ? "trusted by a pin in this workspace (certapi trust list)"
            : errors != SslPolicyErrors.None && judged == SslPolicyErrors.None ? "trusted by --ca-file"
            : null;
        // A chain that only --ca-file or a pin vouches for says "unknown" of itself: its issuers were
        // asked while it was judged, and the decision has their answer.
        var revocation = decision.Status switch
        {
            RevocationStatus.Checked => X509ChainStatusFlags.NoError,
            RevocationStatus.Revoked => flags & RevocationCheck.Flags | X509ChainStatusFlags.Revoked,
            _ => flags & RevocationCheck.Flags
        };
        return new CertificateVerdict(decision.Accepted && keyAllowed, judged, problem, basis, ignored, revocation);
    }

    /// <summary>A refusal text as the finding and what to do about it, which `send` prints as one.</summary>
    private static (string Reason, string? Remedy) SplitRemedy(string text)
    {
        int end = text.IndexOf(". `", StringComparison.Ordinal);
        return end < 0 ? (text, null) : (text[..(end + 1)], text[(end + 2)..]);
    }

    /// <summary>The server's Date header, asked of its root, or null when it does not say in time.</summary>
    private static async Task<DateTimeOffset?> ServerClockAsync(Stream stream, Uri uri, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            string request = $"HEAD / HTTP/1.1\r\nHost: {Authority(uri)}\r\nUser-Agent: certapi-doctor\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(request), limit.Token);
            return DateOf(await ReadHeadAsync(stream, limit.Token));
        }
        catch (Exception) when (!ct.IsCancellationRequested) { return null; }
    }

    /// <summary>host[:port] in the ASCII form that goes on the wire.</summary>
    private static string Authority(Uri uri, bool withPort = false) =>
        (uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost) +
        (withPort || !uri.IsDefaultPort ? ":" + uri.Port : "");

    /// <summary>What a server or a proxy said goes to a terminal: short and without control characters.</summary>
    private static string Printable(string text) =>
        ApiResponse.Printable(text.Length > 80 ? text[..80] + "…" : text);

    private static List<string>? CaptureChainPems(X509Certificate? remoteCert, X509Chain? chain)
    {
        var pems = new List<string>();
        if (chain is not null && chain.ChainElements.Count > 0)
        {
            foreach (var elem in chain.ChainElements)
            {
                try { pems.Add(elem.Certificate.ExportCertificatePem()); }
                catch { }
            }
        }
        else if (remoteCert is not null)
        {
            try
            {
                using var copy = new X509Certificate2(remoteCert);
                pems.Add(copy.ExportCertificatePem());
            }
            catch { }
        }
        return pems.Count > 0 ? pems : null;
    }

    /// <summary>Which proxy this URL would go through, and why — the same three inputs
    /// <see cref="ProxyConfiguration"/> honors, reported rather than applied.</summary>
    private static (Uri? Proxy, string Why) DecideProxy(Uri uri, TransportOptions options) =>
        DecideProxy(uri, options, () => HttpClient.DefaultProxy);

    /// <param name="systemProxy">The machine's proxy: <see cref="HttpClient.DefaultProxy"/>, or a
    /// stand-in from a test.</param>
    internal static (Uri? Proxy, string Why) DecideProxy(Uri uri, TransportOptions options, Func<IWebProxy?> systemProxy)
    {
        if (options.Proxy == ProxyMode.None) return (null, "--no-proxy");
        if (ProxyBypass.Match(options.NoProxy, uri) is { } rule)
            return (null, $"bypassed by '{rule.Text}'");
        if (options.PacUrl is { } pac)
            return new ProxyConfiguration.PacWebProxy(pac).GetProxy(uri) is { } chosen ? (chosen, "--pac") : (null, "--pac says direct");
        if (options.Proxy == ProxyMode.Explicit && options.ProxyUrl is { Length: > 0 } explicitUrl)
            return (Uri.TryCreate(explicitUrl, UriKind.Absolute, out var p) ? p : null, "--proxy");
        try
        {
            var system = systemProxy();
            // WinHTTP evaluates WPAD/PAC behind DefaultProxy, so this is the machine's real answer.
            if (system is null || system.GetProxy(uri) is not { } proxy)
                return (null, "system proxy says direct");
            // The proxy .NET builds from HTTPS_PROXY names itself for every host and leaves NO_PROXY
            // to IsBypassed, which the handler asks first, as ApiClient.DecideProxy does.
            if (system.IsBypassed(uri)) return (null, "NO_PROXY bypasses this host");
            return (proxy, "system proxy (including any PAC/WPAD)");
        }
        catch (Exception ex) { return (null, "system proxy could not be evaluated: " + ex.Message); }
    }

    private static async Task<(bool Ok, string Summary, List<string> Detail, string? Advice, Stream? Stream)>
        TunnelAsync(Stream stream, Uri uri, Uri proxy, TransportOptions options, CancellationToken ct)
    {
        var detail = new List<string>();
        string request = $"CONNECT {Authority(uri, withPort: true)} HTTP/1.1\r\nHost: {Authority(uri, withPort: true)}\r\n";
        if (options.ProxyUser is { Length: > 0 })
        {
            string basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{options.ProxyUser}:{options.ProxyPassword}"));
            request += $"Proxy-Authorization: Basic {basic}\r\n";
        }
        foreach (var h in options.ProxyHeaders) request += $"{h.Key}: {h.Value}\r\n";
        request += "\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), ct);

        string head = await ReadHeadAsync(stream, ct);
        string first = head.Split('\r', '\n').FirstOrDefault() ?? "";
        int status = StatusOf(first);
        first = Printable(first);
        detail.Add(first);
        if (status == 200)
            return (true, $"tunnel established through {proxy.Host}:{proxy.Port}", detail, null, stream);

        var offered = new List<string>();
        foreach (var line in head.Split("\r\n"))
            if (line.StartsWith("Proxy-Authenticate:", StringComparison.OrdinalIgnoreCase))
            {
                detail.Add(Printable(line.Trim()));
                offered.Add(line["Proxy-Authenticate:".Length..].Trim());
            }

        bool needsAuth = status == 407;
        // What `send` does when no --proxy-user was given: answer Negotiate/NTLM with the
        // signed-in account. Doctor used to stop here with Basic-only knowledge and blame a proxy
        // that `send` had just succeeded against.
        if (needsAuth && options.ProxyUser is not { Length: > 0 })
        {
            string? package = offered.Any(o => o.StartsWith("Negotiate", StringComparison.OrdinalIgnoreCase)) ? "Negotiate"
                            : offered.Any(o => o.StartsWith("NTLM", StringComparison.OrdinalIgnoreCase)) ? "NTLM" : null;
            if (package is not null)
            {
                await DrainBodyAsync(stream, head, ct);
                var (ok, why) = await NegotiateTunnelAsync(stream, uri, proxy, package, detail, ct);
                if (ok) return (true, $"tunnel established through {proxy.Host}:{proxy.Port} ({package}, signed-in account)", detail, null, stream);
                return (false, $"the proxy refused the tunnel after {package} authentication", detail,
                    why ?? $"The proxy offers {package} but did not accept the signed-in account. Check that this machine has a Kerberos ticket (klist) or that the proxy accepts NTLM; --proxy-user bypasses both.",
                    null);
            }
        }
        return (false, $"the proxy refused the tunnel: {first}", detail,
            needsAuth
                ? "The proxy requires authentication. The schemes it offers are listed above — supply --proxy-user, or use a proxy that accepts your Windows credentials."
                : "The proxy is reachable but would not connect to this host. Check the proxy's own allow rules.",
            null);
    }

    /// <summary>Run the Negotiate/NTLM exchange on the same connection — NTLM is connection-bound —
    /// up to the few rounds the protocols take. Returns why it could not run when the security
    /// package itself refused (no credentials here, no GSSAPI on this platform), so the advice
    /// names that instead of the proxy.</summary>
    private static async Task<(bool Ok, string? Why)> NegotiateTunnelAsync(
        Stream stream, Uri uri, Uri proxy, string package, List<string> detail, CancellationToken ct)
    {
        System.Net.Security.NegotiateAuthentication auth;
        try
        {
            auth = new System.Net.Security.NegotiateAuthentication(new System.Net.Security.NegotiateAuthenticationClientOptions
            {
                Package = package,
                TargetName = "HTTP/" + proxy.Host,
                Credential = CredentialCache.DefaultNetworkCredentials
            });
        }
        catch (Exception ex)
        {
            return (false, $"Windows credentials could not be used for {package} here: {ex.Message}");
        }
        using (auth)
        {
            byte[]? incoming = null;
            for (int round = 0; round < 4; round++)
            {
                byte[]? outgoing;
                System.Net.Security.NegotiateAuthenticationStatusCode status;
                try { outgoing = auth.GetOutgoingBlob(incoming, out status); }
                catch (Exception ex) { return (false, $"Windows credentials could not be used for {package} here: {ex.Message}"); }
                if (status is not (System.Net.Security.NegotiateAuthenticationStatusCode.Completed or System.Net.Security.NegotiateAuthenticationStatusCode.ContinueNeeded))
                    return (false, $"The {package} security package refused to produce a token ({status}) — no usable credential on this machine.");
                if (outgoing is null && status == System.Net.Security.NegotiateAuthenticationStatusCode.Completed) return (true, null);

                string request =
                    $"CONNECT {Authority(uri, withPort: true)} HTTP/1.1\r\nHost: {Authority(uri, withPort: true)}\r\n" +
                    $"Proxy-Authorization: {package} {Convert.ToBase64String(outgoing ?? Array.Empty<byte>())}\r\n" +
                    "Proxy-Connection: Keep-Alive\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(request), ct);
                string head = await ReadHeadAsync(stream, ct);
                string first = head.Split('\r', '\n').FirstOrDefault() ?? "";
                detail.Add($"{package} round {round + 1}: {Printable(first)}");
                int answered = StatusOf(first);
                if (answered == 200) return (true, null);
                if (answered != 407) return (false, null);

                string? challenge = head.Split("\r\n")
                    .Where(l => l.StartsWith("Proxy-Authenticate:", StringComparison.OrdinalIgnoreCase))
                    .Select(l => l["Proxy-Authenticate:".Length..].Trim())
                    .FirstOrDefault(v => v.StartsWith(package, StringComparison.OrdinalIgnoreCase) && v.Length > package.Length);
                if (challenge is null) return (false, null);   // a fresh 407 with no token: refused
                try { incoming = Convert.FromBase64String(challenge[package.Length..].Trim()); }
                catch (FormatException) { return (false, null); }
                await DrainBodyAsync(stream, head, ct);
            }
            return (false, null);
        }
    }

    /// <summary>Read past a 407's body so the next request on the same connection starts clean.</summary>
    private static async Task DrainBodyAsync(Stream stream, string head, CancellationToken ct)
    {
        int length = 0;
        foreach (var line in head.Split("\r\n"))
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                int.TryParse(line["Content-Length:".Length..].Trim(), out length);
        var buffer = new byte[4096];
        while (length > 0)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, length)), ct);
            if (n <= 0) break;
            length -= n;
        }
    }

    private static async Task<(int Status, string Line, DateTimeOffset? Date)> GetAsync(Stream stream, Uri uri, bool viaProxy, TransportOptions options, CancellationToken ct)
    {
        // Deliberately HTTP/1.1 with Connection: close — this is a diagnostic exchange on a socket
        // this class owns, not a pooled request, and closing keeps the socket's lifetime obvious.
        // Plain http through a forward proxy is written in absolute form, which is what a proxy
        // expects on that socket; origin form there is answered 400 by most of them.
        string target = viaProxy ? uri.GetComponents(UriComponents.HttpRequestUrl, UriFormat.UriEscaped) : uri.PathAndQuery;
        string request =
            $"GET {target} HTTP/1.1\r\nHost: {Authority(uri)}\r\n" +
            "User-Agent: certapi-doctor\r\nAccept: */*\r\nConnection: close\r\n";
        if (AddressCredentials.Authorization(uri.OriginalString, null) is { } signIn)
            request += $"Authorization: {signIn}\r\n";
        if (viaProxy && options.ProxyUser is { Length: > 0 })
            request += "Proxy-Authorization: Basic " +
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{options.ProxyUser}:{options.ProxyPassword}")) + "\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request + "\r\n"), ct);
        string head, first;
        int status;
        do
        {
            head = await ReadHeadAsync(stream, ct);
            first = head.Split('\r', '\n').FirstOrDefault() ?? "";
            status = StatusOf(first);
        }
        while (status is >= 100 and < 200 and not 101);   // an interim answer comes before the real one
        return (status, first, DateOf(head));
    }

    /// <summary>The status in a status line. Zero is no HTTP answer at all: nothing came, or something that
    /// is not a status line.</summary>
    private static int StatusOf(string line)
    {
        var parts = line.Split(' ');
        return parts.Length > 1 && parts[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) &&
               parts[1].Length == 3 && int.TryParse(parts[1], out int status) ? status : 0;
    }

    private static DateTimeOffset? DateOf(string head)
    {
        DateTimeOffset? date = null;
        foreach (var headerLine in head.Split("\r\n"))
            if (headerLine.StartsWith("Date:", StringComparison.OrdinalIgnoreCase) &&
                DateTimeOffset.TryParse(headerLine[5..].Trim(), System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal, out var parsed))
                date = parsed;
        return date;
    }

    private static async Task<string> ReadHeadAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[1];
        var sb = new StringBuilder();
        // Byte at a time to the end of the headers: the body must stay unread on the wire, and a
        // diagnostic exchange is never large enough for this to matter.
        while (sb.Length < 64 * 1024)
        {
            int n = await stream.ReadAsync(buffer, ct);
            if (n == 0) break;
            sb.Append((char)buffer[0]);
            if (sb.Length >= 4 && sb[^4] == '\r' && sb[^3] == '\n' && sb[^2] == '\r' && sb[^1] == '\n') break;
        }
        return sb.ToString();
    }

    /// <summary>What the handshake's chain said, copied while it was still alive.</summary>
    private sealed record ChainSnapshot(IReadOnlyList<(string Subject, string Issuer, string Thumbprint, string Status)> Elements)
    {
        public bool NotTimeValid => Elements.Any(e => e.Status.Contains("NotTimeValid", StringComparison.Ordinal));

        /// <param name="revocation">What the issuers said in the end; what the chain claims about
        /// revocation beyond that is left out.</param>
        public static ChainSnapshot? Of(X509Chain? chain, X509ChainStatusFlags revocation)
        {
            if (chain is null) return null;
            try
            {
                var elements = new List<(string, string, string, string)>();
                foreach (var element in chain.ChainElements)
                {
                    string marks = "";
                    foreach (var status in element.ChainElementStatus)
                        if ((status.Status & RevocationCheck.Flags & ~revocation) == X509ChainStatusFlags.NoError)
                            marks += (marks.Length == 0 ? "" : ", ") + status.Status;
                    elements.Add((element.Certificate.Subject, element.Certificate.Issuer, element.Certificate.Thumbprint, marks));
                }
                return new ChainSnapshot(elements);
            }
            catch { return null; }
        }
    }

    private static IReadOnlyList<string> DescribeChain(ChainSnapshot? chain)
    {
        if (chain is null || chain.Elements.Count == 0) return Array.Empty<string>();
        var lines = new List<string> { $"chain ({chain.Elements.Count} certificate{(chain.Elements.Count == 1 ? "" : "s")}):" };
        for (int i = 0; i < chain.Elements.Count; i++)
        {
            var (subject, _, thumbprint, status) = chain.Elements[i];
            lines.Add($"  {i + 1}. {subject}  {thumbprint}{(status.Length == 0 ? "" : " [" + status + "]")}");
        }
        return lines;
    }

    private static string? InterceptionNoteFor(ChainSnapshot? chain)
    {
        if (chain is null || chain.Elements.Count == 0) return null;
        var (rootSubject, _, rootThumbprint, _) = chain.Elements[^1];
        // "Added locally" means trusted here but not one of the public roots Windows distributes:
        // the Trusted Root store also shows every public root (the AuthRoot store feeds it), so
        // being in it says nothing on its own — google.com's root is there too.
        bool locallyAdded = false;
        try
        {
            bool InStore(StoreName name, StoreLocation location)
            {
                using var store = new X509Store(name, location);
                store.Open(OpenFlags.ReadOnly);
                return store.Certificates.Any(c => string.Equals(c.Thumbprint, rootThumbprint, StringComparison.OrdinalIgnoreCase));
            }
            bool trusted = InStore(StoreName.Root, StoreLocation.LocalMachine) || InStore(StoreName.Root, StoreLocation.CurrentUser);
            bool publicRoot = InStore(StoreName.AuthRoot, StoreLocation.LocalMachine) ||
                              rootSubject.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase);
            locallyAdded = trusted && !publicRoot;
        }
        catch { /* a store we cannot read simply contributes nothing */ }
        return DoctorReport.InterceptionNote(rootSubject, locallyAdded);
    }

    /// <summary>The client-certificate request, described against what this machine actually has.
    /// This is the single most useful line doctor prints for an mTLS problem.</summary>
    /// <param name="asked">Whether the finished handshake carried a client certificate: true when it
    /// did, false when one was offered and not taken, null when that cannot be told (a failed
    /// handshake, or no certificate to offer).</param>
    private static IReadOnlyList<string> DescribeIssuerRequest(
        string[] acceptableIssuers, IReadOnlyList<X509Certificate2> store, X509Certificate2? chosen, bool? asked)
    {
        // An empty list is not "no request": a server that takes any certificate and decides after
        // seeing it (common behind gateways) asks while naming no authority at all.
        if (acceptableIssuers.Length == 0)
            return new[]
            {
                asked switch
                {
                    true => "client certificate: the server asked for one without naming any authority it accepts",
                    false => "client certificate: the server did not ask for one",
                    null => "client certificate: the server named no authority it accepts (or did not ask for a certificate)",
                }
            };

        var lines = new List<string> { $"the server accepts client certificates from {acceptableIssuers.Length} authority/authorities:" };
        foreach (var issuer in acceptableIssuers.Take(10)) lines.Add("  " + issuer);
        if (acceptableIssuers.Length > 10) lines.Add($"  … and {acceptableIssuers.Length - 10} more");

        var matches = DoctorReport.MatchIssuers(store, acceptableIssuers);
        lines.Add(matches.Count == 0
            ? $"NONE of your {store.Count} certificate(s) are issued by any of those authorities"
            : $"{matches.Count} of your certificates match: " + string.Join(", ", matches.Take(5).Select(c => c.Subject)));
        if (chosen is not null)
            lines.Add(DoctorReport.MatchIssuers(new[] { chosen }, acceptableIssuers).Count > 0
                ? "the certificate you chose IS issued by one of them"
                : $"the certificate you chose is NOT — it is issued by {chosen.Issuer}");
        return lines;
    }

    /// <summary>What to say when a server that asked for a client certificate then ended the
    /// connection.</summary>
    private static string AdviseOnCertificateRequest(string[] acceptableIssuers, X509Certificate2? chosen)
    {
        if (chosen is null)
            return "The server asked for a client certificate and none was supplied. Pass --cert (or --cert-file).";
        if (acceptableIssuers.Length > 0 && DoctorReport.MatchIssuers(new[] { chosen }, acceptableIssuers).Count == 0)
            return "The server refused the handshake and does not accept your certificate's issuer — " +
                   "that is very likely the cause. The authorities it does accept are listed above.";
        return $"The server asked for a client certificate, got yours (issued by {chosen.Issuer}) and ended the " +
               "connection: it very likely does not accept this certificate.";
    }

    /// <summary>What to say when the host could not be reached at all: is anything reachable?
    /// <paramref name="probe"/> returns the probe URL's body, or null when it could not be
    /// fetched — injectable so tests never touch the internet.</summary>
    /// <summary>--offline: the probe is a network call the user said not to make.</summary>
    private static readonly Func<string, Task<string?>> OfflineProbe = _ => Task.FromResult<string?>(OfflineMarker);
    private const string OfflineMarker = "\0offline";

    private static async Task<string> AdviseOnReachabilityAsync(Func<string, Task<string?>>? probe, CancellationToken ct)
    {
        string? body;
        if (probe is not null) body = await probe(NcsiUrl);
        else
        {
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
                body = await http.GetStringAsync(NcsiUrl, ct);
            }
            catch { body = null; }
        }

        if (body == OfflineMarker)
            return "The host could not be reached. The internet-connectivity probe was not run (--offline).";
        if (body is null)
            return "This machine has no working internet connection at all — check the network, or the VPN if this host is internal.";
        if (!body.Contains(NcsiExpected, StringComparison.Ordinal))
            return "A captive portal answered the connectivity check — sign in to the network (hotel/guest Wi-Fi) and try again.";
        return "The internet is reachable, so the problem is specific to this host: check the spelling, " +
               "or connect the VPN if it only resolves on the corporate network.";
    }
}
