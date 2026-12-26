using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

public enum AuditSeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}

public sealed record AuditFinding(
    string RuleId,
    string Title,
    AuditSeverity Severity,
    string Detail,
    string Recommendation,
    string TargetUrl);

public sealed record SecurityAuditOptions(
    string? Origin = null,
    string? BearerToken = null,
    bool ProbeJwtBypass = false,
    string? SwapBearerToken = null,
    X509Certificate2? SwapClientCert = null,
    int CertExpiryWarnDays = 30,
    bool ProbeLegacyTls = true,
    bool ProbePostQuantum = false,
    bool SafeMode = false);

public sealed record SecurityAuditReport(
    string TargetUrl,
    DateTime AuditedUtc,
    int? BaselineStatus,
    string? TlsProtocol,
    DateTime? CertNotAfterUtc,
    IReadOnlyList<AuditFinding> Findings)
{
    /// <summary>Where the address redirects to. That address was not audited.</summary>
    public string? RedirectsTo { get; init; }

    public bool HasSeverityAtOrAbove(AuditSeverity threshold) =>
        Findings.Any(f => f.Severity >= threshold);
}

/// <summary>Active and passive API + mTLS security auditor covering TLS downgrade, certificate
/// expiry, security headers, unauthenticated mTLS/TRACE/OPTIONS bypass, CORS posture, JWT
/// integrity probes, and BOLA/IDOR identity-swap response diffs.</summary>
public static class SecurityAudit
{
    public static string SerializeJson(SecurityAuditReport report) => Utf8Json.WriteIndented(w =>
    {
        w.WriteStartObject();
        w.WriteString("targetUrl", report.TargetUrl);
        w.WriteString("auditedUtc", report.AuditedUtc);
        if (report.BaselineStatus is { } status) w.WriteNumber("baselineStatus", status); else w.WriteNull("baselineStatus");
        w.WriteString("tlsProtocol", report.TlsProtocol);
        if (report.CertNotAfterUtc is { } end) w.WriteString("certNotAfterUtc", end); else w.WriteNull("certNotAfterUtc");
        w.WriteStartArray("findings");
        foreach (var f in report.Findings)
        {
            w.WriteStartObject();
            w.WriteString("ruleId", f.RuleId);
            w.WriteString("title", f.Title);
            w.WriteString("severity", f.Severity.ToString());
            w.WriteString("detail", f.Detail);
            w.WriteString("recommendation", f.Recommendation);
            w.WriteString("targetUrl", f.TargetUrl);
            w.WriteEndObject();
        }
        w.WriteEndArray();
        w.WriteString("redirectsTo", report.RedirectsTo);
        w.WriteEndObject();
    });

    public static async Task<SecurityAuditReport> RunAsync(
        ApiClient client,
        ApiRequest baselineRequest,
        X509Certificate2? clientCert,
        TransportOptions transport,
        SecurityAuditOptions options,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        CancellationToken ct = default)
    {
        var findings = new List<AuditFinding>();
        string url = baselineRequest.Url;
        string safeUrl = RedactUrl(url);
        bool isHttps = Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);

        var headers = new List<KeyValuePair<string, string>>(baselineRequest.Headers);
        if (!string.IsNullOrWhiteSpace(options.BearerToken) &&
            !headers.Any(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)))
        {
            headers.Add(new("Authorization", "Bearer " + options.BearerToken.Trim()));
        }

        var req = baselineRequest with { Headers = headers };
        // Every finding is about the address that was given, not about where it redirects to.
        transport = transport with { FollowRedirects = false };
        var baseline = await client.SendAsync(req, clientCert, transport, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);

        if (baseline.Error is { } baseErr)
        {
            findings.Add(new AuditFinding(
                "CERTAPI-CONN-001",
                "Baseline request failed",
                AuditSeverity.High,
                $"{baseErr.Kind}: {baseErr.Message}",
                "Verify endpoint reachability, TLS trust, and client certificate before auditing.",
                safeUrl));
            return new SecurityAuditReport(safeUrl, DateTime.UtcNow, null, baseline.Connection?.TlsProtocol,
                baseline.Connection?.ServerCertificateNotAfter, findings);
        }

        // 1. HTTPS / Transport / Certificate expiry checks.
        if (!isHttps)
        {
            findings.Add(new AuditFinding(
                "CERTAPI-TLS-001",
                "Endpoint uses plaintext HTTP",
                AuditSeverity.High,
                $"Target '{safeUrl}' is served over unencrypted HTTP.",
                "Serve APIs exclusively over HTTPS (TLS 1.2+ / TLS 1.3) and redirect HTTP to HTTPS.",
                safeUrl));
        }
        else
        {
            if (baseline.Connection?.ServerCertificateNotAfter is { } notAfter)
            {
                double daysLeft = (notAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays;
                if (daysLeft <= 0)
                {
                    findings.Add(new AuditFinding(
                        "CERTAPI-TLS-002",
                        "Server certificate is expired",
                        AuditSeverity.Critical,
                        $"Server certificate expired on {notAfter:yyyy-MM-dd}.",
                        "Renew and deploy a valid server certificate immediately.",
                        safeUrl));
                }
                else if (daysLeft <= options.CertExpiryWarnDays)
                {
                    findings.Add(new AuditFinding(
                        "CERTAPI-TLS-003",
                        "Server certificate expiring soon",
                        AuditSeverity.Medium,
                        $"Server certificate expires in {daysLeft:F1} day(s) ({notAfter:yyyy-MM-dd}).",
                        "Rotate the server certificate ahead of expiry.",
                        safeUrl));
                }
            }

            if (!HasHeader(baseline.Headers, "Strict-Transport-Security"))
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-HDR-001",
                    "Missing Strict-Transport-Security (HSTS) header",
                    AuditSeverity.Medium,
                    "HTTPS response omits Strict-Transport-Security.",
                    "Return 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                    safeUrl));
            }

            if (!options.SafeMode && options.ProbeLegacyTls && uri is not null)
                await CheckLegacyTlsAsync(findings, uri, safeUrl, transport, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);

            if (!options.SafeMode && uri is not null && !ApiClient.ProxyWillBeUsed(url, transport) && options.ProbePostQuantum)
            {
                string cleanHost = uri.Host.Trim('[', ']');
                var tlsProbe = await TlsProbe.ProbeAsync(
                    cleanHost, uri.Port, StartTls.None, transport.Sni ?? cleanHost, clientCert, Array.Empty<string>(),
                    transport, TimeSpan.FromSeconds(10), ct, probePostQuantum: true).ConfigureAwait(false);
                if (tlsProbe.Fingerprint is { MiddleboxSuspected: true } fp)
                {
                    findings.Add(new AuditFinding(
                        "CERTAPI-TLS-006",
                        "Possible TLS-intercepting middlebox detected",
                        AuditSeverity.Medium,
                        $"Corroborated inspection indicators ({fp.MiddleboxConfidence} confidence; JA4S={fp.Ja4S ?? "n/a"}): {string.Join("; ", fp.MiddleboxReasons)}",
                        "Verify whether an enterprise TLS proxy is terminating TLS in front of this endpoint; mTLS requires TLS passthrough.",
                        safeUrl));
                }
                if (tlsProbe.PostQuantum is { Probed: true, Supported: false } pq)
                {
                    findings.Add(new AuditFinding(
                        "CERTAPI-TLS-005",
                        "Post-quantum key exchange (X25519MLKEM768) not negotiated",
                        AuditSeverity.Info,
                        pq.Detail ?? "Server did not select X25519MLKEM768 (0x11ec).",
                        "Enable TLS 1.3 X25519MLKEM768 hybrid post-quantum key exchange on your TLS terminator when supported.",
                        safeUrl));
                }
            }
        }

        // 2. Hardening response headers.
        if (!HasHeader(baseline.Headers, "X-Content-Type-Options"))
        {
            findings.Add(new AuditFinding(
                "CERTAPI-HDR-002",
                "Missing X-Content-Type-Options header",
                AuditSeverity.Low,
                "Response omits 'X-Content-Type-Options: nosniff'.",
                "Add 'X-Content-Type-Options: nosniff' to prevent MIME sniffing.",
                safeUrl));
        }

        // 3. mTLS bypass probe: if caller provided a client certificate and got 2xx, test without it.
        if (!options.SafeMode && clientCert is not null && baseline.IsSuccess)
        {
            var noCertResp = await client.SendAsync(req, clientCertificate: null, transport, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
            if (noCertResp.Error is null && noCertResp.IsSuccess)
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-MTLS-001",
                    "Endpoint succeeded without a client certificate",
                    AuditSeverity.Critical,
                    $"Request with no client certificate returned HTTP {noCertResp.StatusCode} (same 2xx tier as mTLS request).",
                    "Enforce mandatory client certificate authentication on the server/gateway TLS listener.",
                    safeUrl));
            }
        }

        // 4. TRACE method enabled check (skipped in safe mode: TRACE is not an RFC 9110 safe method).
        if (!options.SafeMode)
        {
            var traceResp = await client.SendAsync(
                new ApiRequest { Method = HttpMethod.Trace, Url = url, Timeout = req.Timeout },
                clientCert, transport with { FollowRedirects = false, Retries = 0 }, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
            if (traceResp.Error is null && traceResp.StatusCode == 200)
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-HTTP-001",
                    "HTTP TRACE method enabled",
                    AuditSeverity.Medium,
                    "Server answered HTTP 200 to TRACE, which can echo sensitive request headers.",
                    "Disable TRACE at the web server or reverse proxy (return 405 Method Not Allowed).",
                    safeUrl));
            }
        }

        // 5. CORS posture check when Origin is specified: also send an untrusted probe origin so a
        //    legitimate allowlisted --origin with credentials does not false-positive as reflection.
        if (!string.IsNullOrWhiteSpace(options.Origin))
        {
            var corsReq = req with
            {
                Headers = headers.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                    .Append(new KeyValuePair<string, string>("Origin", options.Origin)).ToList()
            };
            var corsResp = await client.SendAsync(corsReq, clientCert, transport with { FollowRedirects = false, Retries = 0 },
                trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
            if (corsResp.Error is null)
            {
                string? acao = HeaderValue(corsResp.Headers, "Access-Control-Allow-Origin");
                string? acac = HeaderValue(corsResp.Headers, "Access-Control-Allow-Credentials");
                if (acao == "*" && string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new AuditFinding(
                        "CERTAPI-CORS-001",
                        "Wildcard CORS combined with credentials",
                        AuditSeverity.High,
                        "Response sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                        "Replace wildcard '*' with an explicit allowlisted origin.",
                        safeUrl));
                }
                else if (!options.SafeMode && acao is not null && acao.Equals(options.Origin, StringComparison.OrdinalIgnoreCase) &&
                         string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase))
                {
                    // Confirm reflection by probing a distinct untrusted canary origin.
                    const string canaryOrigin = "https://untrusted-cors-probe.invalid";
                    var probeReq = req with
                    {
                        Headers = headers.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                            .Append(new KeyValuePair<string, string>("Origin", canaryOrigin)).ToList()
                    };
                    var probeResp = await client.SendAsync(probeReq, clientCert, transport with { FollowRedirects = false, Retries = 0 },
                        trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
                    string? probeAcao = probeResp.Error is null ? HeaderValue(probeResp.Headers, "Access-Control-Allow-Origin") : null;
                    string? probeAcac = probeResp.Error is null ? HeaderValue(probeResp.Headers, "Access-Control-Allow-Credentials") : null;
                    if (string.Equals(probeAcao, canaryOrigin, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(probeAcac, "true", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new AuditFinding(
                            "CERTAPI-CORS-002",
                            "CORS reflects arbitrary origins with credentials",
                            AuditSeverity.High,
                            $"Response reflected both '{options.Origin}' and untrusted '{canaryOrigin}' in Access-Control-Allow-Origin with credentials enabled.",
                            "Validate Origin against a strict server-side allowlist instead of reflecting arbitrary origins.",
                            safeUrl));
                    }
                }
            }
        }

        // 6. JWT static inspection + optional active bypass probes (alg=none / stripped signature).
        string? jwt = options.BearerToken ?? ExtractBearer(headers);
        if (!string.IsNullOrWhiteSpace(jwt) && jwt.Count(c => c == '.') == 2)
        {
            InspectJwt(jwt, safeUrl, findings);
            if (!options.SafeMode && options.ProbeJwtBypass && baseline.IsSuccess)
            {
                await ProbeJwtForgeriesAsync(client, req, safeUrl, jwt, clientCert, transport, trustServerCertificate, findings, ct).ConfigureAwait(false);
            }
        }

        // 7. BOLA / IDOR identity-swap diff.
        bool hasSwapToken = !string.IsNullOrWhiteSpace(options.SwapBearerToken) &&
            !string.Equals(options.SwapBearerToken.Trim(), jwt, StringComparison.Ordinal);
        bool hasSwapCert = options.SwapClientCert is not null &&
            !string.Equals(options.SwapClientCert.Thumbprint, clientCert?.Thumbprint, StringComparison.OrdinalIgnoreCase);
        if (!options.SafeMode && (hasSwapToken || hasSwapCert) && baseline.IsSuccess && baseline.Body.Length > 0)
        {
            // Preserve baseline Authorization header when doing a certificate-only swap!
            var swapHeaders = hasSwapToken
                ? headers.Where(h => !h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                    .Append(new KeyValuePair<string, string>("Authorization", "Bearer " + options.SwapBearerToken!.Trim())).ToList()
                : new List<KeyValuePair<string, string>>(headers);
            var swapReq = req with { Headers = swapHeaders };
            var swapCert = options.SwapClientCert ?? clientCert;
            var swapResp = await client.SendAsync(swapReq, swapCert, transport with { Retries = 0 }, trustServerCertificate, cancellationToken: ct).ConfigureAwait(false);
            if (swapResp.Error is null && swapResp.IsSuccess &&
                swapResp.StatusCode == baseline.StatusCode &&
                swapResp.Body.Length == baseline.Body.Length &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(baseline.Body), SHA256.HashData(swapResp.Body)))
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-AUTHZ-001",
                    "Potential BOLA / IDOR — swapped identity received identical 2xx payload",
                    AuditSeverity.High,
                    $"Identity B received the exact same HTTP {swapResp.StatusCode} ({swapResp.Body.Length} bytes) response as identity A.",
                    "Verify object-level authorization checks enforce ownership for this resource.",
                    safeUrl));
            }
        }

        return new SecurityAuditReport(
            safeUrl,
            DateTime.UtcNow,
            baseline.StatusCode,
            baseline.Connection?.TlsProtocol,
            baseline.Connection?.ServerCertificateNotAfter,
            findings)
        {
            RedirectsTo = baseline.StatusCode is >= 300 and < 400 && uri is not null &&
                          HeaderValue(baseline.Headers, "Location") is { } location && Uri.TryCreate(uri, location, out var target)
                ? RedactUrl(target.AbsoluteUri) : null
        };
    }

    private static void InspectJwt(string jwt, string url, List<AuditFinding> findings)
    {
        try
        {
            string[] parts = jwt.Split('.');
            string hdrJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
            string payJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
            using var hdrDoc = JsonDocument.Parse(hdrJson);
            using var payDoc = JsonDocument.Parse(payJson);

            if (hdrDoc.RootElement.TryGetProperty("alg", out var algEl))
            {
                string alg = algEl.GetString() ?? "";
                if (alg.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new AuditFinding(
                        "CERTAPI-JWT-001",
                        "JWT uses alg=none",
                        AuditSeverity.Critical,
                        "Supplied bearer token declares unsigned alg=none.",
                        "Require asymmetric (RS256/ES256/PS256) or vetted HMAC signatures and reject alg=none.",
                        url));
                }
            }
            if (!payDoc.RootElement.TryGetProperty("exp", out var expEl) || expEl.ValueKind != JsonValueKind.Number)
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-JWT-002",
                    "JWT missing exp claim",
                    AuditSeverity.Medium,
                    "Bearer token carries no expiration ('exp') claim.",
                    "Issue short-lived tokens with mandatory 'exp' claims.",
                    url));
            }
            else if (expEl.TryGetDouble(out double expSeconds) && double.IsFinite(expSeconds) &&
                     expSeconds >= -62135596800d && expSeconds <= 253402300799d &&
                     DateTimeOffset.FromUnixTimeSeconds((long)Math.Floor(expSeconds)) < DateTimeOffset.UtcNow)
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-JWT-003",
                    "JWT is expired",
                    AuditSeverity.Low,
                    "Supplied bearer token 'exp' timestamp is in the past.",
                    "Ensure the API rejects expired tokens and rotate credentials.",
                    url));
            }
        }
        catch { /* opaque or non-JSON token */ }
    }

    private static async Task ProbeJwtForgeriesAsync(
        ApiClient client, ApiRequest req, string safeUrl, string jwt, X509Certificate2? cert,
        TransportOptions transport, Func<X509Certificate2?, bool>? trust,
        List<AuditFinding> findings, CancellationToken ct)
    {
        string[] parts = jwt.Split('.');
        string algNoneHdr = Base64UrlEncode("{\"alg\":\"none\",\"typ\":\"JWT\"}"u8);
        string[] probes =
        {
            $"{algNoneHdr}.{parts[1]}.",
            $"{parts[0]}.{parts[1]}."
        };
        foreach (string forged in probes)
        {
            var probeHeaders = req.Headers.Where(h => !h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                .Append(new KeyValuePair<string, string>("Authorization", "Bearer " + forged)).ToList();
            var resp = await client.SendAsync(req with { Headers = probeHeaders }, cert,
                transport with { Retries = 0, FollowRedirects = false }, trust, cancellationToken: ct).ConfigureAwait(false);
            if (resp.Error is null && resp.IsSuccess)
            {
                findings.Add(new AuditFinding(
                    "CERTAPI-JWT-004",
                    "API accepted unsigned / stripped-signature JWT",
                    AuditSeverity.Critical,
                    $"Endpoint returned HTTP {resp.StatusCode} when presented with an unsigned JWT forgery.",
                    "Validate JWT cryptographic signatures strictly and disallow 'alg=none' and empty signatures.",
                    safeUrl));
                break;
            }
        }
    }

    private static string RedactUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return url;
        var b = new UriBuilder(uri) { UserName = "", Password = "", Query = "", Fragment = "" };
        return b.Uri.AbsoluteUri;
    }

#pragma warning disable SYSLIB0039 // Deliberate security probe for obsolete TLS 1.0/1.1 acceptance
    /// <summary>Adds what there is to say about TLS 1.0 and 1.1: that the server takes them, that this could
    /// not be found out, or nothing when it refuses them.</summary>
    internal static async Task CheckLegacyTlsAsync(
        List<AuditFinding> findings, Uri uri, string safeUrl, TransportOptions transport, TimeSpan timeout, CancellationToken ct)
    {
        void NotChecked(string why) => findings.Add(new(
            "CERTAPI-TLS-007",
            "Legacy TLS 1.0/1.1 not checked",
            AuditSeverity.Info,
            $"Whether {uri.Authority} accepts TLS 1.0 or TLS 1.1 is not known: {why}",
            "Run the audit on a computer that reaches the server directly and still offers TLS 1.0 and 1.1.",
            safeUrl));

        if (ApiClient.ProxyWillBeUsed(uri.AbsoluteUri, transport))
        {
            NotChecked("the check needs a direct connection, and this address is reached through a proxy.");
            return;
        }

        string host = uri.IdnHost.Trim('[', ']');
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        TlsWireFingerprint.CapturingStream? wire = null;
        try
        {
            wire = new(await ConnectionDialer.DialAsync(
                transport with { Proxy = ProxyMode.None }, new DnsEndPoint(host, uri.Port), limit.Token).ConfigureAwait(false));
            await using var ssl = new SslStream(wire, false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = transport.Sni ?? host,
                EnabledSslProtocols = SslProtocols.Tls | SslProtocols.Tls11,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, limit.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            ct.ThrowIfCancellationRequested();
            if (wire is null)
            {
                NotChecked(limit.IsCancellationRequested ? "no connection in time." : $"no connection: {ex.Message}");
                return;
            }
            // An answer without a version of its own, or a closed connection, is a refusal.
            bool late = limit.IsCancellationRequested && wire.InboundBytes.Length == 0;
            if (late || !AskedForTls(wire.OutboundBytes))
            {
                NotChecked(late ? "the server did not answer in time." : "this computer has both switched off.");
                return;
            }
        }
        // The version is the one the server chose, whether or not the handshake then went through: a
        // server that wants a client certificate ends it here.
        if (!TlsWireFingerprint.TryExtractHandshakeMessage(wire.InboundBytes, 0x02, out var hello) || hello is not [0x03, 0x01 or 0x02, ..])
            return;
        findings.Add(new AuditFinding(
            "CERTAPI-TLS-004",
            "Legacy TLS 1.0/1.1 accepted",
            AuditSeverity.High,
            $"Server at {uri.Authority} agreed to TLS 1.{hello[1] - 1}.",
            "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2+ (prefer TLS 1.3).",
            safeUrl));
    }
#pragma warning restore SYSLIB0039

    /// <summary>Whether a ClientHello went out. Where the old versions are switched off, Windows sends
    /// nothing, and OpenSSL sends the server an alert.</summary>
    internal static bool AskedForTls(byte[] sent) => TlsWireFingerprint.TryExtractHandshakeMessage(sent, 0x01, out _);

    private static bool HasHeader(IReadOnlyList<KeyValuePair<string, string>> headers, string name) =>
        headers.Any(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase));

    private static string? HeaderValue(IReadOnlyList<KeyValuePair<string, string>> headers, string name) =>
        headers.FirstOrDefault(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    private static string? ExtractBearer(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        string? auth = HeaderValue(headers, "Authorization");
        if (auth is not null && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return auth[7..].Trim();
        return null;
    }

    private static byte[] Base64UrlDecode(string s)
    {
        string padded = s.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        return Convert.FromBase64String(padded);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
