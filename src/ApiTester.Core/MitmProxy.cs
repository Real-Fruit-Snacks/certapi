using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace ApiTester.Core;

public sealed record MitmOptions(
    int Port = 0,
    string? CaDirectory = null,
    X509Certificate2? ClientCertificate = null,
    IReadOnlyList<X509Certificate2>? CandidateClientCertificates = null,
    bool AutoMatchCaHints = true,
    bool IgnoreUpstreamCertificateErrors = false,
    IReadOnlyList<string>? InterceptHostPatterns = null,
    bool IncludeSecrets = false,
    int MaxBodyCaptureBytes = 1024 * 1024,
    int MaxConcurrentConnections = 128,
    TimeSpan? IdleReadTimeout = null);

public sealed record MitmExchange(
    DateTime TimestampUtc,
    string Method,
    string Url,
    int StatusCode,
    double DurationMs,
    int RequestBytes,
    int ResponseBytes,
    string? ContentType,
    string? ClientCertThumbprint,
    string? MatchedCaHint,
    IReadOnlyList<KeyValuePair<string, string>> RequestHeaders,
    IReadOnlyList<KeyValuePair<string, string>> ResponseHeaders,
    string? ResponseBodyPreview,
    string? DecodedRequestProtobuf = null,
    string? DecodedResponseProtobuf = null);

/// <summary>Transparent explicit HTTP/HTTPS CONNECT mTLS interceptor with dynamic per-host leaf
/// certificate minting (full intermediate chain sent in <c>--ca-dir</c> mode), live TLS
/// <c>CertificateRequest</c> CA-hint client-cert matching, wildcard host passthrough tunneling,
/// strict HTTP/1.1 framing (1xx/Expect/411/chunked bounds), secret-redacted capture, and HAR 1.2 /
/// OpenAPI 3.1 / AppState collection export.</summary>
public sealed class MitmProxy : IAsyncDisposable
{
    private const int MaxLeafCacheSize = 256;
    private const int MaxCapturedExchanges = 10_000;
    private const int MaxHeaderBytes = 64 * 1024;
    private const int MaxRelayBodyBytes = 32 * 1024 * 1024;
    private static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromSeconds(30);

    private readonly MitmOptions _options;
    private readonly Action<MitmExchange>? _onExchange;
    private readonly TcpListener _listener;
    private readonly SemaphoreSlim _connSlots;
    private readonly ConcurrentDictionary<long, Task> _inFlight = new();
    private readonly ConcurrentDictionary<string, X509Certificate2> _leafCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<MitmExchange> _exchanges = new();
    private readonly object _caLock = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly TimeSpan _idleTimeout;

    private X509Certificate2? _caCert;       // Signing CA (intermediate.pfx or ephemeral CA)
    private X509Certificate2? _rootCert;     // Trust anchor (root.pem or ephemeral CA)
    private X509Certificate2? _chainExtra;   // Public-only copy of intermediate CA for SslStreamCertificateContext
    private bool _ownsCaCert;
    private bool _ownsRootCert;
    private Task? _acceptLoop;
    private long _nextConnId;
    private long _interceptedCount;
    private long _tunneledCount;
    private int _disposed;

    public int Port { get; private set; }
    public string ProxyUrl => $"http://127.0.0.1:{Port}";
    public X509Certificate2 CaCertificate => _caCert ?? throw new InvalidOperationException("MITM proxy not started.");
    public X509Certificate2 RootCertificate => _rootCert ?? _caCert ?? throw new InvalidOperationException("MITM proxy not started.");
    public long InterceptedCount => Interlocked.Read(ref _interceptedCount);
    public long TunneledCount => Interlocked.Read(ref _tunneledCount);

    public MitmProxy(MitmOptions? options = null, Action<MitmExchange>? onExchange = null)
    {
        _options = options ?? new MitmOptions();
        _onExchange = onExchange;
        _idleTimeout = _options.IdleReadTimeout is { Ticks: > 0 } t ? t : DefaultIdleTimeout;
        int cap = Math.Max(1, _options.MaxConcurrentConnections);
        _connSlots = new SemaphoreSlim(cap, cap);
        _listener = new TcpListener(IPAddress.Loopback, _options.Port);
    }

    public void Start()
    {
        InitializeCa();
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    public IReadOnlyList<MitmExchange> GetCapturedExchanges() => _exchanges.ToArray();

    /// <summary>Exports captured exchanges in spec-compliant HAR 1.2 JSON (100% Native AOT safe).</summary>
    public string ExportHarJson()
    {
        var items = GetCapturedExchanges();
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteStartObject("log");
            w.WriteString("version", "1.2");
            w.WriteStartObject("creator");
            w.WriteString("name", "certapi mitm");
            w.WriteString("version", "1.0");
            w.WriteEndObject();
            w.WriteStartArray("entries");
            foreach (var ex in items)
            {
                w.WriteStartObject();
                w.WriteString("startedDateTime", ex.TimestampUtc.ToString("O"));
                w.WriteNumber("time", Math.Round(ex.DurationMs, 2));

                // request
                w.WriteStartObject("request");
                w.WriteString("method", ex.Method);
                w.WriteString("url", ex.Url);
                w.WriteString("httpVersion", "HTTP/1.1");
                w.WriteStartArray("cookies");
                w.WriteEndArray();
                w.WriteStartArray("headers");
                foreach (var h in ex.RequestHeaders)
                {
                    w.WriteStartObject();
                    w.WriteString("name", h.Key);
                    w.WriteString("value", h.Value);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("queryString");
                WriteQueryParams(w, ex.Url);
                w.WriteEndArray();
                w.WriteNumber("headersSize", -1);
                w.WriteNumber("bodySize", ex.RequestBytes);
                w.WriteEndObject();

                // response
                string redirectUrl = ex.ResponseHeaders
                    .FirstOrDefault(h => h.Key.Equals("Location", StringComparison.OrdinalIgnoreCase)).Value ?? "";
                if (!_options.IncludeSecrets && !string.IsNullOrEmpty(redirectUrl))
                    redirectUrl = MarkdownSecrets.RedactUrl(redirectUrl, includeSecrets: false);

                w.WriteStartObject("response");
                w.WriteNumber("status", ex.StatusCode);
                w.WriteString("statusText", "");
                w.WriteString("httpVersion", "HTTP/1.1");
                w.WriteStartArray("cookies");
                w.WriteEndArray();
                w.WriteStartArray("headers");
                foreach (var h in ex.ResponseHeaders)
                {
                    w.WriteStartObject();
                    w.WriteString("name", h.Key);
                    w.WriteString("value", h.Value);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartObject("content");
                w.WriteNumber("size", ex.ResponseBytes);
                w.WriteString("mimeType", ex.ContentType ?? "application/octet-stream");
                if (ex.ResponseBodyPreview is not null)
                    w.WriteString("text", ex.ResponseBodyPreview);
                w.WriteEndObject();
                w.WriteString("redirectURL", redirectUrl);
                w.WriteNumber("headersSize", -1);
                w.WriteNumber("bodySize", ex.ResponseBytes);
                w.WriteEndObject();

                w.WriteStartObject("cache");
                w.WriteEndObject();

                w.WriteStartObject("timings");
                w.WriteNumber("send", 0);
                w.WriteNumber("wait", Math.Round(ex.DurationMs, 2));
                w.WriteNumber("receive", 0);
                w.WriteEndObject();

                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteQueryParams(Utf8JsonWriter w, string url)
    {
        int q = url.IndexOf('?');
        if (q < 0 || q == url.Length - 1) return;
        string qs = url[(q + 1)..];
        int hash = qs.IndexOf('#');
        if (hash >= 0) qs = qs[..hash];
        foreach (string pair in qs.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string name = eq >= 0 ? pair[..eq] : pair;
            string val = eq >= 0 ? pair[(eq + 1)..] : "";
            w.WriteStartObject();
            w.WriteString("name", name);
            w.WriteString("value", val);
            w.WriteEndObject();
        }
    }

    /// <summary>Builds an inferred OpenAPI 3.1.0 JSON specification from captured exchanges.</summary>
    public string ExportOpenApiJson(string title = "Captured MITM API")
    {
        var items = GetCapturedExchanges();
        string origin = items.FirstOrDefault() is { } first && Uri.TryCreate(first.Url, UriKind.Absolute, out var u)
            ? u.GetLeftPart(UriPartial.Authority)
            : "https://localhost";
        var eps = BuildDiscoveredEndpoints(items);
        return PortalMapper.BuildOpenApi31Json(title, origin, eps);
    }

    /// <summary>Builds an <see cref="AppState"/>-compatible <c>certapi</c> workspace collection JSON
    /// from captured exchanges.</summary>
    public string ExportCollectionJson(string name = "Captured MITM Traffic")
    {
        var items = GetCapturedExchanges();
        string origin = items.FirstOrDefault() is { } first && Uri.TryCreate(first.Url, UriKind.Absolute, out var u)
            ? u.GetLeftPart(UriPartial.Authority)
            : "https://localhost";
        var eps = BuildDiscoveredEndpoints(items);
        return PortalMapper.BuildCollectionJson(name, origin, eps);
    }

    private static List<DiscoveredEndpoint> BuildDiscoveredEndpoints(IReadOnlyList<MitmExchange> items)
    {
        var map = new Dictionary<string, DiscoveredEndpoint>(StringComparer.OrdinalIgnoreCase);
        foreach (var ex in items)
        {
            string path = Uri.TryCreate(ex.Url, UriKind.Absolute, out var u) ? u.AbsolutePath : "/";
            PortalMapper.RecordEndpoint(map, ex.Method, path, "http", "mitm",
                ex.StatusCode, ex.ContentType, ex.ResponseBodyPreview, ex.ResponseHeaders);
        }
        return map.Values.ToList();
    }

    /// <summary>Selects a client certificate matching the server's TLS <c>CertificateRequest</c>
    /// acceptable issuer DNs using exact canonicalized <see cref="X500DistinguishedName"/> equality
    /// (falls back to explicit pinned certificate when set).</summary>
    public static X509Certificate2? MatchClientCertificateByCaHints(
        X509Certificate2? pinnedCert,
        IReadOnlyList<X509Certificate2>? candidates,
        string[]? acceptableIssuers,
        bool autoMatch,
        out string? matchedHint)
    {
        matchedHint = null;
        if (pinnedCert is not null) return pinnedCert;
        if (!autoMatch || candidates is null || candidates.Count == 0) return null;

        var now = DateTime.UtcNow;
        var validCandidates = candidates
            .Where(c => c.HasPrivateKey && c.NotBefore.ToUniversalTime() <= now && c.NotAfter.ToUniversalTime() >= now)
            .ToList();
        if (validCandidates.Count == 0) return null;

        if (acceptableIssuers is { Length: > 0 })
        {
            foreach (string hint in acceptableIssuers)
            {
                if (string.IsNullOrWhiteSpace(hint)) continue;
                string canonicalHint = CanonicalizeDn(hint);
                if (canonicalHint.Length == 0) continue;
                foreach (var c in validCandidates)
                {
                    if (CanonicalizeDn(c.IssuerName.Name).Equals(canonicalHint, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedHint = hint;
                        return c;
                    }
                }
            }
        }
        return null;
    }

    internal static bool MatchesHostPatterns(string host, IReadOnlyList<string>? patterns)
    {
        if (patterns is null || patterns.Count == 0) return true;
        foreach (string raw in patterns)
        {
            string p = raw.Trim();
            if (p == "*") return true;
            if (p.StartsWith("*.", StringComparison.Ordinal))
            {
                string suffix = p[1..];
                if (host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && host.Length > suffix.Length)
                    return true;
            }
            else if (host.Equals(p, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private void InitializeCa()
    {
        if (!string.IsNullOrWhiteSpace(_options.CaDirectory))
        {
            string intPfx = Path.Combine(_options.CaDirectory, "intermediate.pfx");
            string rootPem = Path.Combine(_options.CaDirectory, "root.pem");
            if (!File.Exists(intPfx))
                LocalPki.Init(_options.CaDirectory, "certapi MITM Root CA", "certapi MITM Issuing CA");
            _caCert = X509CertificateLoader.LoadPkcs12FromFile(intPfx, null, X509KeyStorageFlags.Exportable);
            _ownsCaCert = true;
            _chainExtra = X509CertificateLoader.LoadCertificate(_caCert.RawData);
            if (File.Exists(rootPem))
            {
                _rootCert = X509CertificateLoader.LoadCertificateFromFile(rootPem);
                _ownsRootCert = true;
            }
            else
            {
                _rootCert = _caCert;
                _ownsRootCert = false;
            }
        }
        else
        {
            _caCert = SelfSignedCertificateFactory.CreateCertificateAuthority("certapi MITM Ephemeral CA");
            _rootCert = _caCert;
            _ownsCaCert = true;
            _ownsRootCert = false;
        }
    }

    private (X509Certificate2 Cert, bool Owned) GetOrMintLeafCert(string host)
    {
        string key = host.Trim().ToLowerInvariant();
        if (_leafCache.TryGetValue(key, out var cached)) return (cached, false);

        lock (_caLock)
        {
            if (_leafCache.TryGetValue(key, out cached)) return (cached, false);

            using var rsa = RSA.Create(2048);
            var dn = new X500DistinguishedNameBuilder();
            dn.AddCommonName(host);
            var req = new CertificateRequest(dn.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_caCert!, true, false));

            var san = new SubjectAlternativeNameBuilder();
            if (IPAddress.TryParse(host, out var ip)) san.AddIpAddress(ip);
            else san.AddDnsName(host);
            req.CertificateExtensions.Add(san.Build());

            byte[] serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7F;
            serial[0] |= 0x01;
            var now = DateTimeOffset.UtcNow;
            using var signed = req.Create(_caCert!, now.AddMinutes(-5), now.AddDays(30), serial);
            using var withKey = signed.CopyWithPrivateKey(rsa);
            var pfxBacked = X509CertificateLoader.LoadPkcs12(
                withKey.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.Exportable);

            if (Volatile.Read(ref _disposed) == 0 && _leafCache.Count < MaxLeafCacheSize)
            {
                _leafCache[key] = pfxBacked;
                return (pfxBacked, false);
            }
            return (pfxBacked, true);
        }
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
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var task = Task.Run(async () =>
            {
                await gate.Task.ConfigureAwait(false);
                await HandleClientWrapperAsync(id, tcp, ct).ConfigureAwait(false);
            }, CancellationToken.None);
            _inFlight[id] = task;
            gate.TrySetResult();
        }
    }

    private async Task HandleClientWrapperAsync(long id, TcpClient tcp, CancellationToken ct)
    {
        bool acquired = false;
        try
        {
            using (tcp)
            {
                await _connSlots.WaitAsync(ct).ConfigureAwait(false);
                acquired = true;
                using var net = tcp.GetStream();
                await HandleClientAsync(net, ct).ConfigureAwait(false);
            }
        }
        catch { /* closed/cancelled client */ }
        finally
        {
            if (acquired)
            {
                try { _connSlots.Release(); } catch (ObjectDisposedException) { }
            }
            _inFlight.TryRemove(id, out _);
        }
    }

    private async Task HandleClientAsync(NetworkStream clientNet, CancellationToken ct)
    {
        var reqHead = await ReadHttpHeaderBlockAsync(clientNet, ct).ConfigureAwait(false);
        if (reqHead is null) return;
        if (!reqHead.Value.Valid)
        {
            await WriteSimpleAsync(clientNet, 400, "Bad Request", "Malformed HTTP header block.", ct).ConfigureAwait(false);
            return;
        }

        var (firstLine, headers, extraBody, _) = reqHead.Value;
        string[] parts = firstLine.Split(' ', 3);
        if (parts.Length < 2)
        {
            await WriteSimpleAsync(clientNet, 400, "Bad Request", "Malformed proxy request.", ct).ConfigureAwait(false);
            return;
        }

        string method = parts[0].ToUpperInvariant();
        string target = parts[1];

        if (method == "CONNECT")
        {
            await HandleConnectAsync(clientNet, target, ct).ConfigureAwait(false);
            return;
        }

        // Plain HTTP proxy request: GET http://host[:port]/path HTTP/1.1
        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
        {
            await WriteSimpleAsync(clientNet, 400, "Bad Request", "Expected absolute http:// URL or CONNECT.", ct).ConfigureAwait(false);
            return;
        }

        string upHost = uri.IdnHost.Trim('[', ']');
        if (IsSelfProxyTarget(upHost, uri.Port))
        {
            await WriteSimpleAsync(clientNet, 403, "Forbidden", "Proxy loop to self rejected.", ct).ConfigureAwait(false);
            return;
        }

        using var upTcp = new TcpClient { NoDelay = true };
        try
        {
            await upTcp.ConnectAsync(upHost, uri.Port, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteSimpleAsync(clientNet, 502, "Bad Gateway", ex.Message, ct).ConfigureAwait(false);
            return;
        }
        using var upNet = upTcp.GetStream();

        bool shouldCapture = MatchesHostPatterns(upHost, _options.InterceptHostPatterns);
        if (!shouldCapture) Interlocked.Increment(ref _tunneledCount);

        await RelaySingleHttpExchangeAsync(
            clientNet, upNet, "http", FormatAuthority(upHost, uri.Port, 80),
            method, uri.PathAndQuery, headers, extraBody,
            usedCertThumb: null, matchedCaHint: null, capture: shouldCapture, ct).ConfigureAwait(false);
    }

    private async Task HandleConnectAsync(NetworkStream clientNet, string authority, CancellationToken ct)
    {
        if (!TryParseHostPort(authority, out string host, out int port))
        {
            await WriteSimpleAsync(clientNet, 400, "Bad Request", "Invalid CONNECT host:port.", ct).ConfigureAwait(false);
            return;
        }

        if (IsSelfProxyTarget(host, port))
        {
            await WriteSimpleAsync(clientNet, 403, "Forbidden", "Proxy loop to self rejected.", ct).ConfigureAwait(false);
            return;
        }

        using var upTcp = new TcpClient { NoDelay = true };
        try
        {
            await upTcp.ConnectAsync(host, port, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteSimpleAsync(clientNet, 502, "Bad Gateway", ex.Message, ct).ConfigureAwait(false);
            return;
        }

        await clientNet.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
        await clientNet.FlushAsync(ct).ConfigureAwait(false);

        using var upNet = upTcp.GetStream();

        // Passthrough mode for non-matching hosts (never MITM-decrypt outside --host filter).
        if (!MatchesHostPatterns(host, _options.InterceptHostPatterns))
        {
            Interlocked.Increment(ref _tunneledCount);
            using var tunnelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var t1 = clientNet.CopyToAsync(upNet, tunnelCts.Token);
            var t2 = upNet.CopyToAsync(clientNet, tunnelCts.Token);
            await Task.WhenAny(t1, t2).ConfigureAwait(false);
            tunnelCts.Cancel();
            try { await Task.WhenAll(t1, t2).WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
            return;
        }

        var (leafCert, ownsLeaf) = GetOrMintLeafCert(host);
        try
        {
            using var clientSsl = new SslStream(clientNet, leaveInnerStreamOpen: true);
            var serverAuthOpts = new SslServerAuthenticationOptions
            {
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            };
            if (_chainExtra is not null)
            {
                // Include intermediate CA in TLS handshake so clients trusting root.pem validate cleanly!
                serverAuthOpts.ServerCertificateContext = SslStreamCertificateContext.Create(
                    leafCert,
                    new X509Certificate2Collection(_chainExtra),
                    offline: true);
            }
            else
            {
                serverAuthOpts.ServerCertificate = leafCert;
            }
            await clientSsl.AuthenticateAsServerAsync(serverAuthOpts, ct).ConfigureAwait(false);

            string? matchedCaHint = null;
            string? selectedThumb = null;
            using var upSsl = new SslStream(
                upNet,
                leaveInnerStreamOpen: true,
                (_, _, _, errors) => _options.IgnoreUpstreamCertificateErrors || errors == SslPolicyErrors.None);

            var upAuthOpts = new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                LocalCertificateSelectionCallback = (_, _, _, _, acceptableIssuers) =>
                {
                    var picked = MatchClientCertificateByCaHints(
                        _options.ClientCertificate,
                        _options.CandidateClientCertificates,
                        acceptableIssuers,
                        _options.AutoMatchCaHints,
                        out string? hint);
                    if (picked is not null)
                    {
                        selectedThumb = picked.Thumbprint;
                        matchedCaHint = hint;
                    }
                    return picked!;
                }
            };
            if (_options.ClientCertificate is not null)
                upAuthOpts.ClientCertificates = new X509CertificateCollection { _options.ClientCertificate };

            await upSsl.AuthenticateAsClientAsync(upAuthOpts, ct).ConfigureAwait(false);

            while (!ct.IsCancellationRequested)
            {
                var innerHead = await ReadHttpHeaderBlockAsync(clientSsl, ct).ConfigureAwait(false);
                if (innerHead is null) break;
                if (!innerHead.Value.Valid)
                {
                    await WriteSimpleAsync(clientSsl, 400, "Bad Request", "Malformed HTTP header block.", ct).ConfigureAwait(false);
                    break;
                }
                var (reqLine, reqHeaders, extraBody, _) = innerHead.Value;
                string[] rParts = reqLine.Split(' ', 3);
                if (rParts.Length < 2) break;

                bool keepAlive = await RelaySingleHttpExchangeAsync(
                    clientSsl, upSsl, "https",
                    FormatAuthority(host, port, 443),
                    rParts[0].ToUpperInvariant(), rParts[1], reqHeaders, extraBody,
                    selectedThumb, matchedCaHint, capture: true, ct).ConfigureAwait(false);
                if (!keepAlive) break;
            }
        }
        finally
        {
            if (ownsLeaf) leafCert.Dispose();
        }
    }

    private async Task<bool> RelaySingleHttpExchangeAsync(
        Stream clientStream, Stream upstreamStream,
        string scheme, string authority, string method, string pathAndQuery,
        List<KeyValuePair<string, string>> reqHeaders, byte[] extraReqBytes,
        string? usedCertThumb, string? matchedCaHint, bool capture, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();

        // Validate Content-Length and Transfer-Encoding strictly (RFC 9112 §6.3 — no CL.TE smuggling).
        long? reqContentLen = null;
        bool reqChunked = false;
        bool reqHasOtherTe = false;
        bool expectsContinue = false;
        foreach (var h in reqHeaders)
        {
            if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                if (!long.TryParse(h.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long cl) || cl < 0)
                {
                    await WriteSimpleAsync(clientStream, 400, "Bad Request", "Invalid Content-Length.", ct).ConfigureAwait(false);
                    return false;
                }
                if (reqContentLen is { } prev && prev != cl)
                {
                    await WriteSimpleAsync(clientStream, 400, "Bad Request", "Conflicting Content-Length headers.", ct).ConfigureAwait(false);
                    return false;
                }
                reqContentLen = cl;
            }
            else if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
            {
                if (h.Value.Equals("chunked", StringComparison.OrdinalIgnoreCase)) reqChunked = true;
                else reqHasOtherTe = true;
            }
            else if (h.Key.Equals("Expect", StringComparison.OrdinalIgnoreCase) &&
                     h.Value.Contains("100-continue", StringComparison.OrdinalIgnoreCase))
            {
                expectsContinue = true;
            }
        }

        if (reqHasOtherTe)
        {
            await WriteSimpleAsync(clientStream, 501, "Not Implemented", "Unsupported Transfer-Encoding.", ct).ConfigureAwait(false);
            return false;
        }
        if (reqChunked && reqContentLen is not null)
        {
            await WriteSimpleAsync(clientStream, 400, "Bad Request", "Conflicting Transfer-Encoding and Content-Length.", ct).ConfigureAwait(false);
            return false;
        }

        if (reqContentLen > MaxRelayBodyBytes)
        {
            await WriteSimpleAsync(clientStream, 413, "Payload Too Large", "Request body exceeds proxy limit.", ct).ConfigureAwait(false);
            return false;
        }

        // Answer client Expect: 100-continue immediately before buffering the request body.
        if (expectsContinue)
        {
            await clientStream.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
            await clientStream.FlushAsync(ct).ConfigureAwait(false);
        }

        using var reqBodyMs = new MemoryStream();
        if (reqChunked)
        {
            var chunked = await ReadChunkedBodyAsync(clientStream, extraReqBytes, MaxRelayBodyBytes, ct).ConfigureAwait(false);
            if (chunked.TooLarge)
            {
                await WriteSimpleAsync(clientStream, 413, "Payload Too Large", "Chunked request body exceeds proxy limit.", ct).ConfigureAwait(false);
                return false;
            }
            if (!chunked.Success)
            {
                await WriteSimpleAsync(clientStream, 400, "Bad Request", "Malformed or truncated chunked request body.", ct).ConfigureAwait(false);
                return false;
            }
            reqBodyMs.Write(chunked.Data, 0, chunked.Data.Length);
        }
        else if (reqContentLen is > 0)
        {
            long expected = reqContentLen.Value;
            int take = (int)Math.Min(extraReqBytes.Length, expected);
            if (take > 0) reqBodyMs.Write(extraReqBytes, 0, take);
            byte[] buf = new byte[8192];
            while (reqBodyMs.Length < expected)
            {
                int toRead = (int)Math.Min(buf.Length, expected - reqBodyMs.Length);
                int n = await ReadWithTimeoutAsync(clientStream, buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n == 0) return false; // Premature EOF; never forward truncated request!
                reqBodyMs.Write(buf, 0, n);
            }
        }

        // Forward HTTP/1.1 request upstream with Connection: close and explicit Content-Length
        // (including Content-Length: 0 on POST/PUT/PATCH so Windows HTTP.sys never returns 411).
        var reqSb = new StringBuilder();
        reqSb.Append(method).Append(' ').Append(pathAndQuery).Append(" HTTP/1.1\r\n");
        bool hasHost = false;
        foreach (var h in reqHeaders)
        {
            if (h.Key.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Expect", StringComparison.OrdinalIgnoreCase))
                continue;
            if (h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            reqSb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        }
        if (!hasHost) reqSb.Append("Host: ").Append(authority).Append("\r\n");
        bool sendContentLength = reqBodyMs.Length > 0 || reqContentLen is not null || reqChunked ||
                                 method is "POST" or "PUT" or "PATCH";
        if (sendContentLength)
            reqSb.Append("Content-Length: ").Append(reqBodyMs.Length).Append("\r\n");
        reqSb.Append("Connection: close\r\n\r\n");

        await upstreamStream.WriteAsync(Encoding.ASCII.GetBytes(reqSb.ToString()), ct).ConfigureAwait(false);
        if (reqBodyMs.Length > 0)
            await upstreamStream.WriteAsync(reqBodyMs.GetBuffer().AsMemory(0, (int)reqBodyMs.Length), ct).ConfigureAwait(false);
        await upstreamStream.FlushAsync(ct).ConfigureAwait(false);

        // Read upstream HTTP/1.1 response, skipping up to 5 interim 1xx responses (except 101).
        string statusLine;
        List<KeyValuePair<string, string>> respHeaders;
        byte[] extraRespBytes;
        int statusCode;
        byte[]? carry = null;
        int interimCount = 0;
        while (true)
        {
            var respHead = await ReadHttpHeaderBlockAsync(upstreamStream, ct, carry).ConfigureAwait(false);
            if (respHead is null || !respHead.Value.Valid)
            {
                await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Invalid upstream response.", ct).ConfigureAwait(false);
                return false;
            }
            (statusLine, respHeaders, extraRespBytes, _) = respHead.Value;
            statusCode = 502;
            string[] sParts = statusLine.Split(' ', 3);
            if (sParts.Length >= 2) int.TryParse(sParts[1], out statusCode);
            if (statusCode is >= 100 and < 200 and not 101)
            {
                if (++interimCount > 5)
                {
                    await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Too many 1xx interim responses.", ct).ConfigureAwait(false);
                    return false;
                }
                carry = extraRespBytes;
                continue;
            }
            break;
        }

        long? respCl = null;
        bool respChunked = false;
        string? contentType = null;
        string? contentEncoding = null;
        foreach (var h in respHeaders)
        {
            if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                long.TryParse(h.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long rcl))
                respCl = rcl;
            else if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     h.Value.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                respChunked = true;
            else if (h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                contentType = h.Value;
            else if (h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase))
                contentEncoding = h.Value;
        }

        bool bodiless = method == "HEAD" || statusCode is (< 200) or 204 or 304;
        byte[] respBody;
        if (bodiless)
        {
            respBody = Array.Empty<byte>();
        }
        else if (respChunked)
        {
            var chunked = await ReadChunkedBodyAsync(upstreamStream, extraRespBytes, MaxRelayBodyBytes, ct).ConfigureAwait(false);
            if (chunked.TooLarge || !chunked.Success)
            {
                await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Upstream chunked response truncated or too large.", ct).ConfigureAwait(false);
                return false;
            }
            respBody = chunked.Data;
        }
        else if (respCl is { } knownLen)
        {
            if (knownLen > MaxRelayBodyBytes)
            {
                await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Upstream response exceeds proxy buffer limit.", ct).ConfigureAwait(false);
                return false;
            }
            using var ms = new MemoryStream((int)Math.Min(knownLen, 1024 * 1024));
            int take = (int)Math.Min(extraRespBytes.Length, knownLen);
            if (take > 0) ms.Write(extraRespBytes, 0, take);
            byte[] buf = new byte[8192];
            while (ms.Length < knownLen)
            {
                int toRead = (int)Math.Min(buf.Length, knownLen - ms.Length);
                int n = await ReadWithTimeoutAsync(upstreamStream, buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Upstream closed connection before Content-Length completed.", ct).ConfigureAwait(false);
                    return false;
                }
                ms.Write(buf, 0, n);
            }
            respBody = ms.ToArray();
        }
        else
        {
            using var ms = new MemoryStream();
            if (extraRespBytes.Length > 0)
            {
                if (extraRespBytes.Length > MaxRelayBodyBytes)
                {
                    await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Upstream response exceeds proxy buffer limit.", ct).ConfigureAwait(false);
                    return false;
                }
                ms.Write(extraRespBytes, 0, extraRespBytes.Length);
            }
            byte[] buf = new byte[8192];
            int n;
            while ((n = await ReadWithTimeoutAsync(upstreamStream, buf, ct).ConfigureAwait(false)) > 0)
            {
                if (ms.Length + n > MaxRelayBodyBytes)
                {
                    await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Upstream response exceeds proxy buffer limit.", ct).ConfigureAwait(false);
                    return false;
                }
                ms.Write(buf, 0, n);
            }
            respBody = ms.ToArray();
        }

        // Write clean response back to client (preserving RFC 9110 §8.6 204/304/HEAD rules).
        var outSb = new StringBuilder();
        outSb.Append(statusLine).Append("\r\n");
        foreach (var h in respHeaders)
        {
            if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                continue;
            outSb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        }
        if (method == "HEAD" && respCl is { } headCl)
            outSb.Append("Content-Length: ").Append(headCl).Append("\r\n");
        else if (!bodiless)
            outSb.Append("Content-Length: ").Append(respBody.Length).Append("\r\n");
        outSb.Append("Connection: close\r\n\r\n");

        await clientStream.WriteAsync(Encoding.ASCII.GetBytes(outSb.ToString()), ct).ConfigureAwait(false);
        if (!bodiless && respBody.Length > 0)
            await clientStream.WriteAsync(respBody, ct).ConfigureAwait(false);
        await clientStream.FlushAsync(ct).ConfigureAwait(false);

        sw.Stop();
        if (capture)
        {
            Interlocked.Increment(ref _interceptedCount);
            string fullUrl = $"{scheme}://{authority}{pathAndQuery}";
            string safeUrl = MarkdownSecrets.RedactUrl(fullUrl, _options.IncludeSecrets);
            string? bodyPreview = DecodePreview(respBody, contentType, contentEncoding, _options.MaxBodyCaptureBytes, _options.IncludeSecrets);
            string? decodedReqProto = null;
            string? decodedRespProto = null;
            if (_options.MaxBodyCaptureBytes > 0)
            {
                string? reqContentType = reqHeaders.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
                if (ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(reqContentType) &&
                    reqBodyMs.Length > 0 && reqBodyMs.Length <= _options.MaxBodyCaptureBytes)
                {
                    var reqSpan = reqBodyMs.GetBuffer().AsSpan(0, (int)reqBodyMs.Length);
                    if (ProtobufWireDecoder.TryDecodeHttpPayload(reqContentType, reqSpan, out var rProto, redactSecrets: !_options.IncludeSecrets))
                        decodedReqProto = MarkdownSecrets.RedactBody(rProto!, "application/json", _options.IncludeSecrets);
                }
                if (ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(contentType) &&
                    respBody.Length > 0 && respBody.Length <= _options.MaxBodyCaptureBytes)
                {
                    byte[]? decomp = TryDecompressForPreview(respBody, contentEncoding, _options.MaxBodyCaptureBytes);
                    if (decomp is not null &&
                        ProtobufWireDecoder.TryDecodeHttpPayload(contentType, decomp, out var pProto, redactSecrets: !_options.IncludeSecrets))
                    {
                        decodedRespProto = MarkdownSecrets.RedactBody(pProto!, "application/json", _options.IncludeSecrets);
                    }
                }
            }

            var exchange = new MitmExchange(
                DateTime.UtcNow,
                method,
                safeUrl,
                statusCode,
                sw.Elapsed.TotalMilliseconds,
                (int)reqBodyMs.Length,
                respBody.Length,
                contentType,
                usedCertThumb,
                matchedCaHint,
                RedactHeaders(reqHeaders, _options.IncludeSecrets),
                RedactHeaders(respHeaders, _options.IncludeSecrets),
                bodyPreview,
                decodedReqProto,
                decodedRespProto);

            while (_exchanges.Count >= MaxCapturedExchanges) _exchanges.TryDequeue(out _);
            _exchanges.Enqueue(exchange);
            _onExchange?.Invoke(exchange);
        }
        return false;
    }

    private static string? DecodePreview(byte[] body, string? contentType, string? contentEncoding, int maxCaptureBytes, bool includeSecrets)
    {
        if (body.Length == 0 || maxCaptureBytes <= 0 || !IsTextLike(contentType)) return null;
        byte[] plain = TryDecompressForPreview(body, contentEncoding, maxCaptureBytes);
        int cap = Math.Min(plain.Length, maxCaptureBytes);
        string text = Encoding.UTF8.GetString(plain, 0, cap);
        return MarkdownSecrets.RedactBody(text, contentType, includeSecrets);
    }

    private static byte[] TryDecompressForPreview(byte[] body, string? contentEncoding, int maxBytes)
    {
        if (string.IsNullOrWhiteSpace(contentEncoding)) return body;
        string enc = contentEncoding.Trim().ToLowerInvariant();
        if (enc is not ("gzip" or "deflate" or "br")) return body;
        try
        {
            using var src = new MemoryStream(body);
            using Stream decomp = enc switch
            {
                "gzip" => new GZipStream(src, CompressionMode.Decompress),
                // HTTP's deflate is zlib data; some servers send it without the zlib header.
                "deflate" when body.Length > 1 && (body[0] & 0x0F) == 8 && ((body[0] << 8) | body[1]) % 31 == 0 =>
                    new ZLibStream(src, CompressionMode.Decompress),
                "deflate" => new DeflateStream(src, CompressionMode.Decompress),
                _ => new BrotliStream(src, CompressionMode.Decompress)
            };
            using var dst = new MemoryStream();
            byte[] buf = new byte[4096];
            int n;
            while (dst.Length < maxBytes && (n = decomp.Read(buf, 0, (int)Math.Min(buf.Length, maxBytes - dst.Length))) > 0)
                dst.Write(buf, 0, n);
            return dst.ToArray();
        }
        catch { return body; }
    }

    private async Task<(string FirstLine, List<KeyValuePair<string, string>> Headers, byte[] Extra, bool Valid)?> ReadHttpHeaderBlockAsync(
        Stream stream, CancellationToken ct, byte[]? initial = null)
    {
        using var ms = new MemoryStream();
        if (initial is { Length: > 0 }) ms.Write(initial, 0, initial.Length);
        byte[] tmp = new byte[4096];
        int endIdx = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        while (endIdx < 0)
        {
            int n = await ReadWithTimeoutAsync(stream, tmp, ct).ConfigureAwait(false);
            if (n == 0) return ms.Length == 0 ? null : ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            ms.Write(tmp, 0, n);
            if (ms.Length > MaxHeaderBytes) return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            endIdx = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        }

        string headerText = Encoding.ASCII.GetString(ms.GetBuffer(), 0, endIdx);
        string[] lines = headerText.Split("\r\n");
        if (lines.Length == 0 || string.IsNullOrWhiteSpace(lines[0]) || HasBareCrOrLf(lines[0]))
            return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);

        var headers = new List<KeyValuePair<string, string>>();
        for (int i = 1; i < lines.Length; i++)
        {
            if (HasBareCrOrLf(lines[i]))
                return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            int colon = lines[i].IndexOf(':');
            if (colon <= 0)
                return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            string k = lines[i][..colon].Trim();
            string v = lines[i][(colon + 1)..].Trim();
            if (k.Length == 0 || k.IndexOfAny([' ', '\t', '\r', '\n', '\0']) >= 0 || v.IndexOf('\0') >= 0)
                return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            headers.Add(new(k, v));
        }

        int bodyStart = endIdx + 4;
        int extraLen = (int)ms.Length - bodyStart;
        byte[] extra = extraLen > 0 ? ms.GetBuffer().AsSpan(bodyStart, extraLen).ToArray() : Array.Empty<byte>();
        return (lines[0], headers, extra, true);
    }

    private async Task<(bool Success, bool TooLarge, byte[] Data)> ReadChunkedBodyAsync(
        Stream stream, byte[] initial, int maxBytes, CancellationToken ct)
    {
        using var raw = new MemoryStream();
        if (initial.Length > 0) raw.Write(initial, 0, initial.Length);
        using var decoded = new MemoryStream();
        int pos = 0;
        byte[] buf = new byte[8192];

        while (true)
        {
            int crlf;
            while ((crlf = FindCrlf(raw.GetBuffer().AsSpan(pos, (int)raw.Length - pos))) < 0)
            {
                if (raw.Length - pos > 4096) return (false, false, Array.Empty<byte>());
                int n = await ReadWithTimeoutAsync(stream, buf, ct).ConfigureAwait(false);
                if (n == 0) return (false, false, Array.Empty<byte>());
                raw.Write(buf, 0, n);
            }
            string sizeLine = Encoding.ASCII.GetString(raw.GetBuffer(), pos, crlf).Split(';')[0].Trim();
            pos += crlf + 2;
            if (!long.TryParse(sizeLine, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long chunkSize) || chunkSize < 0)
                return (false, false, Array.Empty<byte>());
            if (chunkSize == 0)
            {
                // Consume terminating CRLF (or trailers ending in CRLFCRLF).
                return (true, false, decoded.ToArray());
            }
            if (chunkSize > maxBytes || decoded.Length + chunkSize > maxBytes)
                return (false, true, Array.Empty<byte>());

            long remaining = chunkSize;
            int buffered = (int)raw.Length - pos;
            if (buffered > 0)
            {
                int take = (int)Math.Min(buffered, remaining);
                decoded.Write(raw.GetBuffer(), pos, take);
                pos += take;
                remaining -= take;
            }
            while (remaining > 0)
            {
                int toRead = (int)Math.Min(buf.Length, remaining);
                int n = await ReadWithTimeoutAsync(stream, buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n == 0) return (false, false, Array.Empty<byte>());
                decoded.Write(buf, 0, n);
                remaining -= n;
            }

            // Read mandatory trailing \r\n after chunk data.
            while ((int)raw.Length - pos < 2)
            {
                int n = await ReadWithTimeoutAsync(stream, buf, ct).ConfigureAwait(false);
                if (n == 0) return (false, false, Array.Empty<byte>());
                raw.Write(buf, 0, n);
            }
            if (raw.GetBuffer()[pos] != '\r' || raw.GetBuffer()[pos + 1] != '\n')
                return (false, false, Array.Empty<byte>());
            pos += 2;

            // Compact raw buffer periodically so memory never grows beyond one chunk window.
            if (pos > 65536)
            {
                int leftover = (int)raw.Length - pos;
                if (leftover > 0) Buffer.BlockCopy(raw.GetBuffer(), pos, raw.GetBuffer(), 0, leftover);
                raw.SetLength(leftover);
                pos = 0;
            }
        }
    }

    private async Task<int> ReadWithTimeoutAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        rCts.CancelAfter(_idleTimeout);
        return await s.ReadAsync(dst, rCts.Token).ConfigureAwait(false);
    }

    private static async Task WriteSimpleAsync(Stream s, int status, string reason, string body, CancellationToken ct)
    {
        byte[] b = Encoding.UTF8.GetBytes(body);
        byte[] h = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {b.Length}\r\nConnection: close\r\n\r\n");
        await s.WriteAsync(h, ct).ConfigureAwait(false);
        await s.WriteAsync(b, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }

    private bool IsSelfProxyTarget(string host, int port)
    {
        if (port != Port) return false;
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (IPAddress.TryParse(host, out var ip))
            return IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
        return false;
    }

    private static string FormatAuthority(string host, int port, int defaultPort)
    {
        string formattedHost = host.Contains(':') ? $"[{host}]" : host;
        return port == defaultPort ? formattedHost : $"{formattedHost}:{port}";
    }

    internal static bool TryParseHostPort(string authority, out string host, out int port)
    {
        host = "";
        port = 0;
        if (string.IsNullOrWhiteSpace(authority)) return false;
        string s = authority.Trim();
        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close <= 1 || close + 2 >= s.Length || s[close + 1] != ':') return false;
            string inner = s[1..close];
            if (!IPAddress.TryParse(inner, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
                return false;
            host = inner;
            return int.TryParse(s[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
                   port is >= 1 and <= 65535;
        }
        int colon = s.LastIndexOf(':');
        if (colon <= 0 || colon == s.Length - 1) return false;
        host = s[..colon];
        if (host.IndexOfAny([' ', '\t', '\r', '\n', '/', '@', ':']) >= 0) return false;
        return int.TryParse(s[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
               port is >= 1 and <= 65535;
    }

    private static IReadOnlyList<KeyValuePair<string, string>> RedactHeaders(
        IReadOnlyList<KeyValuePair<string, string>> headers, bool includeSecrets)
    {
        if (includeSecrets) return headers;
        var list = new List<KeyValuePair<string, string>>(headers.Count);
        foreach (var h in headers)
        {
            if (SecretHeaders.IsSecret(h.Key))
                list.Add(new(h.Key, "[REDACTED]"));
            else if (h.Key.Equals("Location", StringComparison.OrdinalIgnoreCase) ||
                     h.Key.Equals("Referer", StringComparison.OrdinalIgnoreCase))
                list.Add(new(h.Key, MarkdownSecrets.RedactUrl(h.Value, includeSecrets: false)));
            else
                list.Add(h);
        }
        return list;
    }

    private static bool IsTextLike(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType)) return false;
        return contentType.Contains("json", StringComparison.OrdinalIgnoreCase) ||
               contentType.Contains("text/", StringComparison.OrdinalIgnoreCase) ||
               contentType.Contains("xml", StringComparison.OrdinalIgnoreCase);
    }

    private static string CanonicalizeDn(string dn)
    {
        try
        {
            var parsed = new X500DistinguishedName(dn);
            return parsed.Decode(X500DistinguishedNameFlags.UseCommas | X500DistinguishedNameFlags.Reversed).Trim();
        }
        catch
        {
            return string.Join(",", dn.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
        }
    }

    private static bool HasBareCrOrLf(string line) => line.IndexOfAny(['\r', '\n', '\0']) >= 0;

    private static int FindHeaderEnd(ReadOnlySpan<byte> s)
    {
        for (int i = 0; i <= s.Length - 4; i++)
            if (s[i] == '\r' && s[i + 1] == '\n' && s[i + 2] == '\r' && s[i + 3] == '\n') return i;
        return -1;
    }

    private static int FindCrlf(ReadOnlySpan<byte> s)
    {
        for (int i = 0; i <= s.Length - 2; i++)
            if (s[i] == '\r' && s[i + 1] == '\n') return i;
        return -1;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        if (_acceptLoop is not null)
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        var remaining = _inFlight.Values.ToArray();
        bool allDone = true;
        if (remaining.Length > 0)
        {
            try { await Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); }
            catch { allDone = false; }
        }

        if (allDone)
        {
            foreach (var kv in _leafCache) kv.Value.Dispose();
            _leafCache.Clear();
            _chainExtra?.Dispose();
            if (_ownsRootCert) _rootCert?.Dispose();
            if (_ownsCaCert) _caCert?.Dispose();
            _connSlots.Dispose();
        }
        _cts.Dispose();
    }
}

/// <summary>Reversible per-user WinINET system proxy toggle for <c>certapi mitm --system-proxy</c>.
/// Captures the user's prior proxy registry values before enabling, rolls back partial writes on
/// failure, hooks <see cref="AppDomain.ProcessExit"/>, and restores atomically on <see cref="Dispose"/>.</summary>
public sealed class WinInetSystemProxy : IDisposable
{
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    [DllImport("wininet.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    private readonly int? _origEnable;
    private readonly string? _origServer;
    private readonly string? _origOverride;
    private int _active;
    private readonly EventHandler _exitHandler;

    private WinInetSystemProxy(int? origEnable, string? origServer, string? origOverride)
    {
        _origEnable = origEnable;
        _origServer = origServer;
        _origOverride = origOverride;
        _active = 1;
        _exitHandler = (_, _) => Dispose();
        AppDomain.CurrentDomain.ProcessExit += _exitHandler;
    }

    [SupportedOSPlatform("windows")]
    public static WinInetSystemProxy Enable(int proxyPort)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true)
            ?? throw new InvalidOperationException($"Cannot open HKCU\\{RegPath}.");
        int? origEnable = key.GetValue("ProxyEnable") is int i ? i : null;
        string? origServer = key.GetValue("ProxyServer") as string;
        string? origOverride = key.GetValue("ProxyOverride") as string;

        var instance = new WinInetSystemProxy(origEnable, origServer, origOverride);
        try
        {
            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            key.SetValue("ProxyServer", $"127.0.0.1:{proxyPort}", RegistryValueKind.String);
            key.SetValue("ProxyOverride", "<local>", RegistryValueKind.String);
            NotifyWinInet();
            return instance;
        }
        catch
        {
            instance.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _active, 0) == 0 || !OperatingSystem.IsWindows()) return;
        AppDomain.CurrentDomain.ProcessExit -= _exitHandler;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
            if (key is null) return;
            if (_origEnable is { } en) key.SetValue("ProxyEnable", en, RegistryValueKind.DWord);
            else key.DeleteValue("ProxyEnable", throwOnMissingValue: false);

            if (_origServer is not null) key.SetValue("ProxyServer", _origServer, RegistryValueKind.String);
            else key.DeleteValue("ProxyServer", throwOnMissingValue: false);

            if (_origOverride is not null) key.SetValue("ProxyOverride", _origOverride, RegistryValueKind.String);
            else key.DeleteValue("ProxyOverride", throwOnMissingValue: false);

            NotifyWinInet();
        }
        catch { /* best-effort restore on exit */ }
    }

    private static void NotifyWinInet()
    {
        try
        {
            InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }
        catch { }
    }
}
