using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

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
    long RequestBytes,
    long ResponseBytes,
    string? ContentType,
    string? ClientCertThumbprint,
    string? MatchedCaHint,
    IReadOnlyList<KeyValuePair<string, string>> RequestHeaders,
    IReadOnlyList<KeyValuePair<string, string>> ResponseHeaders,
    string? ResponseBodyPreview,
    string? DecodedRequestProtobuf = null,
    string? DecodedResponseProtobuf = null,
    string? BodyNote = null,
    HarPostData? RequestBody = null);

/// <summary>Transparent explicit HTTP/HTTPS CONNECT mTLS interceptor with dynamic per-host leaf
/// certificate minting (full intermediate chain sent in <c>--ca-dir</c> mode), live TLS
/// <c>CertificateRequest</c> CA-hint client-cert matching, wildcard host passthrough tunneling,
/// strict HTTP/1.1 framing (1xx/Expect/411/chunked bounds), secret-redacted capture, and HAR 1.2 /
/// OpenAPI 3.1 / AppState collection export.</summary>
public sealed class MitmProxy : IAsyncDisposable
{
    private const int MaxLeafCacheSize = 256;
    internal const int DefaultKeptExchanges = 10_000;
    private const int MaxHeaderBytes = 64 * 1024;
    /// <summary>The most of a body that is ever held. A longer one is passed on all the same.</summary>
    private const int MaxRelayBodyBytes = 32 * 1024 * 1024;
    private const int RelayBufferBytes = 32 * 1024;
    /// <summary>The first byte of a TLS connection: a record that carries a handshake message.</summary>
    private const byte TlsHandshakeRecord = 0x16;
    /// <summary>Room for a chunk's size line in front of its data.</summary>
    private const int ChunkHeadBytes = 10;
    private static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromSeconds(30);
    /// <summary>How long a tunnel stays open for the server's last words after the client has finished.</summary>
    private static readonly TimeSpan TunnelGrace = TimeSpan.FromSeconds(5);

    private readonly MitmOptions _options;
    private readonly Action<MitmExchange>? _onExchange;
    private readonly Action<string>? _onRefused;
    private readonly TcpListener _listener;
    private readonly SemaphoreSlim _connSlots;
    private readonly ConcurrentDictionary<long, Task> _inFlight = new();
    private readonly ConcurrentDictionary<string, X509Certificate2> _leafCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<MitmExchange> _exchanges = new();
    /// <summary>Describes each exchange whose response is still arriving; also the lock for moving
    /// one from here to <see cref="_exchanges"/>.</summary>
    private readonly List<Func<string?, MitmExchange>> _open = new();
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

    /// <summary>How many exchanges the recording holds before the oldest make room for new ones.</summary>
    internal int MaxKeptExchanges { get; init; } = DefaultKeptExchanges;
    private long _leftOut;
    /// <summary>How many of the oldest exchanges have made room, and so are in no export.</summary>
    internal long LeftOutCount
    {
        get { lock (_open) return _leftOut + Math.Max(0, _exchanges.Count + _open.Count - MaxKeptExchanges); }
    }

    /// <param name="onRefused">Gets a line about each tunnel whose site this proxy could not make a TLS
    /// connection with. There is no exchange to report then.</param>
    public MitmProxy(MitmOptions? options = null, Action<MitmExchange>? onExchange = null, Action<string>? onRefused = null)
    {
        _options = options ?? new MitmOptions();
        _onExchange = onExchange;
        _onRefused = onRefused;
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
    public string ExportHarJson() => ExportHarJson(out _);

    /// <param name="written">How many exchanges the export holds.</param>
    internal string ExportHarJson(out int written)
    {
        var items = ExchangesForExport();
        written = items.Count;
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
                    w.WriteString("value", ApiClient.HeaderText(h.Value));
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("queryString");
                WriteQueryParams(w, ex.Url);
                w.WriteEndArray();
                if (ex.RequestBody is { } sent)
                {
                    w.WriteStartObject("postData");
                    w.WriteString("mimeType", sent.MimeType);
                    w.WriteString("text", sent.Text);
                    if (sent.Encoding is not null) w.WriteString("encoding", sent.Encoding);
                    if (sent.Comment is not null) w.WriteString("comment", sent.Comment);
                    w.WriteEndObject();
                }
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
                    w.WriteString("value", ApiClient.HeaderText(h.Value));
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartObject("content");
                w.WriteNumber("size", ex.ResponseBytes);
                w.WriteString("mimeType", ex.ContentType ?? "application/octet-stream");
                if (ex.ResponseBodyPreview is not null)
                    w.WriteString("text", ex.ResponseBodyPreview);
                if (ex.BodyNote is not null)
                    w.WriteString("comment", ex.BodyNote);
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
        var eps = BuildDiscoveredEndpoints(ExchangesForExport());
        return PortalMapper.BuildOpenApi31Json(title, FirstOrigin(eps), eps);
    }

    /// <summary>Builds an <see cref="AppState"/>-compatible <c>certapi</c> workspace collection JSON
    /// from captured exchanges.</summary>
    public string ExportCollectionJson(string name = "Captured MITM Traffic")
    {
        var eps = BuildDiscoveredEndpoints(ExchangesForExport());
        return PortalMapper.BuildCollectionJson(name, FirstOrigin(eps), eps);
    }

    private static string FirstOrigin(List<DiscoveredEndpoint> endpoints) =>
        endpoints.Count > 0 ? endpoints[0].Origin! : "https://localhost";

    /// <summary>The endpoints in the traffic, those of each site apart: the same path on two sites is two
    /// endpoints, and each is asked for where it was seen.</summary>
    internal static List<DiscoveredEndpoint> BuildDiscoveredEndpoints(IReadOnlyList<MitmExchange> items)
    {
        var bySite = new Dictionary<string, Dictionary<string, DiscoveredEndpoint>>(StringComparer.OrdinalIgnoreCase);
        foreach (var ex in items)
        {
            if (!Uri.TryCreate(ex.Url, UriKind.Absolute, out var u)) continue;
            string origin = u.GetLeftPart(UriPartial.Authority);
            if (!bySite.TryGetValue(origin, out var map))
                bySite[origin] = map = new Dictionary<string, DiscoveredEndpoint>(StringComparer.OrdinalIgnoreCase);
            PortalMapper.RecordEndpoint(map, ex.Method, u.AbsolutePath, "http", "mitm",
                ex.StatusCode, ex.ContentType, ex.ResponseBodyPreview, ex.ResponseHeaders);
        }
        foreach (var (origin, map) in bySite)
            foreach (var ep in map.Values) ep.Origin = origin;
        return bySite.Values.SelectMany(m => m.Values).ToList();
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
                LocalPki.EnsureInitialized(_options.CaDirectory, "certapi MITM Root CA", "certapi MITM Issuing CA");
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
        var reqHead = await ReadHttpHeaderBlockAsync(dst => ReadWithTimeoutAsync(clientNet, dst, ct)).ConfigureAwait(false);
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
        if (!Uri.TryCreate(EncodeTarget(target), UriKind.Absolute, out var uri) ||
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
            method, uri.PathAndQuery, TakesChunks(parts), headers, extraBody,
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
            if (!await SpokenOnAsync(clientNet.Socket, upNet.Socket, ct).ConfigureAwait(false)) return;
            using var tunnelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var fromClient = PassOnAsync();
            try { await PassBackAsync(upNet, clientNet, fromClient, new byte[RelayBufferBytes], tunnelCts.Token).ConfigureAwait(false); }
            finally
            {
                tunnelCts.Cancel();
                try { await fromClient.ConfigureAwait(false); } catch { }
            }
            return;

            async Task PassOnAsync()
            {
                try
                {
                    await clientNet.CopyToAsync(upNet, tunnelCts.Token).ConfigureAwait(false);
                    await EndSendingAsync(upNet).ConfigureAwait(false);
                }
                catch { tunnelCts.Cancel(); throw; }
            }
        }

        // A tunnel is not always for TLS: a client opens one for a ws:// address too. The first byte
        // tells them apart, and is left to be read.
        byte[] first = new byte[1];
        using (var limit = HandshakeLimit(ct))
            if (await clientNet.Socket.ReceiveAsync(first, SocketFlags.Peek, limit.Token).ConfigureAwait(false) == 0) return;
        if (first[0] != TlsHandshakeRecord)
        {
            await RelayRequestAsync(clientNet, upNet, "http", FormatAuthority(host, port, 80), null, null, ct).ConfigureAwait(false);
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
            using (var limit = HandshakeLimit(ct))
                await clientSsl.AuthenticateAsServerAsync(serverAuthOpts, limit.Token).ConfigureAwait(false);

            string? matchedCaHint = null;
            string? selectedThumb = null;
            string? untrusted = null;
            using var upSsl = new SslStream(
                upNet,
                leaveInnerStreamOpen: true,
                (_, certificate, chain, errors) =>
                {
                    if (_options.IgnoreUpstreamCertificateErrors || errors == SslPolicyErrors.None) return true;
                    untrusted = UntrustedServer.Describe(certificate, RevocationCheck.ChainFlagsOf(chain), errors, host,
                        acceptWith: "certapi mitm --insecure")(host, port);
                    return false;
                });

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

            try
            {
                using var limit = HandshakeLimit(ct);
                await upSsl.AuthenticateAsClientAsync(upAuthOpts, limit.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                string reason = untrusted ?? "No TLS connection to the site: " +
                    (ex is OperationCanceledException ? $"it did not finish the handshake within {_idleTimeout.TotalSeconds:0.#} seconds." : ApiClient.WithCause(ex));
                _onRefused?.Invoke($"CONNECT {FormatAuthority(host, port, 0)} -> 502 ({reason})");
                await AnswerRefusedAsync(clientSsl, reason, ct).ConfigureAwait(false);
                return;
            }

            await RelayRequestAsync(clientSsl, upSsl, "https", FormatAuthority(host, port, 443), selectedThumb, matchedCaHint, ct).ConfigureAwait(false);
        }
        finally
        {
            if (ownsLeaf) leafCert.Dispose();
        }
    }

    /// <summary>A handshake with somebody who says nothing must not hold the connection's place for ever.</summary>
    private CancellationTokenSource HandshakeLimit(CancellationToken ct)
    {
        var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_idleTimeout);
        return limit;
    }

    /// <summary>False for a tunnel on which neither side has said anything within the time a handshake
    /// gets: it must not hold its place for ever either. Once somebody has, it may be silent for as
    /// long as it likes.</summary>
    private async Task<bool> SpokenOnAsync(Socket client, Socket site, CancellationToken ct)
    {
        using var limit = HandshakeLimit(ct);
        var fromClient = client.ReceiveAsync(new byte[1], SocketFlags.Peek, limit.Token).AsTask();
        var fromSite = site.ReceiveAsync(new byte[1], SocketFlags.Peek, limit.Token).AsTask();
        await Task.WhenAny(fromClient, fromSite).ConfigureAwait(false);
        bool spoken = !limit.IsCancellationRequested;
        // The other one must not be waiting any more when the tunnel's own reads begin.
        limit.Cancel();
        try { await Task.WhenAll(fromClient, fromSite).ConfigureAwait(false); } catch { }
        return spoken;
    }

    /// <summary>Answers the request a client sends inside a tunnel with 502 and the reason.</summary>
    private async Task AnswerRefusedAsync(Stream client, string reason, CancellationToken ct)
    {
        var head = await ReadHttpHeaderBlockAsync(dst => ReadWithTimeoutAsync(client, dst, ct)).ConfigureAwait(false);
        if (head is null) return;
        await WriteSimpleAsync(client, 502, "Bad Gateway", reason, ct).ConfigureAwait(false);
    }

    /// <summary>Reads the request a client sends inside a tunnel and relays it. The proxy answers
    /// every request with <c>Connection: close</c>, so a tunnel carries one.</summary>
    private async Task RelayRequestAsync(
        Stream client, Stream upstream, string scheme, string authority, string? usedCertThumb, string? matchedCaHint, CancellationToken ct)
    {
        var head = await ReadHttpHeaderBlockAsync(dst => ReadWithTimeoutAsync(client, dst, ct)).ConfigureAwait(false);
        if (head is null) return;
        if (!head.Value.Valid)
        {
            await WriteSimpleAsync(client, 400, "Bad Request", "Malformed HTTP header block.", ct).ConfigureAwait(false);
            return;
        }
        var (requestLine, headers, extraBody, _) = head.Value;
        string[] parts = requestLine.Split(' ', 3);
        if (parts.Length < 2) return;
        await RelaySingleHttpExchangeAsync(
            client, upstream, scheme, authority,
            parts[0].ToUpperInvariant(), EncodeTarget(parts[1]), TakesChunks(parts), headers, extraBody,
            usedCertThumb, matchedCaHint, capture: true, ct).ConfigureAwait(false);
    }

    /// <summary>A request target may only hold ASCII, and some clients send the raw bytes of an address:
    /// each byte above it is percent-encoded, so the site is asked for the resource that was named.</summary>
    private static string EncodeTarget(string target)
    {
        if (Ascii.IsValid(target)) return target;
        var encoded = new StringBuilder();
        foreach (char c in target)
            if (c > 0x7F) encoded.Append('%').Append(((int)c).ToString("X2", CultureInfo.InvariantCulture));
            else encoded.Append(c);
        return encoded.ToString();
    }

    private static bool TakesChunks(string[] requestLine) => requestLine.Length == 3 && requestLine[2] != "HTTP/1.0";

    private async Task RelaySingleHttpExchangeAsync(
        Stream clientStream, Stream upstreamStream,
        string scheme, string authority, string method, string pathAndQuery, bool clientTakesChunks,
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
                    return;
                }
                if (reqContentLen is { } prev && prev != cl)
                {
                    await WriteSimpleAsync(clientStream, 400, "Bad Request", "Conflicting Content-Length headers.", ct).ConfigureAwait(false);
                    return;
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
            return;
        }
        if (reqChunked && reqContentLen is not null)
        {
            await WriteSimpleAsync(clientStream, 400, "Bad Request", "Conflicting Transfer-Encoding and Content-Length.", ct).ConfigureAwait(false);
            return;
        }

        // Answer client Expect: 100-continue immediately before reading the request body.
        if (expectsContinue)
        {
            await clientStream.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
            await clientStream.FlushAsync(ct).ConfigureAwait(false);
        }

        // A request body is read whole before any of it is sent on, so the server never sees half a
        // request, and a chunked one goes out with the Content-Length some servers insist on. One
        // larger than the limit is passed on as it arrives instead.
        byte[] reqBuffer = new byte[ChunkHeadBytes + RelayBufferBytes + 2];
        var reqBody = new BodyReader(extraReqBytes, reqChunked ? null : reqContentLen ?? 0, reqChunked,
            dst => ReadWithTimeoutAsync(clientStream, dst, ct));
        using var reqBodyMs = new MemoryStream();
        bool streamRequest = reqContentLen > MaxRelayBodyBytes;
        try
        {
            int n;
            while (!streamRequest && (n = await reqBody.ReadAsync(reqBuffer).ConfigureAwait(false)) > 0)
            {
                reqBodyMs.Write(reqBuffer, 0, n);
                streamRequest = reqBodyMs.Length > MaxRelayBodyBytes;
            }
        }
        catch (EndOfStreamException) when (!reqChunked)
        {
            return; // Premature EOF; never forward truncated request!
        }
        catch (Exception ex) when (ex is EndOfStreamException or InvalidDataException)
        {
            await WriteSimpleAsync(clientStream, 400, "Bad Request", "Malformed or truncated chunked request body.", ct).ConfigureAwait(false);
            return;
        }

        // Forward HTTP/1.1 request upstream with Connection: close and explicit Content-Length
        // (including Content-Length: 0 on POST/PUT/PATCH so Windows HTTP.sys never returns 411).
        bool upgrade = AsksToSwitchProtocol(reqHeaders);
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
        if (streamRequest && reqChunked)
            reqSb.Append("Transfer-Encoding: chunked\r\n");
        else if (sendContentLength)
            reqSb.Append("Content-Length: ").Append(streamRequest ? reqContentLen!.Value : reqBodyMs.Length).Append("\r\n");
        reqSb.Append(upgrade ? "Connection: Upgrade\r\n\r\n" : "Connection: close\r\n\r\n");

        // From here the two directions run side by side: a server may answer before it has read the
        // request, and an event stream or a switched connection lasts until one side ends it.
        using var exchange = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var switched = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        long requestBytes = reqBodyMs.Length;
        var fromClient = SendRequestAsync();
        ValueTask<int> ReadResponseAsync(Memory<byte> dst) =>
            ReadUpstreamAsync(upstreamStream, dst, fromClient, _idleTimeout, exchange.Token);
        try
        {
            await RelayResponseAsync().ConfigureAwait(false);
        }
        finally
        {
            switched.TrySetResult(false);
            exchange.Cancel();
            try { await fromClient.ConfigureAwait(false); } catch { /* the exchange is over either way */ }
        }

        // Everything the client sends: its request, and then either nothing or, once the server has
        // agreed to switch protocols, its half of the conversation. Ends when the client has finished.
        async Task SendRequestAsync()
        {
            await upstreamStream.WriteAsync(Encoding.Latin1.GetBytes(reqSb.ToString()), exchange.Token).ConfigureAwait(false);
            if (reqBodyMs.Length > 0)
            {
                bool asChunk = streamRequest && reqChunked;
                if (asChunk)
                    await upstreamStream.WriteAsync(Encoding.ASCII.GetBytes($"{reqBodyMs.Length:x}\r\n"), exchange.Token).ConfigureAwait(false);
                await upstreamStream.WriteAsync(reqBodyMs.GetBuffer().AsMemory(0, (int)reqBodyMs.Length), exchange.Token).ConfigureAwait(false);
                if (asChunk) await upstreamStream.WriteAsync("\r\n"u8.ToArray(), exchange.Token).ConfigureAwait(false);
            }
            int n;
            while (streamRequest && (n = await FromClientAsync(reqBody.ReadAsync(reqBuffer.AsMemory(ChunkHeadBytes, RelayBufferBytes))).ConfigureAwait(false)) > 0)
            {
                requestBytes += n;
                await upstreamStream.WriteAsync(reqChunked ? FrameChunk(reqBuffer, n) : reqBuffer.AsMemory(ChunkHeadBytes, n), exchange.Token).ConfigureAwait(false);
            }
            if (streamRequest && reqChunked) await upstreamStream.WriteAsync("0\r\n\r\n"u8.ToArray(), exchange.Token).ConfigureAwait(false);
            await upstreamStream.FlushAsync(exchange.Token).ConfigureAwait(false);

            var early = reqBody.Unread;
            while (true)
            {
                if (early.Length > 0 && upgrade)
                {
                    if (!await switched.Task.WaitAsync(exchange.Token).ConfigureAwait(false)) return;
                    await upstreamStream.WriteAsync(early, exchange.Token).ConfigureAwait(false);
                    await upstreamStream.FlushAsync(exchange.Token).ConfigureAwait(false);
                }
                // The line break that ends a chunked body may arrive on its own; anything else after
                // the request is not relayed, because the connection carries one exchange.
                else if (early.Span.IndexOfAnyExcept("\r\n"u8) >= 0) return;

                n = await FromClientAsync(clientStream.ReadAsync(reqBuffer, exchange.Token)).ConfigureAwait(false);
                if (n == 0) break;
                early = reqBuffer.AsMemory(0, n);
            }
            if (switched.Task is { IsCompletedSuccessfully: true, Result: true })
                await EndSendingAsync(upstreamStream).ConfigureAwait(false);
        }

        // A client whose connection broke, or that stopped half way through its request, has no use
        // for the rest of the exchange.
        async ValueTask<int> FromClientAsync(ValueTask<int> read)
        {
            try { return await read.ConfigureAwait(false); }
            catch { exchange.Cancel(); throw; }
        }

        async Task RelayResponseAsync()
        {
            // Read upstream HTTP/1.1 response, skipping up to 5 interim 1xx responses (except 101).
            string statusLine;
            List<KeyValuePair<string, string>> respHeaders;
            byte[] extraRespBytes;
            int statusCode;
            byte[]? carry = null;
            int interimCount = 0;
            while (true)
            {
                (string, List<KeyValuePair<string, string>>, byte[], bool Valid)? respHead;
                try { respHead = await ReadHttpHeaderBlockAsync(ReadResponseAsync, carry).ConfigureAwait(false); }
                catch (IOException) { respHead = null; }
                if (respHead is null || !respHead.Value.Valid)
                {
                    await WriteSimpleAsync(clientStream, 502, "Bad Gateway", "Invalid upstream response.", ct).ConfigureAwait(false);
                    return;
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
                        return;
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

            // The response is passed on as it arrives. A length the server gave is kept; without one
            // the client gets chunks, whose last one tells a finished response from a broken one.
            bool tunnel = statusCode == 101 && upgrade;
            bool bodiless = method == "HEAD" || statusCode is (< 200) or 204 or 304;
            long? length = respChunked ? null : respCl;
            bool chunkOut = !bodiless && length is null && clientTakesChunks;

            // Write clean response back to client (preserving RFC 9110 §8.6 204/304/HEAD rules).
            var outSb = new StringBuilder();
            outSb.Append(chunkOut && statusLine.StartsWith("HTTP/1.0 ", StringComparison.Ordinal) ? "HTTP/1.1" + statusLine[8..] : statusLine).Append("\r\n");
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
            else if (!bodiless && length is { } known)
                outSb.Append("Content-Length: ").Append(known).Append("\r\n");
            else if (chunkOut)
                outSb.Append("Transfer-Encoding: chunked\r\n");
            outSb.Append(tunnel ? "Connection: Upgrade\r\n\r\n" : "Connection: close\r\n\r\n");

            var kept = new KeptBody(capture ? RecordedBytes(contentType, contentEncoding) : 0);
            Func<string?, MitmExchange> describe = Describe;
            if (capture)
            {
                Interlocked.Increment(ref _interceptedCount);
                lock (_open) _open.Add(describe);
            }

            byte[] buffer = new byte[ChunkHeadBytes + RelayBufferBytes + 2];
            string? cut = "The connection closed before the response was complete";
            int n;
            try
            {
                await clientStream.WriteAsync(Encoding.Latin1.GetBytes(outSb.ToString()), exchange.Token).ConfigureAwait(false);
                if (!bodiless)
                {
                    var body = new BodyReader(extraRespBytes, length, respChunked, ReadResponseAsync);
                    while ((n = await body.ReadAsync(buffer.AsMemory(ChunkHeadBytes, RelayBufferBytes)).ConfigureAwait(false)) > 0)
                    {
                        kept.Add(buffer.AsSpan(ChunkHeadBytes, n));
                        await clientStream.WriteAsync(chunkOut ? FrameChunk(buffer, n) : buffer.AsMemory(ChunkHeadBytes, n), exchange.Token).ConfigureAwait(false);
                        await clientStream.FlushAsync(exchange.Token).ConfigureAwait(false);
                    }
                    if (chunkOut) await clientStream.WriteAsync("0\r\n\r\n"u8.ToArray(), exchange.Token).ConfigureAwait(false);
                }
                await clientStream.FlushAsync(exchange.Token).ConfigureAwait(false);
                cut = null;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or ObjectDisposedException)
            {
                // Either side left, or the proxy is stopping: what arrived is recorded as what it is.
            }
            finally
            {
                sw.Stop();
                if (capture) Record(describe, cut);
            }

            if (!tunnel || cut is not null) return;
            switched.TrySetResult(true);
            if (extraRespBytes.Length > 0) await clientStream.WriteAsync(extraRespBytes, exchange.Token).ConfigureAwait(false);
            await PassBackAsync(upstreamStream, clientStream, fromClient, buffer, exchange.Token).ConfigureAwait(false);

            // The exchange as it stands. The reason is given when the response is not whole.
            MitmExchange Describe(string? cutBecause)
            {
                var (respBody, respBytes) = kept.Read();
                string fullUrl = $"{scheme}://{authority}{pathAndQuery}";
                string safeUrl = MarkdownSecrets.RedactUrl(fullUrl, _options.IncludeSecrets);
                string? bodyPreview = DecodePreview(respBody, cutBecause is not null || respBody.Length < respBytes,
                    contentType, contentEncoding, _options.MaxBodyCaptureBytes, _options.IncludeSecrets, out bool unread);
                string? decodedReqProto = null;
                string? decodedRespProto = null;
                if (_options.MaxBodyCaptureBytes > 0)
                {
                    string? reqContentType = reqHeaders.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
                    if (ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(reqContentType) &&
                        !streamRequest && reqBodyMs.Length > 0 && reqBodyMs.Length <= _options.MaxBodyCaptureBytes)
                    {
                        var reqSpan = reqBodyMs.GetBuffer().AsSpan(0, (int)reqBodyMs.Length);
                        if (ProtobufWireDecoder.TryDecodeHttpPayload(reqContentType, reqSpan, out var rProto, redactSecrets: !_options.IncludeSecrets))
                            decodedReqProto = MarkdownSecrets.RedactBody(rProto!, "application/json", _options.IncludeSecrets);
                    }
                    if (ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(contentType) &&
                        cutBecause is null && respBytes > 0 && respBytes <= _options.MaxBodyCaptureBytes)
                    {
                        byte[]? decomp = TryDecompressForPreview(respBody, contentEncoding, _options.MaxBodyCaptureBytes);
                        if (decomp is not null &&
                            ProtobufWireDecoder.TryDecodeHttpPayload(contentType, decomp, out var pProto, redactSecrets: !_options.IncludeSecrets))
                        {
                            decodedRespProto = MarkdownSecrets.RedactBody(pProto!, "application/json", _options.IncludeSecrets);
                        }
                    }
                }

                string? note =
                    cutBecause is not null ? $"{cutBecause}; {respBytes} bytes had arrived." :
                    tunnel ? "The connection switched protocols; what was sent over it is not recorded." :
                    unread ? $"body not kept: its encoding ({contentEncoding}) is not read here" :
                    respBytes > 0 && _options.MaxBodyCaptureBytes > 0 && decodedRespProto is null && !IsTextLike(contentType)
                        ? $"body not kept: only text is recorded, and this is {contentType ?? "of no stated type"}" :
                    respBytes <= MaxRelayBodyBytes ? null :
                    bodyPreview is null ? $"The body of this response ({respBytes} bytes) is not recorded." :
                    $"The body is cut: the response has {respBytes} bytes, and only the start of it is recorded.";

                var recordedBody = RecordedRequestBody(out bool unpacked);
                return new MitmExchange(
                    DateTime.UtcNow,
                    method,
                    safeUrl,
                    statusCode,
                    sw.Elapsed.TotalMilliseconds,
                    requestBytes,
                    respBytes,
                    contentType,
                    usedCertThumb,
                    matchedCaHint,
                    RedactHeaders(unpacked ? reqHeaders.Where(h => !h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)).ToList() : reqHeaders,
                        _options.IncludeSecrets),
                    RedactHeaders(respHeaders, _options.IncludeSecrets),
                    bodyPreview,
                    decodedReqProto,
                    decodedRespProto,
                    note,
                    recordedBody);
            }

            // What was sent, or why it is left out: half a body is one a replay must not send. A compressed
            // one with a credential in it is recorded without its compression.
            HarPostData? RecordedRequestBody(out bool unpacked)
            {
                unpacked = false;
                long size = Math.Max(requestBytes, reqContentLen ?? 0);
                if (size == 0) return null;
                string? type = reqHeaders.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
                if (streamRequest || size > _options.MaxBodyCaptureBytes)
                    return new HarPostData
                    {
                        MimeType = type ?? "",
                        Comment = $"body not kept: {size:N0} bytes is over the {_options.MaxBodyCaptureBytes:N0} that --max-body keeps"
                    };
                if (_options.IncludeSecrets) return HarPostData.From(reqBodyMs.ToArray(), type);
                string? encoding = reqHeaders.FirstOrDefault(h => h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)).Value;
                var found = RecordedBody.Uncover(reqBodyMs.ToArray(), encoding, type);
                if (found.Unread is not null)
                    return new HarPostData
                    {
                        MimeType = type ?? "",
                        Comment = $"body not kept: credentials in it could not be looked for, because its encoding ({found.Unread}) is not read here; --include-secrets keeps it"
                    };
                unpacked = found.Plain;
                return HarPostData.From(HarWriter.RedactBytes(found.Body, type), type);
            }
        }
    }

    /// <summary>The characters of all recorded bodies together, 256 MB of memory. What comes after is
    /// recorded without its bodies.</summary>
    internal long MaxKeptText { get; init; } = 128 * 1024 * 1024;
    private long _keptText;

    private static long TextOf(MitmExchange exchange) =>
        (exchange.ResponseBodyPreview?.Length ?? 0L) + (exchange.RequestBody?.Text?.Length ?? 0) +
        (exchange.DecodedRequestProtobuf?.Length ?? 0) + (exchange.DecodedResponseProtobuf?.Length ?? 0);

    private void Record(Func<string?, MitmExchange> describe, string? cut)
    {
        var exchange = describe(cut);
        lock (_open)
        {
            _open.Remove(describe);
            while (_exchanges.Count >= MaxKeptExchanges && _exchanges.TryDequeue(out var oldest))
            {
                _keptText -= TextOf(oldest);
                _leftOut++;
            }
            if (_keptText + TextOf(exchange) > MaxKeptText)
            {
                const string note = "body not kept: the recording reached its limit for bodies";
                exchange = exchange with
                {
                    ResponseBodyPreview = null, DecodedRequestProtobuf = null, DecodedResponseProtobuf = null,
                    BodyNote = exchange.ResponseBytes > 0 ? note : exchange.BodyNote,
                    RequestBody = exchange.RequestBody is { } sent ? new HarPostData { MimeType = sent.MimeType, Comment = sent.Comment ?? note } : null
                };
            }
            _keptText += TextOf(exchange);
            _exchanges.Enqueue(exchange);
        }
        _onExchange?.Invoke(exchange);
    }

    /// <summary>The captured exchanges, and after them those whose response is still arriving: an
    /// event stream that never ends belongs in an export as much as any other request. Together they
    /// are no more than <see cref="MaxKeptExchanges"/>, the latest ones.</summary>
    private IReadOnlyList<MitmExchange> ExchangesForExport()
    {
        lock (_open)
            return _open.Count == 0
                ? GetCapturedExchanges()
                : _exchanges.Concat(_open.Select(describe => describe("The response was still arriving when this was exported")))
                    .TakeLast(MaxKeptExchanges).ToList();
    }

    /// <summary>How much of a response body the recording needs: nothing of one that is not shown,
    /// and of a compressed one everything up to the relay limit, since its text is longer.</summary>
    private int RecordedBytes(string? contentType, string? contentEncoding) =>
        _options.MaxBodyCaptureBytes <= 0 || !(IsTextLike(contentType) || ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(contentType)) ? 0
        : contentEncoding?.Trim().ToLowerInvariant() is "gzip" or "deflate" or "br" ? MaxRelayBodyBytes
        : _options.MaxBodyCaptureBytes;

    /// <summary>True when the client asks to leave HTTP on this connection (a WebSocket, say). An
    /// h2c upgrade is not passed on: HTTP/1.1 is what the proxy can record, and the client goes on
    /// in it when the server does not switch.</summary>
    private static bool AsksToSwitchProtocol(List<KeyValuePair<string, string>> headers)
    {
        bool asks = false;
        string? protocol = null;
        foreach (var h in headers)
        {
            if (h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                asks |= h.Value.Split(',').Any(t => t.Trim().Equals("Upgrade", StringComparison.OrdinalIgnoreCase));
            else if (h.Key.Equals("Upgrade", StringComparison.OrdinalIgnoreCase))
                protocol = h.Value;
        }
        return asks && !string.IsNullOrWhiteSpace(protocol) && !protocol.Contains("h2c", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Copies what the server sends to the client until the server ends it, or until a
    /// moment after the client has finished.</summary>
    private async Task PassBackAsync(Stream upstream, Stream client, Task fromClient, byte[] buffer, CancellationToken ct)
    {
        var grace = _idleTimeout < TunnelGrace ? _idleTimeout : TunnelGrace;
        int n;
        while ((n = await ReadUpstreamAsync(upstream, buffer, fromClient, grace, ct).ConfigureAwait(false)) > 0)
        {
            await client.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
            await client.FlushAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>Tells the other side that nothing more will be sent, while its answer can still arrive.</summary>
    private static async Task EndSendingAsync(Stream stream)
    {
        if (stream is SslStream ssl) await ssl.ShutdownAsync().ConfigureAwait(false);
        else if (stream is NetworkStream net) net.Socket.Shutdown(SocketShutdown.Send);
    }

    /// <summary>Puts the size line and the closing line break around <paramref name="count"/> bytes
    /// that lie at <see cref="ChunkHeadBytes"/> in <paramref name="buffer"/>.</summary>
    private static ReadOnlyMemory<byte> FrameChunk(byte[] buffer, int count)
    {
        int start = ChunkHeadBytes - 2;
        "\r\n"u8.CopyTo(buffer.AsSpan(start));
        "\r\n"u8.CopyTo(buffer.AsSpan(ChunkHeadBytes + count));
        for (int left = count; left > 0; left >>= 4) buffer[--start] = "0123456789abcdef"u8[left & 15];
        return buffer.AsMemory(start, ChunkHeadBytes - start + count + 2);
    }

    /// <summary>The start of a response body, and how long the whole of it is so far.</summary>
    private sealed class KeptBody(int limit)
    {
        private readonly MemoryStream _start = new();
        private long _total;

        public void Add(ReadOnlySpan<byte> piece)
        {
            lock (_start)
            {
                int take = (int)Math.Min(piece.Length, limit - _start.Length);
                if (take > 0) _start.Write(piece[..take]);
                _total += piece.Length;
            }
        }

        public (byte[] Start, long Total) Read()
        {
            lock (_start) return (_start.ToArray(), _total);
        }
    }

    /// <summary>One message body, handed out as it arrives: <paramref name="length"/> bytes, or
    /// chunks, or everything until the connection ends. Throws <see cref="EndOfStreamException"/>
    /// when it ends too early and <see cref="InvalidDataException"/> on malformed chunks.</summary>
    private sealed class BodyReader(byte[] initial, long? length, bool chunked, Func<Memory<byte>, ValueTask<int>> read)
    {
        private const int MaxChunkLine = 4096;
        private byte[] _buffer = initial;
        private int _pos;
        private int _end = initial.Length;
        private long _left = chunked ? 0 : length ?? long.MaxValue;
        private bool _betweenChunks;
        private bool _done;

        /// <summary>What was read from the connection and is not part of the body.</summary>
        public ReadOnlyMemory<byte> Unread => _buffer.AsMemory(_pos, _end - _pos);

        public async ValueTask<int> ReadAsync(Memory<byte> dst)
        {
            if (chunked && _left == 0 && !_done) await StartChunkAsync().ConfigureAwait(false);
            if (_done || _left == 0) return 0;

            if (dst.Length > _left) dst = dst[..(int)_left];
            int n = Math.Min(dst.Length, _end - _pos);
            if (n > 0)
            {
                _buffer.AsMemory(_pos, n).CopyTo(dst);
                _pos += n;
            }
            else n = await read(dst).ConfigureAwait(false);

            if (n == 0)
            {
                if (chunked || length is not null) throw new EndOfStreamException("The connection ended inside a message body.");
                _done = true;
            }
            _left -= n;
            return n;
        }

        private async ValueTask StartChunkAsync()
        {
            if (_betweenChunks && (await LineAsync().ConfigureAwait(false)).Length > 0)
                throw new InvalidDataException("A chunk is longer than its size line says.");
            string size = (await LineAsync().ConfigureAwait(false)).Split(';')[0].Trim();
            if (!long.TryParse(size, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _left) || _left < 0)
                throw new InvalidDataException("Invalid chunk size.");
            _betweenChunks = true;
            if (_left > 0) return;
            // The body ends here. Its last line break is taken when it is there, not waited for.
            _done = true;
            if (Unread.Span.StartsWith("\r\n"u8)) _pos += 2;
        }

        private async ValueTask<string> LineAsync()
        {
            while (true)
            {
                int at = Unread.Span.IndexOf("\r\n"u8);
                if (at >= 0)
                {
                    string line = Encoding.ASCII.GetString(_buffer, _pos, at);
                    _pos += at + 2;
                    return line;
                }
                int held = _end - _pos;
                if (held > MaxChunkLine) throw new InvalidDataException("A chunk size line is too long.");
                byte[] room = _buffer.Length >= 2 * MaxChunkLine ? _buffer : new byte[2 * MaxChunkLine];
                Buffer.BlockCopy(_buffer, _pos, room, 0, held);
                (_buffer, _pos, _end) = (room, 0, held);
                int n = await read(_buffer.AsMemory(_end)).ConfigureAwait(false);
                if (n == 0) throw new EndOfStreamException("The connection ended inside a chunked body.");
                _end += n;
            }
        }
    }

    private static string? DecodePreview(byte[] body, bool cut, string? contentType, string? contentEncoding, int maxCaptureBytes, bool includeSecrets, out bool unread)
    {
        unread = false;
        if (body.Length == 0 || maxCaptureBytes <= 0 || !IsTextLike(contentType)) return null;
        byte[] plain = TryDecompressForPreview(body, contentEncoding, maxCaptureBytes);
        byte[] kept = plain.Length > maxCaptureBytes ? plain[..maxCaptureBytes] : plain;
        // Still in an encoding (zstd, or several): not text, and nothing in it could be redacted.
        // Text that is only said to be encoded is kept. One cut off inside a character is text too.
        if (ReferenceEquals(plain, body) && contentEncoding?.Trim() is { Length: > 0 } and not "identity" &&
            Encoding.UTF8.GetString(kept).TrimEnd('\uFFFD').Contains('\uFFFD'))
        {
            unread = true;
            return null;
        }
        string text = Encoding.UTF8.GetString(ResponseCharset.ToUtf8(kept, contentType));
        if (includeSecrets) return text;

        // Decompressing stops at the limit, so text of just that length counts as cut.
        cut |= !ReferenceEquals(plain, body) && plain.Length >= maxCaptureBytes;
        if (!cut) return Redact(text);
        // The cut may lie inside a credential, whose start would not be recognized without its
        // closing quote: the text is redacted as if it had one.
        string closed = Redact(text + "\"");
        return closed.EndsWith('"') && !closed.EndsWith("\"REDACTED\"", StringComparison.Ordinal) ? closed[..^1] : closed;

        string Redact(string s) => MarkdownSecrets.RedactCutBody(s, contentType);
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
            try
            {
                while (dst.Length < maxBytes && (n = decomp.Read(buf, 0, (int)Math.Min(buf.Length, maxBytes - dst.Length))) > 0)
                    dst.Write(buf, 0, n);
            }
            catch when (dst.Length > 0) { /* cut off part way: what came out so far is readable */ }
            return dst.ToArray();
        }
        catch { return body; }
    }

    private async Task<(string FirstLine, List<KeyValuePair<string, string>> Headers, byte[] Extra, bool Valid)?> ReadHttpHeaderBlockAsync(
        Func<Memory<byte>, ValueTask<int>> read, byte[]? initial = null)
    {
        using var ms = new MemoryStream();
        if (initial is { Length: > 0 }) ms.Write(initial, 0, initial.Length);
        byte[] tmp = new byte[4096];
        int endIdx = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        while (endIdx < 0)
        {
            int n = await read(tmp).ConfigureAwait(false);
            if (n == 0) return ms.Length == 0 ? null : ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            ms.Write(tmp, 0, n);
            if (ms.Length > MaxHeaderBytes) return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            endIdx = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        }

        // One character for each byte, so a head goes out as it came, whatever text its bytes are.
        string headerText = Encoding.Latin1.GetString(ms.GetBuffer(), 0, endIdx);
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
            string k = lines[i][..colon].Trim(' ', '\t');
            string v = lines[i][(colon + 1)..].Trim(' ', '\t');
            if (k.Length == 0 || k.IndexOfAny([' ', '\t', '\r', '\n', '\0']) >= 0 || v.IndexOf('\0') >= 0)
                return ("", new List<KeyValuePair<string, string>>(), Array.Empty<byte>(), false);
            headers.Add(new(k, v));
        }

        int bodyStart = endIdx + 4;
        int extraLen = (int)ms.Length - bodyStart;
        byte[] extra = extraLen > 0 ? ms.GetBuffer().AsSpan(bodyStart, extraLen).ToArray() : Array.Empty<byte>();
        return (lines[0], headers, extra, true);
    }

    private async ValueTask<int> ReadWithTimeoutAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        rCts.CancelAfter(_idleTimeout);
        return await s.ReadAsync(dst, rCts.Token).ConfigureAwait(false);
    }

    /// <summary>Reads what the server sends next. An event stream or a slow answer may be silent for
    /// as long as its client is prepared to wait; once the client has finished
    /// (<paramref name="fromClient"/>), the silence may last <paramref name="grace"/> at most.</summary>
    private static async ValueTask<int> ReadUpstreamAsync(Stream upstream, Memory<byte> dst, Task fromClient, TimeSpan grace, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var read = upstream.ReadAsync(dst, limit.Token);
        if (read.IsCompleted) return await read.ConfigureAwait(false);
        var pending = read.AsTask();
        if (await Task.WhenAny(pending, fromClient).ConfigureAwait(false) != pending) limit.CancelAfter(grace);
        return await pending.ConfigureAwait(false);
    }

    /// <summary>The proxy's own answer, always the last one of its connection.</summary>
    private static async Task WriteSimpleAsync(Stream s, int status, string reason, string body, CancellationToken ct)
    {
        byte[] b = Encoding.UTF8.GetBytes(body);
        byte[] h = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {b.Length}\r\nConnection: close\r\n\r\n");
        await s.WriteAsync(h, ct).ConfigureAwait(false);
        await s.WriteAsync(b, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
        await UnreadRequest.EndAsync(s, ct).ConfigureAwait(false);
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
/// Captures the user's prior proxy values before enabling, rolls back partial writes on failure,
/// hooks <see cref="AppDomain.ProcessExit"/>, and restores on <see cref="Dispose"/>. For a run that
/// ends without any of these, the prior values are also kept in a file until they are back
/// (<see cref="SystemProxyRecord"/>), and <see cref="RepairLeftover()"/> restores them.</summary>
public sealed class WinInetSystemProxy : IDisposable
{
    private readonly ISystemProxyValues _values;
    private readonly SystemProxyRecord _before;
    private readonly string _recordPath;
    private readonly object _gate = new();
    private bool _active = true;
    private readonly EventHandler _exitHandler;

    private WinInetSystemProxy(ISystemProxyValues values, SystemProxyRecord before, string recordPath)
    {
        _values = values;
        _before = before;
        _recordPath = recordPath;
        _exitHandler = (_, _) => Dispose();
        AppDomain.CurrentDomain.ProcessExit += _exitHandler;
    }

    /// <summary>The prior values are on disk, so a later run can restore them if this one is killed.</summary>
    internal bool Recorded { get; private set; }

    /// <summary>The setting is back as it was. False after <see cref="Dispose"/> means that Windows
    /// refused the change.</summary>
    internal bool Restored { get; private set; }

    [SupportedOSPlatform("windows")]
    public static WinInetSystemProxy Enable(int proxyPort) =>
        Enable(proxyPort, new RegistryProxyValues(), SystemProxyRecord.DefaultPath);

    internal static WinInetSystemProxy Enable(int proxyPort, ISystemProxyValues values, string recordPath)
    {
        var before = new SystemProxyRecord(proxyPort, values.Enable, values.Server, values.Override);
        var instance = new WinInetSystemProxy(values, before, recordPath);
        try
        {
            // Before the change: a run killed right after it is one the next can still repair.
            try { before.Write(recordPath); instance.Recorded = true; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
            // Switched on last, so that no program is sent to the address half-way through.
            values.Server = Address(proxyPort);
            values.Override = "<local>";
            values.Enable = 1;
            values.Announce();
            return instance;
        }
        catch
        {
            instance.Dispose();
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static string? RepairLeftover(out int? inUse) =>
        RepairLeftover(new RegistryProxyValues(), SystemProxyRecord.DefaultPath, SystemProxyRecord.Listening, out inUse);

    /// <summary>Puts back the setting an earlier run could not, when it still names that run's port and
    /// nothing listens there. Returns what was done, or null. <paramref name="inUse"/> is the port of
    /// a run that is still going. To be called before this run listens on a port itself.</summary>
    internal static string? RepairLeftover(ISystemProxyValues values, string recordPath, Func<int, bool> listening, out int? inUse)
    {
        inUse = null;
        if (SystemProxyRecord.Read(recordPath) is not { } before) return null;
        string address = Address(before.Port);
        if (values.Server != address)
        {
            // Put right since then, by the user or by another program: that setting stays.
            SystemProxyRecord.Delete(recordPath);
            return null;
        }
        bool on = values.Enable is not (null or 0);
        if (on && listening(before.Port)) { inUse = before.Port; return null; }
        // A proxy switched off by hand in the meantime stays off.
        Write(values, on ? before : before with { Enable = values.Enable });
        SystemProxyRecord.Delete(recordPath);
        return $"restored the Windows proxy setting: an earlier certapi mitm --system-proxy was ended before it could, and left it at {address}, where nothing listens.";
    }

    public void Dispose()
    {
        // Under a lock rather than once only: whoever comes second (the command's own end after the
        // console's) must not go on, and end the process, before the setting is back.
        lock (_gate)
        {
            if (!_active) return;
            _active = false;
            AppDomain.CurrentDomain.ProcessExit -= _exitHandler;
            try
            {
                // Anything else in its place was set by someone since, and is not ours to undo.
                if (_values.Server == Address(_before.Port)) Write(_values, _before);
                SystemProxyRecord.Delete(_recordPath);
                Restored = true;
            }
            catch { /* the record stays, so the next run tries again */ }
        }
    }

    private static string Address(int port) => $"127.0.0.1:{port}";

    private static void Write(ISystemProxyValues values, SystemProxyRecord before)
    {
        values.Enable = before.Enable;
        values.Server = before.Server;
        values.Override = before.Override;
        values.Announce();
    }
}
