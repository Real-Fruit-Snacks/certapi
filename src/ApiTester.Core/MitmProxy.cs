using System.Collections.Concurrent;
using System.Globalization;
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
using System.Text.Json.Serialization;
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
    string? ResponseBodyPreview);

[JsonSerializable(typeof(List<MitmExchange>))]
[JsonSerializable(typeof(MitmExchange))]
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class MitmJsonContext : JsonSerializerContext { }

/// <summary>Transparent explicit HTTP/HTTPS CONNECT mTLS interceptor with dynamic per-host leaf
/// certificate minting, live TLS <c>CertificateRequest</c> CA-hint client-cert auto-matching,
/// wildcard host passthrough tunneling, secret-redacted capture, and HAR/OpenAPI/collection export.</summary>
public sealed class MitmProxy : IAsyncDisposable
{
    private const int MaxLeafCacheSize = 256;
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

    private X509Certificate2? _caCert;
    private bool _ownsCaCert;
    private Task? _acceptLoop;
    private long _nextConnId;
    private long _interceptedCount;
    private long _tunneledCount;

    public int Port { get; private set; }
    public string ProxyUrl => $"http://127.0.0.1:{Port}";
    public X509Certificate2 CaCertificate => _caCert ?? throw new InvalidOperationException("MITM proxy not started.");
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

    /// <summary>Exports captured exchanges in HAR 1.2 JSON (100% Native AOT safe).</summary>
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
                w.WriteStartObject("request");
                w.WriteString("method", ex.Method);
                w.WriteString("url", ex.Url);
                w.WriteString("httpVersion", "HTTP/1.1");
                w.WriteStartArray("headers");
                foreach (var h in ex.RequestHeaders)
                {
                    w.WriteStartObject();
                    w.WriteString("name", h.Key);
                    w.WriteString("value", h.Value);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteNumber("bodySize", ex.RequestBytes);
                w.WriteEndObject();
                w.WriteStartObject("response");
                w.WriteNumber("status", ex.StatusCode);
                w.WriteString("statusText", "");
                w.WriteString("httpVersion", "HTTP/1.1");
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
                w.WriteEndObject();
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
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

    /// <summary>Builds a ready-to-run <c>certapi</c> workspace collection JSON from captured exchanges.</summary>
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
    /// acceptable issuer DNs (falls back to explicit pinned certificate when set).</summary>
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
                string normHint = NormalizeDn(hint);
                foreach (var c in validCandidates)
                {
                    if (NormalizeDn(c.Issuer).Equals(normHint, StringComparison.OrdinalIgnoreCase) ||
                        c.Issuer.Contains(hint, StringComparison.OrdinalIgnoreCase) ||
                        hint.Contains(c.Issuer, StringComparison.OrdinalIgnoreCase))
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
                string suffix = p[1..]; // ".corp.local"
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
            if (!File.Exists(intPfx))
                LocalPki.Init(_options.CaDirectory, "certapi MITM Root CA", "certapi MITM Issuing CA");
            _caCert = X509CertificateLoader.LoadPkcs12FromFile(intPfx, null, X509KeyStorageFlags.Exportable);
            _ownsCaCert = true;
        }
        else
        {
            _caCert = SelfSignedCertificateFactory.CreateCertificateAuthority("certapi MITM Ephemeral CA");
            _ownsCaCert = true;
        }
    }

    private X509Certificate2 GetOrMintLeafCert(string host)
    {
        string key = host.Trim().ToLowerInvariant();
        if (_leafCache.TryGetValue(key, out var cached)) return cached;

        lock (_caLock)
        {
            if (_leafCache.TryGetValue(key, out cached)) return cached;

            using var rsa = RSA.Create(2048);
            var dn = new X500DistinguishedNameBuilder();
            dn.AddCommonName(host);
            var req = new CertificateRequest(dn.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));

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

            if (_leafCache.Count < MaxLeafCacheSize)
                _leafCache[key] = pfxBacked;
            return pfxBacked;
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
            var task = Task.Run(() => HandleClientWrapperAsync(id, tcp, ct), CancellationToken.None);
            _inFlight[id] = task;
        }
    }

    private async Task HandleClientWrapperAsync(long id, TcpClient tcp, CancellationToken ct)
    {
        bool acquired = false;
        try
        {
            await _connSlots.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;
            using (tcp)
            using (var net = tcp.GetStream())
            {
                await HandleClientAsync(net, ct).ConfigureAwait(false);
            }
        }
        catch { /* closed/cancelled client */ }
        finally
        {
            if (acquired) _connSlots.Release();
            _inFlight.TryRemove(id, out _);
        }
    }

    private async Task HandleClientAsync(NetworkStream clientNet, CancellationToken ct)
    {
        var reqHead = await ReadHttpHeaderBlockAsync(clientNet, ct).ConfigureAwait(false);
        if (reqHead is null) return;

        var (firstLine, headers, extraBody) = reqHead.Value;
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

        using var upTcp = new TcpClient { NoDelay = true };
        await upTcp.ConnectAsync(uri.IdnHost.Trim('[', ']'), uri.Port, ct).ConfigureAwait(false);
        using var upNet = upTcp.GetStream();

        await RelaySingleHttpExchangeAsync(
            clientNet, upNet, "http", uri.Authority,
            method, uri.PathAndQuery, headers, extraBody,
            usedCertThumb: null, matchedCaHint: null, ct).ConfigureAwait(false);
    }

    private async Task HandleConnectAsync(NetworkStream clientNet, string authority, CancellationToken ct)
    {
        if (!TryParseHostPort(authority, out string host, out int port))
        {
            await WriteSimpleAsync(clientNet, 400, "Bad Request", "Invalid CONNECT host:port.", ct).ConfigureAwait(false);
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

        X509Certificate2 leafCert = GetOrMintLeafCert(host);
        bool ownsLeaf = !_leafCache.Values.Contains(leafCert);
        try
        {
            using var clientSsl = new SslStream(clientNet, leaveInnerStreamOpen: true);
            await clientSsl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = leafCert,
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, ct).ConfigureAwait(false);

            string? matchedCaHint = null;
            string? selectedThumb = _options.ClientCertificate?.Thumbprint;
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

            // Handle decrypted HTTP/1.1 requests inside the TLS tunnel.
            while (!ct.IsCancellationRequested)
            {
                var innerHead = await ReadHttpHeaderBlockAsync(clientSsl, ct).ConfigureAwait(false);
                if (innerHead is null) break;
                var (reqLine, reqHeaders, extraBody) = innerHead.Value;
                string[] rParts = reqLine.Split(' ', 3);
                if (rParts.Length < 2) break;

                bool keepAlive = await RelaySingleHttpExchangeAsync(
                    clientSsl, upSsl, "https",
                    port == 443 ? host : $"{host}:{port}",
                    rParts[0].ToUpperInvariant(), rParts[1], reqHeaders, extraBody,
                    selectedThumb, matchedCaHint, ct).ConfigureAwait(false);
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
        string? usedCertThumb, string? matchedCaHint, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();

        long reqContentLen = 0;
        bool reqChunked = false;
        foreach (var h in reqHeaders)
        {
            if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                long.TryParse(h.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long cl))
                reqContentLen = cl;
            else if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     h.Value.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                reqChunked = true;
        }

        // Read bounded request body.
        if (reqContentLen > MaxRelayBodyBytes)
        {
            await WriteSimpleAsync(clientStream, 413, "Payload Too Large", "Request body exceeds proxy limit.", ct).ConfigureAwait(false);
            return false;
        }
        using var reqBodyMs = new MemoryStream();
        if (reqContentLen > 0)
        {
            int take = (int)Math.Min(extraReqBytes.Length, reqContentLen);
            if (take > 0) reqBodyMs.Write(extraReqBytes, 0, take);
            byte[] buf = new byte[8192];
            while (reqBodyMs.Length < reqContentLen)
            {
                int toRead = (int)Math.Min(buf.Length, reqContentLen - reqBodyMs.Length);
                int n = await ReadWithTimeoutAsync(clientStream, buf.AsMemory(0, toRead), ct).ConfigureAwait(false);
                if (n == 0) return false;
                reqBodyMs.Write(buf, 0, n);
            }
        }
        else if (reqChunked)
        {
            byte[] decoded = await ReadChunkedBodyAsync(clientStream, extraReqBytes, ct).ConfigureAwait(false);
            reqBodyMs.Write(decoded, 0, decoded.Length);
        }

        // Forward HTTP/1.1 request upstream with Connection: close for clean framing.
        var reqSb = new StringBuilder();
        reqSb.Append(method).Append(' ').Append(pathAndQuery).Append(" HTTP/1.1\r\n");
        bool hasHost = false;
        foreach (var h in reqHeaders)
        {
            if (h.Key.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                continue;
            if (h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            reqSb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        }
        if (!hasHost) reqSb.Append("Host: ").Append(authority).Append("\r\n");
        if (reqBodyMs.Length > 0)
            reqSb.Append("Content-Length: ").Append(reqBodyMs.Length).Append("\r\n");
        reqSb.Append("Connection: close\r\n\r\n");

        await upstreamStream.WriteAsync(Encoding.ASCII.GetBytes(reqSb.ToString()), ct).ConfigureAwait(false);
        if (reqBodyMs.Length > 0)
            await upstreamStream.WriteAsync(reqBodyMs.GetBuffer().AsMemory(0, (int)reqBodyMs.Length), ct).ConfigureAwait(false);
        await upstreamStream.FlushAsync(ct).ConfigureAwait(false);

        // Read upstream HTTP/1.1 response headers + body.
        var respHead = await ReadHttpHeaderBlockAsync(upstreamStream, ct).ConfigureAwait(false);
        if (respHead is null) return false;
        var (statusLine, respHeaders, extraRespBytes) = respHead.Value;

        int statusCode = 502;
        string[] sParts = statusLine.Split(' ', 3);
        if (sParts.Length >= 2) int.TryParse(sParts[1], out statusCode);

        long? respCl = null;
        bool respChunked = false;
        string? contentType = null;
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
        }

        byte[] respBody;
        if (method == "HEAD" || statusCode is 204 or 304)
        {
            respBody = Array.Empty<byte>();
        }
        else if (respChunked)
        {
            respBody = await ReadChunkedBodyAsync(upstreamStream, extraRespBytes, ct).ConfigureAwait(false);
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
                if (n == 0) break;
                ms.Write(buf, 0, n);
            }
            respBody = ms.ToArray();
        }
        else
        {
            using var ms = new MemoryStream();
            if (extraRespBytes.Length > 0) ms.Write(extraRespBytes, 0, extraRespBytes.Length);
            byte[] buf = new byte[8192];
            int n;
            while (ms.Length < MaxRelayBodyBytes && (n = await ReadWithTimeoutAsync(upstreamStream, buf, ct).ConfigureAwait(false)) > 0)
                ms.Write(buf, 0, (int)Math.Min(n, MaxRelayBodyBytes - ms.Length));
            respBody = ms.ToArray();
        }

        // Write clean response back to client.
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
        outSb.Append("Content-Length: ").Append(respBody.Length).Append("\r\n");
        outSb.Append("Connection: close\r\n\r\n");
        await clientStream.WriteAsync(Encoding.ASCII.GetBytes(outSb.ToString()), ct).ConfigureAwait(false);
        if (respBody.Length > 0)
            await clientStream.WriteAsync(respBody, ct).ConfigureAwait(false);
        await clientStream.FlushAsync(ct).ConfigureAwait(false);

        sw.Stop();
        Interlocked.Increment(ref _interceptedCount);

        string fullUrl = $"{scheme}://{authority}{pathAndQuery}";
        string safeUrl = _options.IncludeSecrets ? fullUrl : RedactUrl(fullUrl);
        string? bodyPreview = null;
        if (respBody.Length > 0 && IsTextLike(contentType))
        {
            int cap = Math.Min(respBody.Length, Math.Max(0, _options.MaxBodyCaptureBytes));
            bodyPreview = Encoding.UTF8.GetString(respBody, 0, cap);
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
            bodyPreview);
        _exchanges.Enqueue(exchange);
        _onExchange?.Invoke(exchange);
        return false;
    }

    private async Task<(string FirstLine, List<KeyValuePair<string, string>> Headers, byte[] Extra)?> ReadHttpHeaderBlockAsync(
        Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] tmp = new byte[4096];
        int endIdx = -1;
        while (endIdx < 0)
        {
            int n = await ReadWithTimeoutAsync(stream, tmp, ct).ConfigureAwait(false);
            if (n == 0) return null;
            ms.Write(tmp, 0, n);
            if (ms.Length > MaxHeaderBytes) return null;
            endIdx = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        }

        string headerText = Encoding.ASCII.GetString(ms.GetBuffer(), 0, endIdx);
        string[] lines = headerText.Split("\r\n");
        if (lines.Length == 0 || string.IsNullOrWhiteSpace(lines[0])) return null;

        var headers = new List<KeyValuePair<string, string>>();
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            headers.Add(new(lines[i][..colon].Trim(), lines[i][(colon + 1)..].Trim()));
        }

        int bodyStart = endIdx + 4;
        int extraLen = (int)ms.Length - bodyStart;
        byte[] extra = extraLen > 0 ? ms.GetBuffer().AsSpan(bodyStart, extraLen).ToArray() : Array.Empty<byte>();
        return (lines[0], headers, extra);
    }

    private async Task<byte[]> ReadChunkedBodyAsync(Stream stream, byte[] initial, CancellationToken ct)
    {
        using var raw = new MemoryStream();
        if (initial.Length > 0) raw.Write(initial, 0, initial.Length);
        using var decoded = new MemoryStream();
        int pos = 0;
        byte[] buf = new byte[4096];

        while (true)
        {
            // Read chunk-size line ending in \r\n
            int crlf;
            while ((crlf = FindCrlf(raw.GetBuffer().AsSpan(pos, (int)raw.Length - pos))) < 0)
            {
                int n = await ReadWithTimeoutAsync(stream, buf, ct).ConfigureAwait(false);
                if (n == 0) return decoded.ToArray();
                raw.Write(buf, 0, n);
                if (raw.Length > 32 * 1024 * 1024) return decoded.ToArray();
            }
            string sizeLine = Encoding.ASCII.GetString(raw.GetBuffer(), pos, crlf).Split(';')[0].Trim();
            pos += crlf + 2;
            if (!int.TryParse(sizeLine, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int chunkSize) || chunkSize < 0)
                return decoded.ToArray();
            if (chunkSize == 0) break;

            int need = chunkSize + 2; // payload + trailing \r\n
            while ((int)raw.Length - pos < need)
            {
                int n = await ReadWithTimeoutAsync(stream, buf, ct).ConfigureAwait(false);
                if (n == 0) break;
                raw.Write(buf, 0, n);
            }
            int avail = Math.Min(chunkSize, (int)raw.Length - pos);
            if (avail > 0) decoded.Write(raw.GetBuffer(), pos, avail);
            pos = Math.Min((int)raw.Length, pos + need);
        }
        return decoded.ToArray();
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

    private static bool TryParseHostPort(string authority, out string host, out int port)
    {
        host = "";
        port = 0;
        if (string.IsNullOrWhiteSpace(authority)) return false;
        string s = authority.Trim();
        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close <= 1 || close + 2 >= s.Length || s[close + 1] != ':') return false;
            host = s[1..close];
            return int.TryParse(s[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
                   port is >= 1 and <= 65535;
        }
        int colon = s.LastIndexOf(':');
        if (colon <= 0 || colon == s.Length - 1) return false;
        host = s[..colon];
        if (host.IndexOfAny([' ', '\r', '\n', '/', '@']) >= 0) return false;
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
            bool sensitive = h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
                             h.Key.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
                             h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase) ||
                             h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase) ||
                             h.Key.Equals("X-Api-Key", StringComparison.OrdinalIgnoreCase);
            list.Add(sensitive ? new(h.Key, "[REDACTED]") : h);
        }
        return list;
    }

    private static string RedactUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url;
        var b = new UriBuilder(u) { UserName = "", Password = "", Query = "", Fragment = "" };
        return b.Uri.AbsoluteUri;
    }

    private static bool IsTextLike(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType)) return false;
        return contentType.Contains("json", StringComparison.OrdinalIgnoreCase) ||
               contentType.Contains("text/", StringComparison.OrdinalIgnoreCase) ||
               contentType.Contains("xml", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeDn(string dn) =>
        string.Join(",", dn.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase));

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
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        if (_acceptLoop is not null)
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        var remaining = _inFlight.Values.ToArray();
        if (remaining.Length > 0)
            try { await Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch { }

        foreach (var kv in _leafCache) kv.Value.Dispose();
        _leafCache.Clear();
        if (_ownsCaCert) _caCert?.Dispose();
        _connSlots.Dispose();
        _cts.Dispose();
    }
}

/// <summary>Reversible per-user WinINET system proxy toggle for <c>certapi mitm --system-proxy</c>.
/// Captures the user's prior proxy registry values before enabling and always restores them on
/// <see cref="Dispose"/> (even on Ctrl+C).</summary>
public sealed class WinInetSystemProxy : IDisposable
{
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    private readonly int? _origEnable;
    private readonly string? _origServer;
    private readonly string? _origOverride;
    private bool _active;

    private WinInetSystemProxy(int? origEnable, string? origServer, string? origOverride)
    {
        _origEnable = origEnable;
        _origServer = origServer;
        _origOverride = origOverride;
        _active = true;
    }

    [SupportedOSPlatform("windows")]
    public static WinInetSystemProxy Enable(int proxyPort)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true)
            ?? throw new InvalidOperationException($"Cannot open HKCU\\{RegPath}.");
        int? origEnable = key.GetValue("ProxyEnable") is int i ? i : null;
        string? origServer = key.GetValue("ProxyServer") as string;
        string? origOverride = key.GetValue("ProxyOverride") as string;

        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        key.SetValue("ProxyServer", $"127.0.0.1:{proxyPort}", RegistryValueKind.String);
        key.SetValue("ProxyOverride", "<local>", RegistryValueKind.String);
        NotifyWinInet();

        return new WinInetSystemProxy(origEnable, origServer, origOverride);
    }

    public void Dispose()
    {
        if (!_active || !OperatingSystem.IsWindows()) return;
        _active = false;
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
