using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

public sealed class LocalUiServerOptions
{
    public int Port { get; init; }
    public string WorkspacePath { get; init; } = AppState.DefaultPath;
    public Func<bool, IReadOnlyList<CertificateInfo>>? ListCertificates { get; init; }
    public Func<string, X509Certificate2?>? FindCertificate { get; init; }
    public ApiClient? Client { get; init; }
    public string? BaseDirectory { get; init; }
}

internal sealed class UiAuthRequest
{
    public string? Token { get; set; }
}

internal sealed class UiAuthResponse
{
    public string CsrfToken { get; set; } = "";
}

internal sealed class UiErrorResponse
{
    public string Error { get; set; } = "";
}

internal sealed class UiCertItem
{
    public string Subject { get; set; } = "";
    public string Issuer { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public string NotAfterUtc { get; set; } = "";
    public bool HasClientAuth { get; set; }
}

internal sealed class UiCertsResponse
{
    public List<UiCertItem> Certificates { get; set; } = new();
}

internal sealed class UiHistoryItem
{
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = "";
    public int? StatusCode { get; set; }
    public double ElapsedMs { get; set; }
}

internal sealed class UiWorkspaceResponse
{
    public int CollectionCount { get; set; }
    public List<UiHistoryItem> History { get; set; } = new();
}

internal sealed class UiHeaderItem
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

internal sealed class UiSendRequest
{
    public string? Method { get; set; }
    public string? Url { get; set; }
    public string? CertThumbprint { get; set; }
    public string? HttpVersion { get; set; }
    public bool Insecure { get; set; }
    public bool NoProxy { get; set; }
    public List<UiHeaderItem>? Headers { get; set; }
    public string? Body { get; set; }
}

internal sealed class UiSendResponse
{
    public int? StatusCode { get; set; }
    public string? ReasonPhrase { get; set; }
    public string? HttpVersion { get; set; }
    public long ElapsedMs { get; set; }
    public string? ContentType { get; set; }
    public long BodyBytes { get; set; }
    public string? Body { get; set; }
    public List<UiHeaderItem> Headers { get; set; } = new();
    public string? Error { get; set; }
}

internal sealed class UiDoctorRequest
{
    public string? Url { get; set; }
    public string? CertThumbprint { get; set; }
    public bool IncludeJa4 { get; set; }
    public bool Http3 { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiDoctorStageItem
{
    public string Name { get; set; } = "";
    public bool Passed { get; set; }
    public long ElapsedMs { get; set; }
    public string Summary { get; set; } = "";
    public List<string> Details { get; set; } = new();
    public string? Advice { get; set; }
}

internal sealed class UiDoctorResponse
{
    public bool Ok { get; set; }
    public List<UiDoctorStageItem> Stages { get; set; } = new();
}

internal sealed class UiAuditRequest
{
    public string? Url { get; set; }
    public string? CertThumbprint { get; set; }
    public bool ProbePq { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiAuditFindingItem
{
    public string RuleId { get; set; } = "";
    public string Title { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Detail { get; set; } = "";
    public string Recommendation { get; set; } = "";
}

internal sealed class UiAuditResponse
{
    public string Grade { get; set; } = "A";
    public int Score { get; set; } = 100;
    public int? BaselineStatus { get; set; }
    public string? TlsProtocol { get; set; }
    public List<UiAuditFindingItem> Findings { get; set; } = new();
}

internal sealed class UiBenchRequest
{
    public string? Url { get; set; }
    public int Count { get; set; } = 50;
    public int Concurrency { get; set; } = 4;
    public int Streams { get; set; } = 1;
    public bool RawEngine { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiBenchResponse
{
    public int Sent { get; set; }
    public int Succeeded { get; set; }
    public int Failed { get; set; }
    public double RequestsPerSecond { get; set; }
    public double MinMs { get; set; }
    public double P50Ms { get; set; }
    public double P90Ms { get; set; }
    public double P99Ms { get; set; }
    public double MaxMs { get; set; }
}

internal sealed class UiPkiInitRequest
{
    public string? Directory { get; set; }
    public string? RootCn { get; set; }
    public string? IntermediateCn { get; set; }
}

internal sealed class UiPkiIssueRequest
{
    public string? Directory { get; set; }
    public string? CommonName { get; set; }
    public List<string>? DnsSans { get; set; }
    public bool ClientAuth { get; set; }
}

internal sealed class UiPkiRevokeRequest
{
    public string? Directory { get; set; }
    public string? SerialHex { get; set; }
}

internal sealed class UiPkiCertItem
{
    public string SerialHex { get; set; } = "";
    public string CommonName { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public bool Revoked { get; set; }
    public string NotAfterUtc { get; set; } = "";
}

internal sealed class UiPkiListResponse
{
    public string RootCn { get; set; } = "";
    public string IntermediateCn { get; set; } = "";
    public List<UiPkiCertItem> Issued { get; set; } = new();
}

internal sealed class UiOkResponse
{
    public bool Ok { get; set; } = true;
}

[JsonSerializable(typeof(UiAuthRequest))]
[JsonSerializable(typeof(UiAuthResponse))]
[JsonSerializable(typeof(UiErrorResponse))]
[JsonSerializable(typeof(UiCertsResponse))]
[JsonSerializable(typeof(UiWorkspaceResponse))]
[JsonSerializable(typeof(UiSendRequest))]
[JsonSerializable(typeof(UiSendResponse))]
[JsonSerializable(typeof(UiDoctorRequest))]
[JsonSerializable(typeof(UiDoctorResponse))]
[JsonSerializable(typeof(UiAuditRequest))]
[JsonSerializable(typeof(UiAuditResponse))]
[JsonSerializable(typeof(UiBenchRequest))]
[JsonSerializable(typeof(UiBenchResponse))]
[JsonSerializable(typeof(UiPkiInitRequest))]
[JsonSerializable(typeof(UiPkiIssueRequest))]
[JsonSerializable(typeof(UiPkiRevokeRequest))]
[JsonSerializable(typeof(UiPkiListResponse))]
[JsonSerializable(typeof(UiOkResponse))]
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal sealed partial class UiJsonContext : JsonSerializerContext { }

/// <summary>Hardened loopback-only embedded workbench server for <c>certapi ui</c>. Serves the
/// self-hosted Cyclorama Dawn v2.3.2 SPA and local JSON API with strict Host/Origin/Sec-Fetch-Site
/// checks, zero CORS/PNA headers, strict CSP, and two-stage bootstrap-token → HttpOnly cookie +
/// CSRF token session binding.</summary>
public sealed class LocalUiServer : IAsyncDisposable
{
    private const int MaxHeaderBytes = 32 * 1024;
    private const int MaxBodyBytes = 2 * 1024 * 1024;
    private const int MaxResponsePreviewBytes = 512 * 1024;
    private const int MaxConcurrentConnections = 64;
    private const string SessionCookieName = "certapi_session";
    private const string CspHeader =
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

    private static readonly Dictionary<string, (string Resource, string ContentType, bool NoStore)> StaticAssets =
        new(StringComparer.Ordinal)
        {
            ["/"] = ("ApiTester.Core.Ui.index.html", "text/html; charset=utf-8", true),
            ["/app.css"] = ("ApiTester.Core.Ui.app.css", "text/css; charset=utf-8", false),
            ["/app.js"] = ("ApiTester.Core.Ui.app.js", "application/javascript; charset=utf-8", false),
            ["/rfs.css"] = ("ApiTester.Core.Ui.rfs.css", "text/css; charset=utf-8", false),
            ["/rfs-components.css"] = ("ApiTester.Core.Ui.rfs-components.css", "text/css; charset=utf-8", false),
            ["/rfs-icons.svg"] = ("ApiTester.Core.Ui.rfs-icons.svg", "image/svg+xml", false),
            ["/icon.svg"] = ("ApiTester.Core.Ui.icon.svg", "image/svg+xml", false),
            ["/fonts/albert-sans-latin.woff2"] = ("ApiTester.Core.Ui.fonts.albert-sans-latin.woff2", "font/woff2", false),
            ["/fonts/albert-sans-latin-ext.woff2"] = ("ApiTester.Core.Ui.fonts.albert-sans-latin-ext.woff2", "font/woff2", false),
            ["/fonts/azeret-mono-latin.woff2"] = ("ApiTester.Core.Ui.fonts.azeret-mono-latin.woff2", "font/woff2", false),
            ["/fonts/azeret-mono-latin-ext.woff2"] = ("ApiTester.Core.Ui.fonts.azeret-mono-latin-ext.woff2", "font/woff2", false),
            ["/fonts/big-shoulders-stencil-latin.woff2"] = ("ApiTester.Core.Ui.fonts.big-shoulders-stencil-latin.woff2", "font/woff2", false),
            ["/fonts/big-shoulders-stencil-latin-ext.woff2"] = ("ApiTester.Core.Ui.fonts.big-shoulders-stencil-latin-ext.woff2", "font/woff2", false),
        };

    private static readonly HashSet<string> AllowedMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
    };

    private readonly LocalUiServerOptions _options;
    private readonly ApiClient _client;
    private readonly bool _ownsClient;
    private readonly Func<bool, IReadOnlyList<CertificateInfo>> _listCerts;
    private readonly Func<string, X509Certificate2?> _findCert;
    private readonly string _baseDirectory;
    private readonly byte[] _bootstrapTokenBytes;
    private readonly byte[] _sessionCookieBytes;
    private readonly byte[] _csrfTokenBytes;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _concurrency = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly object _workspaceLock = new();
    private readonly Task _acceptLoop;
    private int _disposed;

    public int Port { get; }
    public string BootstrapToken { get; }
    public string BaseUrl => $"http://127.0.0.1:{Port}";
    public string LaunchUrl => $"{BaseUrl}/#token={BootstrapToken}";
    internal string SessionCookieValue { get; }
    internal string CsrfTokenValue { get; }

    public LocalUiServer(LocalUiServerOptions? options = null)
    {
        _options = options ?? new LocalUiServerOptions();
        _ownsClient = _options.Client is null;
        _client = _options.Client ?? new ApiClient();
        _listCerts = _options.ListCertificates ?? (lm => new CertificateStoreService().ListClientCertificates(lm));
        _findCert = _options.FindCertificate ?? (tp => new CertificateStoreService().FindByThumbprint(tp, includeLocalMachine: true));
        _baseDirectory = Path.GetFullPath(string.IsNullOrWhiteSpace(_options.BaseDirectory)
            ? Directory.GetCurrentDirectory()
            : _options.BaseDirectory);

        BootstrapToken = NewToken();
        SessionCookieValue = NewToken();
        CsrfTokenValue = NewToken();
        _bootstrapTokenBytes = Encoding.ASCII.GetBytes(BootstrapToken);
        _sessionCookieBytes = Encoding.ASCII.GetBytes(SessionCookieValue);
        _csrfTokenBytes = Encoding.ASCII.GetBytes(CsrfTokenValue);

        _listener = new TcpListener(IPAddress.Loopback, _options.Port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private static string NewToken()
    {
        Span<byte> raw = stackalloc byte[32];
        RandomNumberGenerator.Fill(raw);
        return Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static bool FixedEquals(string? candidate, byte[] expectedAscii)
    {
        if (string.IsNullOrEmpty(candidate) || candidate.Length > 256) return false;
        byte[] actual = Encoding.UTF8.GetBytes(candidate);
        return actual.Length == expectedAscii.Length &&
               CryptographicOperations.FixedTimeEquals(actual, expectedAscii);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { break; }

            if (!_concurrency.Wait(0))
            {
                try { client.Dispose(); } catch { }
                continue;
            }

            _ = Task.Run(async () =>
            {
                try { await HandleConnectionAsync(client).ConfigureAwait(false); }
                catch { /* swallow per-connection socket faults */ }
                finally
                {
                    try { client.Dispose(); } catch { }
                    _concurrency.Release();
                }
            });
        }
    }

    private async Task HandleConnectionAsync(TcpClient client)
    {
        client.NoDelay = true;
        using var stream = client.GetStream();
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        readCts.CancelAfter(TimeSpan.FromSeconds(15));

        var parsed = await ReadHttpRequestAsync(stream, readCts.Token).ConfigureAwait(false);
        if (parsed is null) return;
        if (parsed.ErrorStatus is { } errStatus)
        {
            await WriteJsonAsync(stream, errStatus,
                JsonSerializer.SerializeToUtf8Bytes(new UiErrorResponse { Error = parsed.ErrorMessage ?? "Bad request." },
                    UiJsonContext.Default.UiErrorResponse),
                noStore: true, extraHeaders: null, readCts.Token).ConfigureAwait(false);
            return;
        }

        if (!IsAllowedHost(parsed.Host))
        {
            await WriteJsonErrorAsync(stream, 403, "Forbidden: invalid Host header.", readCts.Token).ConfigureAwait(false);
            return;
        }

        if (parsed.Method.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase))
        {
            await WriteJsonErrorAsync(stream, 403, "Forbidden: cross-origin preflight is disabled.", readCts.Token).ConfigureAwait(false);
            return;
        }

        if (parsed.Headers.TryGetValue("origin", out var origin) && !IsAllowedOrigin(origin))
        {
            await WriteJsonErrorAsync(stream, 403, "Forbidden: cross-origin requests are rejected.", readCts.Token).ConfigureAwait(false);
            return;
        }

        if (parsed.Path.StartsWith("/api/", StringComparison.Ordinal))
        {
            if (parsed.Headers.TryGetValue("sec-fetch-site", out var sfs) &&
                !sfs.Equals("same-origin", StringComparison.OrdinalIgnoreCase) &&
                !sfs.Equals("none", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonErrorAsync(stream, 403, "Forbidden: cross-site API access blocked.", readCts.Token).ConfigureAwait(false);
                return;
            }

            await HandleApiAsync(stream, parsed, _cts.Token).ConfigureAwait(false);
            return;
        }

        if (!parsed.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
            !parsed.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase))
        {
            await WriteJsonErrorAsync(stream, 405, "Method not allowed.", readCts.Token).ConfigureAwait(false);
            return;
        }

        if (!StaticAssets.TryGetValue(parsed.Path, out var asset))
        {
            await WriteJsonErrorAsync(stream, 404, "Not found.", readCts.Token).ConfigureAwait(false);
            return;
        }

        byte[]? bytes = LoadEmbeddedAsset(asset.Resource);
        if (bytes is null)
        {
            await WriteJsonErrorAsync(stream, 404, "Embedded asset not found.", readCts.Token).ConfigureAwait(false);
            return;
        }

        bool isHead = parsed.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        await WriteResponseAsync(stream, 200, asset.ContentType, bytes, asset.NoStore,
            extraHeaders: null, headOnly: isHead, _cts.Token).ConfigureAwait(false);
    }

    private bool IsAllowedHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string h = host.Trim();
        return h.Equals($"127.0.0.1:{Port}", StringComparison.OrdinalIgnoreCase) ||
               h.Equals($"localhost:{Port}", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsAllowedOrigin(string origin)
    {
        string o = origin.Trim();
        return o.Equals($"http://127.0.0.1:{Port}", StringComparison.OrdinalIgnoreCase) ||
               o.Equals($"http://localhost:{Port}", StringComparison.OrdinalIgnoreCase);
    }

    private bool HasValidSessionCookie(ParsedHttpRequest req)
    {
        if (!req.Headers.TryGetValue("cookie", out var cookieHeader) || string.IsNullOrEmpty(cookieHeader))
            return false;
        foreach (var part in cookieHeader.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq <= 0) continue;
            if (part[..eq].Trim().Equals(SessionCookieName, StringComparison.Ordinal))
                return FixedEquals(part[(eq + 1)..].Trim(), _sessionCookieBytes);
        }
        return false;
    }

    private bool HasValidCsrfToken(ParsedHttpRequest req) =>
        req.Headers.TryGetValue("x-certapi-token", out var token) && FixedEquals(token.Trim(), _csrfTokenBytes);

    private async Task HandleApiAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        try
        {
            if (req.Path == "/api/auth/session")
            {
                if (req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase))
                {
                    var body = DeserializeBody(req.Body, UiJsonContext.Default.UiAuthRequest);
                    if (body is null || !FixedEquals(body.Token, _bootstrapTokenBytes))
                    {
                        await WriteJsonErrorAsync(stream, 401, "Invalid bootstrap token.", ct).ConfigureAwait(false);
                        return;
                    }
                    string cookie = $"Set-Cookie: {SessionCookieName}={SessionCookieValue}; HttpOnly; SameSite=Strict; Path=/\r\n";
                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
                        new UiAuthResponse { CsrfToken = CsrfTokenValue }, UiJsonContext.Default.UiAuthResponse);
                    await WriteJsonAsync(stream, 200, payload, noStore: true, cookie, ct).ConfigureAwait(false);
                    return;
                }
                if (req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase))
                {
                    if (!HasValidSessionCookie(req))
                    {
                        await WriteJsonErrorAsync(stream, 401, "Session cookie required.", ct).ConfigureAwait(false);
                        return;
                    }
                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
                        new UiAuthResponse { CsrfToken = CsrfTokenValue }, UiJsonContext.Default.UiAuthResponse);
                    await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
                    return;
                }
                await WriteJsonErrorAsync(stream, 405, "Method not allowed.", ct).ConfigureAwait(false);
                return;
            }

            if (!HasValidSessionCookie(req))
            {
                await WriteJsonErrorAsync(stream, 401, "Authentication required.", ct).ConfigureAwait(false);
                return;
            }
            if (!HasValidCsrfToken(req))
            {
                await WriteJsonErrorAsync(stream, 403, "Forbidden: missing or invalid X-Certapi-Token header.", ct).ConfigureAwait(false);
                return;
            }

            switch (req.Path)
            {
                case "/api/certs" when req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase):
                    await HandleCertsAsync(stream, ct).ConfigureAwait(false);
                    return;
                case "/api/workspace" when req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase):
                    await HandleGetWorkspaceAsync(stream, ct).ConfigureAwait(false);
                    return;
                case "/api/workspace/history" when req.Method.Equals("DELETE", StringComparison.OrdinalIgnoreCase):
                    await HandleClearHistoryAsync(stream, ct).ConfigureAwait(false);
                    return;
                case "/api/send" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleSendAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/doctor" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleDoctorAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/audit" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleAuditAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/bench" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleBenchAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/pki/list" when req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase):
                    await HandlePkiListAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/pki/init" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandlePkiInitAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/pki/issue" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandlePkiIssueAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/pki/revoke" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandlePkiRevokeAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                default:
                    await WriteJsonErrorAsync(stream, 404, $"Unknown API endpoint '{req.Path}'.", ct).ConfigureAwait(false);
                    return;
            }
        }
        catch (JsonException ex)
        {
            await WriteJsonErrorAsync(stream, 400, $"Malformed JSON request: {ex.Message}", ct).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            await WriteJsonErrorAsync(stream, 400, ex.Message, ct).ConfigureAwait(false);
        }
        catch (InvalidOperationException ex)
        {
            await WriteJsonErrorAsync(stream, 400, ex.Message, ct).ConfigureAwait(false);
        }
        catch (KeyNotFoundException ex)
        {
            await WriteJsonErrorAsync(stream, 404, ex.Message, ct).ConfigureAwait(false);
        }
        catch (FileNotFoundException ex)
        {
            await WriteJsonErrorAsync(stream, 404, ex.Message, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteJsonErrorAsync(stream, 500, ex.Message, ct).ConfigureAwait(false);
        }
    }

    private async Task HandleCertsAsync(Stream stream, CancellationToken ct)
    {
        var certs = _listCerts(true);
        var resp = new UiCertsResponse();
        try
        {
            foreach (var c in certs)
            {
                resp.Certificates.Add(new UiCertItem
                {
                    Subject = c.Subject,
                    Issuer = c.Issuer,
                    Thumbprint = c.Thumbprint,
                    NotAfterUtc = c.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    HasClientAuth = c.HasClientAuthEku
                });
            }
        }
        finally
        {
            foreach (var c in certs) c.Certificate?.Dispose();
        }
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiCertsResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandleGetWorkspaceAsync(Stream stream, CancellationToken ct)
    {
        UiWorkspaceResponse resp;
        lock (_workspaceLock)
        {
            var state = LoadWorkspaceState();
            resp = new UiWorkspaceResponse
            {
                CollectionCount = state.Collections.Count,
                History = state.History
                    .Take(50)
                    .Select(h => new UiHistoryItem
                    {
                        Method = h.Method,
                        Url = MarkdownSecrets.RedactUrl(h.EffectiveUrl),
                        StatusCode = h.StatusCode,
                        ElapsedMs = h.Response?.ElapsedMs ?? 0
                    })
                    .ToList()
            };
        }
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiWorkspaceResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandleClearHistoryAsync(Stream stream, CancellationToken ct)
    {
        lock (_workspaceLock)
        {
            var state = LoadWorkspaceState();
            state.History.Clear();
            state.SaveTo(_options.WorkspacePath);
        }
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandleSendAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiSendRequest)
            ?? throw new ArgumentException("Request payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Target URL must be an absolute http:// or https:// URL.");

        string methodName = string.IsNullOrWhiteSpace(input.Method) ? "GET" : input.Method.Trim().ToUpperInvariant();
        if (!AllowedMethods.Contains(methodName))
            throw new ArgumentException($"Unsupported HTTP method '{methodName}'.");

        var headers = new List<KeyValuePair<string, string>>();
        string? explicitContentType = null;
        if (input.Headers is not null)
        {
            foreach (var h in input.Headers)
            {
                if (string.IsNullOrWhiteSpace(h.Name)) continue;
                string name = h.Name.Trim();
                string value = h.Value ?? "";
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                    explicitContentType = value;
                else
                    headers.Add(new KeyValuePair<string, string>(name, value));
            }
        }

        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(input.CertThumbprint))
        {
            cert = _findCert(input.CertThumbprint.Trim())
                ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' was not found in the Windows certificate store.");
        }

        var transport = new TransportOptions
        {
            Version = ParseHttpVersion(input.HttpVersion),
            IgnoreServerCertificateErrors = input.Insecure,
            Proxy = input.NoProxy ? ProxyMode.None : ProxyMode.System
        };

        var apiReq = new ApiRequest
        {
            Method = new HttpMethod(methodName),
            Url = url,
            Headers = headers,
            Body = string.IsNullOrEmpty(input.Body) ? null : input.Body,
            ContentType = explicitContentType ?? (string.IsNullOrEmpty(input.Body) ? null : "application/json")
        };

        ApiResponse response;
        try
        {
            response = await _client.SendAsync(apiReq, cert, transport, cancellationToken: ct).ConfigureAwait(false);
        }
        finally
        {
            cert?.Dispose();
        }

        RecordRedactedHistory(methodName, url, response);

        string? bodyText = null;
        if (response.Body.Length > 0)
        {
            int take = Math.Min(response.Body.Length, MaxResponsePreviewBytes);
            bodyText = Encoding.UTF8.GetString(response.Body, 0, take);
            if (response.Body.Length > take) bodyText += "\n... (truncated preview)";
        }

        var resp = new UiSendResponse
        {
            StatusCode = response.StatusCode,
            ReasonPhrase = response.ReasonPhrase,
            HttpVersion = response.Connection?.TlsProtocol ?? (transport.Version == HttpVersionMode.Auto ? "1.1" : transport.Version.ToString()),
            ElapsedMs = (long)Math.Round(response.Elapsed.TotalMilliseconds),
            ContentType = response.ContentType,
            BodyBytes = response.BodyLength,
            Body = bodyText,
            Headers = response.Headers.Select(h => new UiHeaderItem { Name = h.Key, Value = h.Value }).ToList(),
            Error = response.Error?.Message
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiSendResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandleDoctorAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiDoctorRequest)
            ?? throw new ArgumentException("Doctor payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Doctor target URL must be an absolute http:// or https:// URL.");

        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(input.CertThumbprint))
        {
            cert = _findCert(input.CertThumbprint.Trim())
                ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.");
        }

        var storeInfos = _listCerts(true);
        var storeCerts = storeInfos.Where(c => c.Certificate is not null).Select(c => c.Certificate!).ToList();
        var options = new TransportOptions
        {
            IgnoreServerCertificateErrors = input.Insecure,
            Version = input.Http3 ? HttpVersionMode.Http3 : HttpVersionMode.Auto
        };

        DoctorReport report;
        try
        {
            report = await ConnectionDoctor.RunAsync(url, cert, storeCerts, options, probe: null, ct, includeJa4: input.IncludeJa4)
                .ConfigureAwait(false);
        }
        finally
        {
            cert?.Dispose();
            foreach (var c in storeCerts) c.Dispose();
        }

        var resp = new UiDoctorResponse
        {
            Ok = report.Ok,
            Stages = report.Stages.Select(s => new UiDoctorStageItem
            {
                Name = s.Name,
                Passed = s.Ok,
                ElapsedMs = (long)Math.Round(s.Elapsed.TotalMilliseconds),
                Summary = s.Summary,
                Details = s.Detail.ToList(),
                Advice = s.Advice
            }).ToList()
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiDoctorResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandleAuditAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiAuditRequest)
            ?? throw new ArgumentException("Audit payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Audit target URL must be an absolute http:// or https:// URL.");

        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(input.CertThumbprint))
        {
            cert = _findCert(input.CertThumbprint.Trim())
                ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.");
        }

        var transport = new TransportOptions { IgnoreServerCertificateErrors = input.Insecure, Retries = 0 };
        var auditOpts = new SecurityAuditOptions(ProbePostQuantum: input.ProbePq);

        SecurityAuditReport report;
        try
        {
            report = await SecurityAudit.RunAsync(_client, new ApiRequest { Method = HttpMethod.Get, Url = url },
                cert, transport, auditOpts, trustServerCertificate: null, ct).ConfigureAwait(false);
        }
        finally
        {
            cert?.Dispose();
        }

        int penalty = 0;
        foreach (var f in report.Findings)
        {
            penalty += f.Severity switch
            {
                AuditSeverity.Critical => 25,
                AuditSeverity.High => 15,
                AuditSeverity.Medium => 8,
                AuditSeverity.Low => 3,
                _ => 0
            };
        }
        int score = Math.Clamp(100 - penalty, 0, 100);
        string grade = score switch
        {
            >= 90 => "A",
            >= 80 => "B",
            >= 70 => "C",
            >= 60 => "D",
            _ => "F"
        };

        var resp = new UiAuditResponse
        {
            Grade = grade,
            Score = score,
            BaselineStatus = report.BaselineStatus,
            TlsProtocol = report.TlsProtocol,
            Findings = report.Findings.Select(f => new UiAuditFindingItem
            {
                RuleId = f.RuleId,
                Title = f.Title,
                Severity = f.Severity.ToString(),
                Detail = f.Detail,
                Recommendation = f.Recommendation
            }).ToList()
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiAuditResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandleBenchAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiBenchRequest)
            ?? throw new ArgumentException("Bench payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Bench target URL must be an absolute http:// or https:// URL.");

        int count = Math.Clamp(input.Count <= 0 ? 50 : input.Count, 1, 5000);
        int concurrency = Math.Clamp(input.Concurrency <= 0 ? 4 : input.Concurrency, 1, 64);
        int streams = Math.Clamp(input.Streams <= 0 ? 1 : input.Streams, 1, 32);
        bool useRaw = input.RawEngine || streams > 1;

        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = input.Insecure,
            Retries = 0,
            Version = streams > 1 ? HttpVersionMode.Http2 : HttpVersionMode.Auto
        };
        var opts = new BenchOptions(count, concurrency, UseRawEngine: useRaw, StreamsPerConnection: streams);
        var result = await Bench.RunAsync(new ApiRequest { Method = HttpMethod.Get, Url = url },
            certificate: null, transport, opts, progress: null, ct).ConfigureAwait(false);

        var resp = new UiBenchResponse
        {
            Sent = result.Sent,
            Succeeded = result.Succeeded,
            Failed = result.Failed,
            RequestsPerSecond = result.RequestsPerSecond,
            MinMs = result.MinMs,
            P50Ms = result.P50Ms,
            P90Ms = result.P90Ms,
            P99Ms = result.P99Ms,
            MaxMs = result.MaxMs
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiBenchResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiListAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        req.Query.TryGetValue("dir", out var rawDir);
        string dir = ValidatePkiDirectory(rawDir);
        var ledger = LocalPki.LoadLedger(dir);
        var resp = new UiPkiListResponse
        {
            RootCn = ledger.RootCn,
            IntermediateCn = ledger.IntermediateCn,
            Issued = ledger.Issued.Select(i => new UiPkiCertItem
            {
                SerialHex = i.SerialHex,
                CommonName = i.CommonName,
                Thumbprint = i.Thumbprint,
                Revoked = i.Revoked,
                NotAfterUtc = i.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            }).ToList()
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiPkiListResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiInitAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiPkiInitRequest)
            ?? throw new ArgumentException("PKI init payload is required.");
        string dir = ValidatePkiDirectory(input.Directory);
        LocalPki.Init(
            dir,
            rootCn: string.IsNullOrWhiteSpace(input.RootCn) ? "certapi Local Root CA" : input.RootCn.Trim(),
            intermediateCn: string.IsNullOrWhiteSpace(input.IntermediateCn) ? "certapi Local Issuing CA" : input.IntermediateCn.Trim());
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiIssueAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiPkiIssueRequest)
            ?? throw new ArgumentException("PKI issue payload is required.");
        string dir = ValidatePkiDirectory(input.Directory);
        if (string.IsNullOrWhiteSpace(input.CommonName))
            throw new ArgumentException("Common Name (commonName) is required.");
        LocalPki.Issue(dir, input.CommonName.Trim(), dnsSans: input.DnsSans, serverAuth: true, clientAuth: input.ClientAuth);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiRevokeAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiPkiRevokeRequest)
            ?? throw new ArgumentException("PKI revoke payload is required.");
        string dir = ValidatePkiDirectory(input.Directory);
        if (string.IsNullOrWhiteSpace(input.SerialHex))
            throw new ArgumentException("Serial hex (serialHex) is required.");
        LocalPki.Revoke(dir, input.SerialHex.Trim());
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, noStore: true, null, ct).ConfigureAwait(false);
    }

    private string ValidatePkiDirectory(string? rawDir)
    {
        string d = string.IsNullOrWhiteSpace(rawDir) ? "./pki" : rawDir.Trim();
        if (d.StartsWith(@"\\", StringComparison.Ordinal) || d.StartsWith("//", StringComparison.Ordinal))
            throw new ArgumentException("UNC and device paths are not permitted for PKI directories.");
        string full = Path.IsPathRooted(d) ? Path.GetFullPath(d) : Path.GetFullPath(Path.Combine(_baseDirectory, d));
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(winDir) && full.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("PKI directory cannot target the Windows system folder.");
        return full;
    }

    private AppState LoadWorkspaceState()
    {
        if (!File.Exists(_options.WorkspacePath)) return new AppState();
        try { return AppState.LoadFrom(_options.WorkspacePath); }
        catch { return new AppState(); }
    }

    private void RecordRedactedHistory(string method, string url, ApiResponse response)
    {
        try
        {
            lock (_workspaceLock)
            {
                var state = LoadWorkspaceState();
                state.History.Insert(0, new HistoryEntry
                {
                    Timestamp = DateTime.Now,
                    Method = method,
                    Url = MarkdownSecrets.RedactUrl(url),
                    StatusCode = response.StatusCode,
                    Response = new HistorySnapshot
                    {
                        StatusCode = response.StatusCode,
                        ReasonPhrase = response.ReasonPhrase,
                        ElapsedMs = response.Elapsed.TotalMilliseconds,
                        ContentType = response.ContentType,
                        ErrorMessage = response.Error?.Message
                    }
                });
                if (state.History.Count > 100)
                    state.History.RemoveRange(100, state.History.Count - 100);
                state.SaveTo(_options.WorkspacePath);
            }
        }
        catch { /* workspace history persistence is best-effort */ }
    }

    private static HttpVersionMode ParseHttpVersion(string? raw) => (raw ?? "").Trim().ToLowerInvariant() switch
    {
        "1.1" or "http1.1" => HttpVersionMode.Http11,
        "2" or "2.0" or "http2" => HttpVersionMode.Http2,
        "3" or "3.0" or "http3" => HttpVersionMode.Http3,
        _ => HttpVersionMode.Auto
    };

    private static T? DeserializeBody<T>(byte[] body, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
    {
        if (body.Length == 0) return default;
        return JsonSerializer.Deserialize(body, typeInfo);
    }

    private static byte[]? LoadEmbeddedAsset(string resourceName)
    {
        using var s = typeof(LocalUiServer).Assembly.GetManifestResourceStream(resourceName);
        if (s is null) return null;
        using var ms = new MemoryStream((int)Math.Min(s.Length, 4 * 1024 * 1024));
        s.CopyTo(ms);
        return ms.ToArray();
    }

    private static Task WriteJsonErrorAsync(Stream stream, int status, string message, CancellationToken ct)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
            new UiErrorResponse { Error = message }, UiJsonContext.Default.UiErrorResponse);
        return WriteJsonAsync(stream, status, payload, noStore: true, null, ct);
    }

    private static Task WriteJsonAsync(Stream stream, int status, byte[] body, bool noStore, string? extraHeaders, CancellationToken ct) =>
        WriteResponseAsync(stream, status, "application/json; charset=utf-8", body, noStore, extraHeaders, headOnly: false, ct);

    private static async Task WriteResponseAsync(
        Stream stream, int status, string contentType, byte[] body, bool noStore,
        string? extraHeaders, bool headOnly, CancellationToken ct)
    {
        string reason = status switch
        {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            431 => "Request Header Fields Too Large",
            _ => "Internal Server Error"
        };

        var sb = new StringBuilder(512);
        sb.Append($"HTTP/1.1 {status} {reason}\r\n");
        sb.Append($"Content-Type: {contentType}\r\n");
        sb.Append($"Content-Length: {body.Length}\r\n");
        sb.Append($"Content-Security-Policy: {CspHeader}\r\n");
        sb.Append("X-Content-Type-Options: nosniff\r\n");
        sb.Append("X-Frame-Options: DENY\r\n");
        sb.Append("Referrer-Policy: no-referrer\r\n");
        sb.Append(noStore ? "Cache-Control: no-store\r\n" : "Cache-Control: public, max-age=3600\r\n");
        if (!string.IsNullOrEmpty(extraHeaders)) sb.Append(extraHeaders);
        sb.Append("Connection: close\r\n\r\n");

        byte[] headerBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        if (!headOnly && body.Length > 0)
            await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private sealed class ParsedHttpRequest
    {
        public string Method { get; init; } = "";
        public string Path { get; init; } = "/";
        public Dictionary<string, string> Query { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public string? Host => Headers.TryGetValue("host", out var h) ? h : null;
        public byte[] Body { get; init; } = Array.Empty<byte>();
        public int? ErrorStatus { get; init; }
        public string? ErrorMessage { get; init; }
    }

    private static async Task<ParsedHttpRequest?> ReadHttpRequestAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream(4096);
        byte[] buf = new byte[4096];
        int headerEnd = -1;

        while (headerEnd < 0)
        {
            int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n == 0) return null;
            ms.Write(buf, 0, n);
            if (ms.Length > MaxHeaderBytes)
                return new ParsedHttpRequest { ErrorStatus = 431, ErrorMessage = "Request headers exceed 32 KiB limit." };

            headerEnd = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        }

        string headerText = Encoding.ASCII.GetString(ms.GetBuffer(), 0, headerEnd);
        string[] lines = headerText.Split("\r\n");
        if (lines.Length == 0)
            return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Empty HTTP request." };

        string[] parts = lines[0].Split(' ');
        if (parts.Length < 2)
            return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Malformed HTTP request line." };

        string method = parts[0];
        string rawTarget = parts[1];
        string path = rawTarget;
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int qIdx = rawTarget.IndexOf('?');
        if (qIdx >= 0)
        {
            path = rawTarget[..qIdx];
            string qs = rawTarget[(qIdx + 1)..];
            foreach (var kv in qs.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = kv.IndexOf('=');
                if (eq > 0)
                    query[Uri.UnescapeDataString(kv[..eq])] = Uri.UnescapeDataString(kv[(eq + 1)..].Replace('+', ' '));
            }
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            string name = lines[i][..colon].Trim().ToLowerInvariant();
            string val = lines[i][(colon + 1)..].Trim();
            headers[name] = headers.TryGetValue(name, out var prev) ? prev + "; " + val : val;
        }

        if (headers.ContainsKey("transfer-encoding"))
            return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Transfer-Encoding is not supported on local UI API endpoints." };

        int contentLength = 0;
        if (headers.TryGetValue("content-length", out var clRaw))
        {
            if (!int.TryParse(clRaw, NumberStyles.None, CultureInfo.InvariantCulture, out contentLength) || contentLength < 0)
                return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Invalid Content-Length header." };
            if (contentLength > MaxBodyBytes)
                return new ParsedHttpRequest { ErrorStatus = 413, ErrorMessage = "Request body exceeds 2 MiB limit." };
        }

        byte[] body = Array.Empty<byte>();
        if (contentLength > 0)
        {
            body = new byte[contentLength];
            int bodyStart = headerEnd + 4;
            int already = Math.Min(contentLength, (int)ms.Length - bodyStart);
            if (already > 0)
                Buffer.BlockCopy(ms.GetBuffer(), bodyStart, body, 0, already);

            int offset = already;
            while (offset < contentLength)
            {
                int n = await stream.ReadAsync(body.AsMemory(offset, contentLength - offset), ct).ConfigureAwait(false);
                if (n == 0)
                    return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Unexpected EOF while reading request body." };
                offset += n;
            }
        }

        return new ParsedHttpRequest
        {
            Method = method,
            Path = path,
            Query = query,
            Headers = headers,
            Body = body
        };
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> data)
    {
        for (int i = 0; i <= data.Length - 4; i++)
        {
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
                return i;
        }
        return -1;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        try { await _acceptLoop.ConfigureAwait(false); } catch { }
        if (_ownsClient) _client.Dispose();
        _concurrency.Dispose();
        _cts.Dispose();
    }
}
