using System.Collections.Concurrent;
using System.Diagnostics;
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
    public bool SafeMode { get; init; }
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
    public string? TimestampUtc { get; set; }
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = "";
    public int? StatusCode { get; set; }
    public double ElapsedMs { get; set; }
}

internal sealed class UiHistorySearchResponse
{
    public int Total { get; set; }
    public int Offset { get; set; }
    public int Limit { get; set; }
    public List<UiHistoryItem> Items { get; set; } = new();
}

internal sealed class UiWorkspaceResponse
{
    public int CollectionCount { get; set; }
    public int ChainCount { get; set; }
    public bool SafeMode { get; set; }
    public List<string> EnvironmentNames { get; set; } = new();
    public List<string> CollectionNames { get; set; } = new();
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
    public string? TlsProtocol { get; set; }
    public long ElapsedMs { get; set; }
    public string? ContentType { get; set; }
    public long BodyBytes { get; set; }
    public bool BodyTruncated { get; set; }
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
    public bool LightTheme { get; set; }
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
    public string Url { get; set; } = "";
    public string SealSvg { get; set; } = "";
    public string SealSvgDark { get; set; } = "";
    public string SealSvgLight { get; set; } = "";
    public string? ReportId { get; set; }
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
    public string? ReportId { get; set; }
    public List<UiAuditFindingItem> Findings { get; set; } = new();
}

internal sealed class UiBenchRequest
{
    public string? Url { get; set; }
    public string? CertThumbprint { get; set; }
    public int Count { get; set; } = 50;
    public int Concurrency { get; set; } = 4;
    public int Streams { get; set; } = 1;
    public int PipelineDepth { get; set; } = 1;
    public bool RawEngine { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiBenchBucketItem
{
    public double LowerMs { get; set; }
    public double UpperMs { get; set; }
    public long Count { get; set; }
}

internal sealed class UiBenchCountItem
{
    public string Key { get; set; } = "";
    public int Count { get; set; }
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
    public double P95Ms { get; set; }
    public double P99Ms { get; set; }
    public double P999Ms { get; set; }
    public double MaxMs { get; set; }
    public int ClosedByServer { get; set; }
    public string? ReportId { get; set; }
    public List<UiBenchBucketItem> Buckets { get; set; } = new();
    public List<UiBenchCountItem> StatusCounts { get; set; } = new();
    public List<UiBenchCountItem> ErrorCounts { get; set; } = new();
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

internal sealed class UiReportHtmlRowInput
{
    public string? StatusToken { get; set; }
    public bool Passed { get; set; }
    public string? FilterBucket { get; set; }
    public List<string>? Cells { get; set; }
    public string? Detail { get; set; }
}

internal sealed class UiReportHtmlRequest
{
    public string? ReportId { get; set; }
    public string? Kind { get; set; }
    public string? Title { get; set; }
    public string? Subtitle { get; set; }
    public List<string>? Columns { get; set; }
    public List<UiReportHtmlRowInput>? Rows { get; set; }
}

internal sealed class UiReportHtmlResponse
{
    public string FileName { get; set; } = "certapi-report.html";
    public string Html { get; set; } = "";
}

internal sealed class UiChainStepSummary
{
    public int Number { get; set; }
    public string RequestId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Method { get; set; } = "";
    public string Url { get; set; } = "";
    public bool StopOnFailure { get; set; }
    public bool Missing { get; set; }
}

internal sealed class UiChainItem
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string? EnvironmentName { get; set; }
    public List<UiChainStepSummary> Steps { get; set; } = new();
}

internal sealed class UiChainsListResponse
{
    public List<UiChainItem> Chains { get; set; } = new();
}

internal sealed class UiChainRunRequest
{
    public string? Name { get; set; }
    public string? EnvironmentName { get; set; }
    public string? CertThumbprint { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiChainStepAssertion
{
    public string Description { get; set; } = "";
    public bool Passed { get; set; }
    public string? Actual { get; set; }
}

internal sealed class UiChainStepCapture
{
    public string Variable { get; set; } = "";
    public bool Ok { get; set; }
    public string? Error { get; set; }
}

internal sealed class UiChainStepOutcome
{
    public string Label { get; set; } = "";
    public string Method { get; set; } = "";
    public string Url { get; set; } = "";
    public int? StatusCode { get; set; }
    public long ElapsedMs { get; set; }
    public bool Passed { get; set; }
    public string? Error { get; set; }
    public string? BodyPreview { get; set; }
    public List<UiChainStepAssertion> Assertions { get; set; } = new();
    public List<UiChainStepCapture> Captures { get; set; } = new();
}

internal sealed class UiChainRunResponse
{
    public string ChainName { get; set; } = "";
    public int Passed { get; set; }
    public int Failed { get; set; }
    public long ElapsedMs { get; set; }
    public string? ReportId { get; set; }
    public List<UiChainStepOutcome> Steps { get; set; } = new();
    public List<string> Skipped { get; set; } = new();
}

internal sealed class UiInspectRequest
{
    public string? Text { get; set; }
    public string? Type { get; set; }
}

internal sealed class UiInspectFieldItem
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

internal sealed class UiAsn1NodeItem
{
    public int Depth { get; set; }
    public string Tag { get; set; } = "";
    public int Length { get; set; }
    public string? Value { get; set; }
}

internal sealed class UiInspectResponse
{
    public string Kind { get; set; } = "";
    public string Summary { get; set; } = "";
    public bool SignatureVerified { get; set; }
    public List<UiInspectFieldItem> Fields { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public List<UiAsn1NodeItem>? Asn1Tree { get; set; }
    public string? RawJson { get; set; }
}

internal sealed class UiCertHealthRequest
{
    public List<string>? Urls { get; set; }
    public bool? IncludeStore { get; set; }
    public string? CertThumbprint { get; set; }
    public bool CheckRevocation { get; set; }
    public int? WarnDays { get; set; }
    public int? FailDays { get; set; }
    public int? Concurrency { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiCertHealthItem
{
    public string Source { get; set; } = "";
    public string Name { get; set; } = "";
    public string Status { get; set; } = "";
    public string? Subject { get; set; }
    public string? Issuer { get; set; }
    public string? Thumbprint { get; set; }
    public string? NotAfterUtc { get; set; }
    public double? DaysRemaining { get; set; }
    public bool Trusted { get; set; }
    public bool Revoked { get; set; }
    public string? Protocol { get; set; }
    public string Detail { get; set; } = "";
}

internal sealed class UiCertHealthResponse
{
    public string CheckedUtc { get; set; } = "";
    public int WarnDays { get; set; }
    public int FailDays { get; set; }
    public int OkCount { get; set; }
    public int WarnCount { get; set; }
    public int FailCount { get; set; }
    public bool AllHealthy { get; set; }
    public string? ReportId { get; set; }
    public List<UiCertHealthItem> Items { get; set; } = new();
}

internal sealed class UiGraphQlIntrospectRequest
{
    public string? Url { get; set; }
    public string? CertThumbprint { get; set; }
    public List<UiHeaderItem>? Headers { get; set; }
    public bool Insecure { get; set; }
    public bool NoProxy { get; set; }
}

internal sealed class UiGraphQlIntrospectResponse
{
    public int? StatusCode { get; set; }
    public long ElapsedMs { get; set; }
    public string? Summary { get; set; }
    public string? Sdl { get; set; }
    public string? RawJson { get; set; }
    public bool HasGraphQlErrors { get; set; }
    public string? Error { get; set; }
}

internal sealed class UiGraphQlQueryRequest
{
    public string? Url { get; set; }
    public string? Query { get; set; }
    public string? VariablesJson { get; set; }
    public string? OperationName { get; set; }
    public string? CertThumbprint { get; set; }
    public List<UiHeaderItem>? Headers { get; set; }
    public bool Insecure { get; set; }
    public bool NoProxy { get; set; }
}

internal sealed class UiGraphQlQueryResponse
{
    public int? StatusCode { get; set; }
    public string? ReasonPhrase { get; set; }
    public string? TlsProtocol { get; set; }
    public long ElapsedMs { get; set; }
    public string? ContentType { get; set; }
    public long BodyBytes { get; set; }
    public bool BodyTruncated { get; set; }
    public string? Body { get; set; }
    public bool HasGraphQlErrors { get; set; }
    public List<UiHeaderItem> Headers { get; set; } = new();
    public string? Error { get; set; }
}

internal sealed class UiDiffEnvRequest
{
    public string? LeftName { get; set; }
    public string? LeftBaseUrl { get; set; }
    public string? LeftEnv { get; set; }
    public string? RightName { get; set; }
    public string? RightBaseUrl { get; set; }
    public string? RightEnv { get; set; }
    public string? Collection { get; set; }
    public List<string>? Paths { get; set; }
    public bool IncludeMutations { get; set; }
    public string? Origin { get; set; }
    public int? Samples { get; set; }
    public int? Concurrency { get; set; }
    public List<string>? IgnorePaths { get; set; }
    public List<string>? IgnoreHeaders { get; set; }
    public string? CertThumbprint { get; set; }
    public bool Insecure { get; set; }
}

internal sealed class UiDiffFindingItem
{
    public string Severity { get; set; } = "";
    public string Category { get; set; } = "";
    public string Message { get; set; } = "";
    public string? Path { get; set; }
    public string? LeftValue { get; set; }
    public string? RightValue { get; set; }
}

internal sealed class UiDiffOperationItem
{
    public string Name { get; set; } = "";
    public string Method { get; set; } = "";
    public string LeftUrl { get; set; } = "";
    public string RightUrl { get; set; } = "";
    public bool Skipped { get; set; }
    public string? SkipReason { get; set; }
    public string HighestSeverity { get; set; } = "none";
    public int? LeftStatus { get; set; }
    public int? RightStatus { get; set; }
    public string? LeftTlsProtocol { get; set; }
    public string? RightTlsProtocol { get; set; }
    public string? LeftError { get; set; }
    public string? RightError { get; set; }
    public double LeftP50Ms { get; set; }
    public double LeftP99Ms { get; set; }
    public double RightP50Ms { get; set; }
    public double RightP99Ms { get; set; }
    public int Samples { get; set; }
    public List<UiDiffFindingItem> Findings { get; set; } = new();
}

internal sealed class UiDiffEnvResponse
{
    public string LeftName { get; set; } = "";
    public string RightName { get; set; } = "";
    public int TotalOperations { get; set; }
    public int ComparedCount { get; set; }
    public int SkippedCount { get; set; }
    public int ParityCount { get; set; }
    public int BreakingCount { get; set; }
    public int WarningCount { get; set; }
    public int InfoCount { get; set; }
    public double ElapsedMs { get; set; }
    public string? ReportId { get; set; }
    public List<UiDiffOperationItem> Operations { get; set; } = new();
}

[JsonSerializable(typeof(UiAuthRequest))]
[JsonSerializable(typeof(UiAuthResponse))]
[JsonSerializable(typeof(UiErrorResponse))]
[JsonSerializable(typeof(UiCertsResponse))]
[JsonSerializable(typeof(UiWorkspaceResponse))]
[JsonSerializable(typeof(UiHistorySearchResponse))]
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
[JsonSerializable(typeof(UiReportHtmlRequest))]
[JsonSerializable(typeof(UiReportHtmlResponse))]
[JsonSerializable(typeof(UiChainsListResponse))]
[JsonSerializable(typeof(UiChainRunRequest))]
[JsonSerializable(typeof(UiChainRunResponse))]
[JsonSerializable(typeof(UiInspectRequest))]
[JsonSerializable(typeof(UiInspectResponse))]
[JsonSerializable(typeof(UiCertHealthRequest))]
[JsonSerializable(typeof(UiCertHealthResponse))]
[JsonSerializable(typeof(UiGraphQlIntrospectRequest))]
[JsonSerializable(typeof(UiGraphQlIntrospectResponse))]
[JsonSerializable(typeof(UiGraphQlQueryRequest))]
[JsonSerializable(typeof(UiGraphQlQueryResponse))]
[JsonSerializable(typeof(UiDiffEnvRequest))]
[JsonSerializable(typeof(UiDiffEnvResponse))]
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal sealed partial class UiJsonContext : JsonSerializerContext { }

/// <summary>Hardened loopback-only embedded workbench server for <c>certapi ui</c>. Serves the
/// self-hosted Cyclorama Dawn v2.3.2 SPA and local JSON API with strict Host/Origin/Sec-Fetch-Site
/// checks, zero CORS/PNA headers, strict CSP, and two-stage one-time bootstrap-token → HttpOnly
/// cookie + CSRF token session binding.</summary>
public sealed class LocalUiServer : IAsyncDisposable
{
    private const int MaxHeaderBytes = 32 * 1024;
    private const int MaxBodyBytes = 2 * 1024 * 1024;
    private const int MaxResponsePreviewBytes = 512 * 1024;
    private const int MaxConcurrentConnections = 64;
    private const string CspHeader =
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

    private static readonly Dictionary<string, (string Resource, string ContentType, string CacheControl)> StaticAssets =
        new(StringComparer.Ordinal)
        {
            ["/"] = ("ApiTester.Core.Ui.index.html", "text/html; charset=utf-8", "no-store"),
            ["/app.css"] = ("ApiTester.Core.Ui.app.css", "text/css; charset=utf-8", "no-cache"),
            ["/app.js"] = ("ApiTester.Core.Ui.app.js", "application/javascript; charset=utf-8", "no-cache"),
            ["/rfs.css"] = ("ApiTester.Core.Ui.rfs.css", "text/css; charset=utf-8", "no-cache"),
            ["/rfs-components.css"] = ("ApiTester.Core.Ui.rfs-components.css", "text/css; charset=utf-8", "no-cache"),
            ["/rfs-icons.svg"] = ("ApiTester.Core.Ui.rfs-icons.svg", "image/svg+xml", "public, max-age=3600"),
            ["/icon.svg"] = ("ApiTester.Core.Ui.icon.svg", "image/svg+xml", "public, max-age=3600"),
            ["/fonts/albert-sans-latin.woff2"] = ("ApiTester.Core.Ui.fonts.albert-sans-latin.woff2", "font/woff2", "public, max-age=86400"),
            ["/fonts/albert-sans-latin-ext.woff2"] = ("ApiTester.Core.Ui.fonts.albert-sans-latin-ext.woff2", "font/woff2", "public, max-age=86400"),
            ["/fonts/azeret-mono-latin.woff2"] = ("ApiTester.Core.Ui.fonts.azeret-mono-latin.woff2", "font/woff2", "public, max-age=86400"),
            ["/fonts/azeret-mono-latin-ext.woff2"] = ("ApiTester.Core.Ui.fonts.azeret-mono-latin-ext.woff2", "font/woff2", "public, max-age=86400"),
            ["/fonts/big-shoulders-stencil-latin.woff2"] = ("ApiTester.Core.Ui.fonts.big-shoulders-stencil-latin.woff2", "font/woff2", "public, max-age=86400"),
            ["/fonts/big-shoulders-stencil-latin-ext.woff2"] = ("ApiTester.Core.Ui.fonts.big-shoulders-stencil-latin-ext.woff2", "font/woff2", "public, max-age=86400"),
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
    private readonly SemaphoreSlim _benchGate = new(1, 1);
    private readonly SemaphoreSlim _chainGate = new(1, 1);
    private readonly SemaphoreSlim _radarGate = new(1, 1);
    private readonly SemaphoreSlim _driftGate = new(1, 1);
    private readonly ConcurrentDictionary<Task, byte> _activeConnections = new();
    private readonly object _workspaceLock = new();
    private DateTime _legacyHistoryCheckUtc;
    private long _legacyHistoryCheckLen = -1;
    private bool _hasLegacyHistory;
    private readonly object _reportCacheLock = new();
    private readonly LinkedList<(string Id, string Kind, string FileName, Func<string> RenderHtml)> _reportRing = new();
    private readonly Dictionary<string, LinkedListNode<(string Id, string Kind, string FileName, Func<string> RenderHtml)>> _reportById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _latestReportByKind = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxCachedReports = 16;
    private readonly WorkspaceWal _wal;
    private readonly Task _acceptLoop;
    private int _bootstrapConsumed;
    private int _disposed;

    public int Port { get; }
    public string BootstrapToken { get; }
    public string BaseUrl => $"http://127.0.0.1:{Port}";
    public string LaunchUrl => $"{BaseUrl}/#token={BootstrapToken}";
    internal string SessionCookieName { get; }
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
        _wal = WorkspaceWal.ForWorkspace(_options.WorkspacePath);

        BootstrapToken = NewToken();
        SessionCookieValue = NewToken();
        CsrfTokenValue = NewToken();
        _bootstrapTokenBytes = Encoding.ASCII.GetBytes(BootstrapToken);
        _sessionCookieBytes = Encoding.ASCII.GetBytes(SessionCookieValue);
        _csrfTokenBytes = Encoding.ASCII.GetBytes(CsrfTokenValue);

        _listener = new TcpListener(IPAddress.Loopback, _options.Port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        SessionCookieName = $"certapi_session_{Port}";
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

            Task? connTask = null;
            connTask = Task.Run(async () =>
            {
                try { await HandleConnectionAsync(client).ConfigureAwait(false); }
                catch { /* swallow per-connection socket faults */ }
                finally
                {
                    try { client.Dispose(); } catch { }
                    try { _concurrency.Release(); } catch (ObjectDisposedException) { }
                    if (connTask is not null) _activeConnections.TryRemove(connTask, out _);
                }
            });
            _activeConnections[connTask] = 0;
            if (connTask.IsCompleted) _activeConnections.TryRemove(connTask, out _);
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
            await WriteJsonErrorAsync(stream, errStatus, parsed.ErrorMessage ?? "Bad request.", readCts.Token).ConfigureAwait(false);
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

            using var apiCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            apiCts.CancelAfter(TimeSpan.FromSeconds(120));
            await HandleApiAsync(stream, parsed, apiCts.Token).ConfigureAwait(false);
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

        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        writeCts.CancelAfter(TimeSpan.FromSeconds(30));
        bool isHead = parsed.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        await WriteResponseAsync(stream, 200, asset.ContentType, bytes, asset.CacheControl,
            extraHeaders: null, headOnly: isHead, writeCts.Token).ConfigureAwait(false);
    }

    private bool IsAllowedHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string h = host.Trim();
        if (h.Equals($"127.0.0.1:{Port}", StringComparison.OrdinalIgnoreCase) ||
            h.Equals($"localhost:{Port}", StringComparison.OrdinalIgnoreCase))
            return true;
        return Port == 80 &&
               (h.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                h.Equals("localhost", StringComparison.OrdinalIgnoreCase));
    }

    private bool IsAllowedOrigin(string origin)
    {
        string o = origin.Trim();
        if (o.Equals($"http://127.0.0.1:{Port}", StringComparison.OrdinalIgnoreCase) ||
            o.Equals($"http://localhost:{Port}", StringComparison.OrdinalIgnoreCase))
            return true;
        return Port == 80 &&
               (o.Equals("http://127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                o.Equals("http://localhost", StringComparison.OrdinalIgnoreCase));
    }

    private bool HasValidSessionCookie(ParsedHttpRequest req)
    {
        if (!req.Headers.TryGetValue("cookie", out var cookieHeader) || string.IsNullOrEmpty(cookieHeader))
            return false;
        foreach (var part in cookieHeader.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq <= 0) continue;
            if (part[..eq].Trim().Equals(SessionCookieName, StringComparison.Ordinal) &&
                FixedEquals(part[(eq + 1)..].Trim(), _sessionCookieBytes))
                return true;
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
                    if (Interlocked.CompareExchange(ref _bootstrapConsumed, 1, 0) != 0)
                    {
                        await WriteJsonErrorAsync(stream, 401, "Bootstrap token has already been used.", ct).ConfigureAwait(false);
                        return;
                    }
                    string cookie = $"Set-Cookie: {SessionCookieName}={SessionCookieValue}; HttpOnly; SameSite=Strict; Path=/api\r\n";
                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
                        new UiAuthResponse { CsrfToken = CsrfTokenValue }, UiJsonContext.Default.UiAuthResponse);
                    await WriteJsonAsync(stream, 200, payload, cookie, ct).ConfigureAwait(false);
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
                    await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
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
                case "/api/workspace/history" when req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase):
                    await HandleSearchHistoryAsync(stream, req, ct).ConfigureAwait(false);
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
                case "/api/report/html" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleReportHtmlAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/audit" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleAuditAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/bench" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleBenchAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/chains" when req.Method.Equals("GET", StringComparison.OrdinalIgnoreCase):
                    await HandleListChainsAsync(stream, ct).ConfigureAwait(false);
                    return;
                case "/api/chains/run" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleRunChainAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/inspect" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleInspectAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/certs/health" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleCertHealthAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/graphql/introspect" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleGraphQlIntrospectAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/graphql/query" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleGraphQlQueryAsync(stream, req, ct).ConfigureAwait(false);
                    return;
                case "/api/diff-env" when req.Method.Equals("POST", StringComparison.OrdinalIgnoreCase):
                    await HandleDiffEnvAsync(stream, req, ct).ConfigureAwait(false);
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
        catch (FormatException ex)
        {
            await WriteJsonErrorAsync(stream, 400, ex.Message, ct).ConfigureAwait(false);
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
        catch (TimeoutException ex)
        {
            await WriteJsonErrorAsync(stream, 503, ex.Message, ct).ConfigureAwait(false);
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
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private static readonly UnavailableSecretProtector RedactedWalProtector = new();

    private static DateTime ToUtc(DateTime dt) => dt.Kind switch
    {
        DateTimeKind.Utc => dt,
        DateTimeKind.Local => dt.ToUniversalTime(),
        _ => DateTime.SpecifyKind(dt, DateTimeKind.Utc)
    };

    private async Task HandleGetWorkspaceAsync(Stream stream, CancellationToken ct)
    {
        UiWorkspaceResponse resp;
        lock (_workspaceLock)
        {
            // PeekFrom reads collection counts and legacy history metadata without invoking LSASS DPAPI;
            // WorkspaceWal.ReadRecentIndex reads only .history.idx with zero WAL body reads or DPAPI.
            AppState state = WorkspaceStore.Exists(_options.WorkspacePath)
                ? WorkspaceStore.PeekFrom(_options.WorkspacePath)
                : new AppState();
            var walRecent = _wal.ReadRecentIndex(50);

            var combined = new List<(DateTime Utc, int Order, UiHistoryItem Item)>(walRecent.Count + Math.Min(state.History.Count, 50));
            int seq = 0;
            foreach (var w in walRecent)
            {
                combined.Add((w.TimestampUtc, seq++, new UiHistoryItem
                {
                    TimestampUtc = w.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                    Method = w.Method ?? "",
                    Url = MarkdownSecrets.RedactUrl(w.Url ?? ""),
                    StatusCode = w.StatusCode,
                    ElapsedMs = w.ElapsedMs
                }));
            }
            foreach (var h in state.History.Take(50))
            {
                DateTime utc = ToUtc(h.Timestamp);
                combined.Add((utc, seq++, new UiHistoryItem
                {
                    TimestampUtc = utc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                    Method = h.Method ?? "",
                    Url = MarkdownSecrets.RedactUrl(h.EffectiveUrl),
                    StatusCode = h.StatusCode,
                    ElapsedMs = h.Response?.ElapsedMs ?? 0
                }));
            }

            combined.Sort((a, b) =>
            {
                int cmp = b.Utc.CompareTo(a.Utc);
                return cmp != 0 ? cmp : a.Order.CompareTo(b.Order);
            });

            var seen = new HashSet<(long Ticks, string Method, string Url, int? Status)>();
            var merged = new List<UiHistoryItem>(50);
            foreach (var entry in combined)
            {
                if (merged.Count >= 50) break;
                if (seen.Add((entry.Utc.Ticks, entry.Item.Method, entry.Item.Url, entry.Item.StatusCode)))
                    merged.Add(entry.Item);
            }

            resp = new UiWorkspaceResponse
            {
                CollectionCount = state.Collections.Count,
                ChainCount = state.Chains.Count,
                SafeMode = _options.SafeMode,
                EnvironmentNames = state.Environments.Select(e => e.Name).Where(n => !string.IsNullOrWhiteSpace(n)).ToList(),
                CollectionNames = state.Collections.Select(c => RedactDisplayText(c.Name)).Where(n => !string.IsNullOrWhiteSpace(n)).ToList(),
                History = merged
            };
        }
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiWorkspaceResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleSearchHistoryAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        req.Query.TryGetValue("q", out var qRaw);
        string q = (qRaw ?? "").Trim();
        int offset = 0;
        int limit = 50;
        if (req.Query.TryGetValue("offset", out var offRaw) && !string.IsNullOrWhiteSpace(offRaw))
        {
            if (!int.TryParse(offRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out offset) || offset < 0)
                throw new ArgumentException("Query parameter 'offset' must be a non-negative integer.");
        }
        if (req.Query.TryGetValue("limit", out var limRaw) && !string.IsNullOrWhiteSpace(limRaw))
        {
            if (!int.TryParse(limRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out limit) || limit < 1)
                throw new ArgumentException("Query parameter 'limit' must be a positive integer.");
        }
        limit = Math.Clamp(limit, 1, 200);

        UiHistorySearchResponse resp;
        lock (_workspaceLock)
        {
            AppState? legacyState = null;
            if (!Directory.Exists(_options.WorkspacePath) && File.Exists(_options.WorkspacePath))
            {
                var fi = new FileInfo(_options.WorkspacePath);
                bool unchanged = fi.LastWriteTimeUtc == _legacyHistoryCheckUtc && fi.Length == _legacyHistoryCheckLen;
                if (!unchanged || _hasLegacyHistory)
                {
                    var peeked = WorkspaceStore.PeekFrom(_options.WorkspacePath);
                    _legacyHistoryCheckUtc = fi.LastWriteTimeUtc;
                    _legacyHistoryCheckLen = fi.Length;
                    _hasLegacyHistory = peeked.History.Count > 0;
                    if (_hasLegacyHistory) legacyState = peeked;
                }
            }

            if (legacyState is null)
            {
                var (items, total) = _wal.SearchIndex(q, offset, limit);
                resp = new UiHistorySearchResponse
                {
                    Total = total,
                    Offset = offset,
                    Limit = limit,
                    Items = items.Select(w => new UiHistoryItem
                    {
                        TimestampUtc = w.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                        Method = w.Method ?? "",
                        Url = MarkdownSecrets.RedactUrl(w.Url ?? ""),
                        StatusCode = w.StatusCode,
                        ElapsedMs = w.ElapsedMs
                    }).ToList()
                };
            }
            else
            {
                var state = legacyState;
                bool all = q.Length == 0;
                static bool Matches(string query, bool matchAll, string method, string url, int? status) =>
                    matchAll ||
                    url.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    method.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    (status?.ToString(CultureInfo.InvariantCulture).Contains(query, StringComparison.Ordinal) ?? false);

                var walIndex = _wal.ReadIndex();
                var combined = new List<(DateTime Utc, int Order, UiHistoryItem Item)>(walIndex.Count + state.History.Count);
                int seq = 0;
                for (int i = walIndex.Count - 1; i >= 0; i--)
                {
                    var w = walIndex[i];
                    string rUrl = MarkdownSecrets.RedactUrl(w.Url ?? "");
                    if (!Matches(q, all, w.Method ?? "", rUrl, w.StatusCode)) continue;
                    combined.Add((w.TimestampUtc, seq++, new UiHistoryItem
                    {
                        TimestampUtc = w.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                        Method = w.Method ?? "",
                        Url = rUrl,
                        StatusCode = w.StatusCode,
                        ElapsedMs = w.ElapsedMs
                    }));
                }
                foreach (var h in state.History)
                {
                    string rUrl = MarkdownSecrets.RedactUrl(h.EffectiveUrl);
                    string method = h.Method ?? "";
                    if (!Matches(q, all, method, rUrl, h.StatusCode)) continue;
                    DateTime utc = ToUtc(h.Timestamp);
                    combined.Add((utc, seq++, new UiHistoryItem
                    {
                        TimestampUtc = utc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                        Method = method,
                        Url = rUrl,
                        StatusCode = h.StatusCode,
                        ElapsedMs = h.Response?.ElapsedMs ?? 0
                    }));
                }

                combined.Sort((a, b) =>
                {
                    int cmp = b.Utc.CompareTo(a.Utc);
                    return cmp != 0 ? cmp : a.Order.CompareTo(b.Order);
                });

                var seen = new HashSet<(long Ticks, string Method, string Url, int? Status)>();
                var page = new List<UiHistoryItem>(limit);
                int totalMatched = 0;
                foreach (var entry in combined)
                {
                    if (!seen.Add((entry.Utc.Ticks, entry.Item.Method, entry.Item.Url, entry.Item.StatusCode)))
                        continue;
                    if (totalMatched >= offset && page.Count < limit)
                        page.Add(entry.Item);
                    totalMatched++;
                }

                resp = new UiHistorySearchResponse
                {
                    Total = totalMatched,
                    Offset = offset,
                    Limit = limit,
                    Items = page
                };
            }
        }

        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiHistorySearchResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleClearHistoryAsync(Stream stream, CancellationToken ct)
    {
        if (_options.SafeMode)
        {
            await WriteJsonErrorAsync(stream, 403, SafeModePolicy.DescribeBlockedAction("DELETE /api/workspace/history"), ct).ConfigureAwait(false);
            return;
        }
        lock (_workspaceLock)
        {
            // Strict lock hierarchy: StateLock -> WalLock.
            WorkspaceStore.RunWithLock(_options.WorkspacePath, () =>
            {
                if (WorkspaceStore.Exists(_options.WorkspacePath))
                {
                    // Validate/peek first so a corrupt workspace throws instead of clearing or clobbering.
                    var peeked = WorkspaceStore.PeekFrom(_options.WorkspacePath);
                    if (peeked.History.Count > 0)
                    {
                        var state = WorkspaceStore.LoadFrom(_options.WorkspacePath);
                        state.History.Clear();
                        WorkspaceStore.SaveTo(state, _options.WorkspacePath);
                    }
                }
                _wal.Clear();
                _legacyHistoryCheckLen = -1;
                _hasLegacyHistory = false;
            });
        }
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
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
        if (_options.SafeMode && SafeModePolicy.DescribeHttpBlock(methodName) is { } safeBlock)
        {
            await WriteJsonErrorAsync(stream, 403, safeBlock, ct).ConfigureAwait(false);
            return;
        }

        var headers = ParseValidatedUiHeaders(input.Headers, out string? explicitContentType);

        using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
            ? _findCert(input.CertThumbprint.Trim())
              ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' was not found in the Windows certificate store.")
            : null;

        HttpVersionMode versionMode = ParseHttpVersion(input.HttpVersion);
        var transport = new TransportOptions
        {
            Version = versionMode,
            IgnoreServerCertificateErrors = input.Insecure,
            Proxy = input.NoProxy ? ProxyMode.None : ProxyMode.System,
            MaxResponseBytes = MaxResponsePreviewBytes
        };

        var apiReq = new ApiRequest
        {
            Method = new HttpMethod(methodName),
            Url = url,
            Headers = headers,
            Body = string.IsNullOrEmpty(input.Body) ? null : input.Body,
            ContentType = explicitContentType ?? (string.IsNullOrEmpty(input.Body) ? null : "application/json")
        };

        var response = await _client.SendAsync(apiReq, cert, transport, cancellationToken: ct).ConfigureAwait(false);
        RecordRedactedHistory(methodName, url, response);

        string? bodyText = null;
        if (response.Body.Length > 0)
        {
            int take = Math.Min(response.Body.Length, MaxResponsePreviewBytes);
            bodyText = Encoding.UTF8.GetString(response.Body, 0, take);
            if (response.BodyTruncated || response.Body.Length > take)
                bodyText += "\n... (truncated preview)";
        }

        var resp = new UiSendResponse
        {
            StatusCode = response.StatusCode,
            ReasonPhrase = response.ReasonPhrase,
            HttpVersion = FormatHttpVersion(versionMode),
            TlsProtocol = response.Connection?.TlsProtocol,
            ElapsedMs = (long)Math.Round(response.Elapsed.TotalMilliseconds),
            ContentType = response.ContentType,
            BodyBytes = response.BodyLength,
            BodyTruncated = response.BodyTruncated,
            Body = bodyText,
            Headers = response.Headers.Select(h => new UiHeaderItem { Name = h.Key, Value = h.Value }).ToList(),
            Error = response.Error?.Message
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiSendResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleDoctorAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiDoctorRequest)
            ?? throw new ArgumentException("Doctor payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Doctor target URL must be an absolute http:// or https:// URL.");
        if (input.Http3 && input.IncludeJa4)
            throw new ArgumentException("Cannot combine includeJa4 with http3 (QUIC/UDP).");

        using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
            ? _findCert(input.CertThumbprint.Trim())
              ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
            : null;

        var storeInfos = _listCerts(true);
        var storeCerts = storeInfos.Where(c => c.Certificate is not null).Select(c => c.Certificate!).ToList();
        var options = new TransportOptions
        {
            IgnoreServerCertificateErrors = input.Insecure,
            Version = input.Http3 ? HttpVersionMode.Http3 : HttpVersionMode.Auto,
            Proxy = input.Http3 ? ProxyMode.None : ProxyMode.System
        };

        DoctorReport report;
        try
        {
            report = await ConnectionDoctor.RunAsync(
                url, cert, storeCerts, options, probe: null, ct,
                includeJa4: input.IncludeJa4,
                probePostQuantum: !_options.SafeMode)
                .ConfigureAwait(false);
        }
        finally
        {
            foreach (var c in storeCerts) c.Dispose();
        }

        string sealDark = DoctorSealSvg.Render(report, lightTheme: false, size: 320);
        string sealLight = DoctorSealSvg.Render(report, lightTheme: true, size: 320);
        string reportId = CacheReport("doctor", "certapi-doctor-report.html", () => HtmlReportBuilder.RenderDoctor(report));

        var resp = new UiDoctorResponse
        {
            Ok = report.Ok,
            Url = MarkdownSecrets.RedactUrl(report.Url),
            SealSvg = input.LightTheme ? sealLight : sealDark,
            SealSvgDark = sealDark,
            SealSvgLight = sealLight,
            ReportId = reportId,
            Stages = report.Stages.Select(s => new UiDoctorStageItem
            {
                Name = s.Name,
                Passed = s.Ok,
                ElapsedMs = (long)Math.Round(s.Elapsed.TotalMilliseconds),
                Summary = s.Name.Equals("url", StringComparison.OrdinalIgnoreCase)
                    ? MarkdownSecrets.RedactUrl(s.Summary)
                    : HtmlReportBuilder.RedactFreeText(s.Summary),
                Details = s.Detail.Select(HtmlReportBuilder.RedactFreeText).ToList(),
                Advice = s.Advice is null ? null : HtmlReportBuilder.RedactFreeText(s.Advice)
            }).ToList()
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiDoctorResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleReportHtmlAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiReportHtmlRequest)
            ?? throw new ArgumentException("HTML report payload is required.");

        string fileName;
        string html;

        if (!string.IsNullOrWhiteSpace(input.ReportId))
        {
            if (!TryGetCachedReport(input.ReportId.Trim(), out fileName, out var render))
                throw new KeyNotFoundException($"Report '{input.ReportId}' was not found or has expired from the session cache.");
            html = render();
        }
        else if (string.Equals(input.Kind?.Trim(), "custom", StringComparison.OrdinalIgnoreCase))
        {
            string title = string.IsNullOrWhiteSpace(input.Title) ? "Certapi Diagnostic Report" : input.Title.Trim();
            string subtitle = (input.Subtitle ?? "").Trim();
            var rawCols = input.Columns is { Count: > 0 } ? input.Columns.Take(12).ToList() : new List<string> { "Status", "Item", "Detail" };
            var rawRows = input.Rows ?? new List<UiReportHtmlRowInput>();
            if (rawRows.Count > 200)
                throw new ArgumentException("Custom HTML reports accept at most 200 rows.");
            var rows = rawRows.Select(r => new HtmlReportRow(
                StatusToken: string.IsNullOrWhiteSpace(r.StatusToken) ? (r.Passed ? "[ok]" : "[x]") : r.StatusToken.Trim(),
                Passed: r.Passed,
                FilterBucket: string.IsNullOrWhiteSpace(r.FilterBucket) ? (r.Passed ? "pass" : "fail") : r.FilterBucket.Trim(),
                Cells: (r.Cells ?? new List<string>()).Take(12).ToList(),
                Detail: r.Detail)).ToList();
            int passCount = rows.Count(r => r.Passed);
            int failCount = rows.Count - passCount;
            var cards = new List<(string Label, string Value, string Tone)>
            {
                ("Rows", rows.Count.ToString(CultureInfo.InvariantCulture), ""),
                ("Passed", passCount.ToString(CultureInfo.InvariantCulture), "is-ok"),
                ("Failed", failCount.ToString(CultureInfo.InvariantCulture), failCount > 0 ? "is-fail" : "is-ok")
            };
            fileName = "certapi-custom-report.html";
            html = HtmlReportBuilder.RenderCustom(title, subtitle, cards, rawCols, rows);
        }
        else if (!string.IsNullOrWhiteSpace(input.Kind))
        {
            if (!TryGetLatestCachedReport(input.Kind.Trim(), out fileName, out var render))
                throw new KeyNotFoundException($"No '{input.Kind}' report has been generated in this session yet.");
            html = render();
        }
        else
        {
            throw new ArgumentException("Provide either 'reportId' or 'kind' (doctor, audit, bench, certs-health, diff-env, chain, custom).");
        }

        // Always return JSON so untrusted HTML is never served same-origin under the /api HttpOnly session cookie.
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
            new UiReportHtmlResponse { FileName = fileName, Html = html },
            UiJsonContext.Default.UiReportHtmlResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleAuditAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiAuditRequest)
            ?? throw new ArgumentException("Audit payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Audit target URL must be an absolute http:// or https:// URL.");

        using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
            ? _findCert(input.CertThumbprint.Trim())
              ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
            : null;

        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = input.Insecure,
            Retries = 0,
            MaxResponseBytes = MaxResponsePreviewBytes
        };
        if (_options.SafeMode && input.ProbePq)
        {
            await WriteJsonErrorAsync(stream, 403, SafeModePolicy.DescribeBlockedAction("audit Post-Quantum active probe"), ct).ConfigureAwait(false);
            return;
        }
        var auditOpts = new SecurityAuditOptions(
            ProbeLegacyTls: !_options.SafeMode,
            ProbePostQuantum: input.ProbePq,
            SafeMode: _options.SafeMode);

        var report = await SecurityAudit.RunAsync(_client, new ApiRequest { Method = HttpMethod.Get, Url = url },
            cert, transport, auditOpts, trustServerCertificate: null, ct).ConfigureAwait(false);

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

        string reportId = CacheReport("audit", "certapi-audit-report.html", () => HtmlReportBuilder.RenderAudit(report));

        var resp = new UiAuditResponse
        {
            Grade = grade,
            Score = score,
            BaselineStatus = report.BaselineStatus,
            TlsProtocol = report.TlsProtocol,
            ReportId = reportId,
            Findings = report.Findings.Select(f => new UiAuditFindingItem
            {
                RuleId = f.RuleId,
                Title = f.Title,
                Severity = f.Severity.ToString(),
                Detail = HtmlReportBuilder.RedactFreeText(f.Detail),
                Recommendation = HtmlReportBuilder.RedactFreeText(f.Recommendation ?? "")
            }).ToList()
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiAuditResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleBenchAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiBenchRequest)
            ?? throw new ArgumentException("Bench payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("Bench target URL must be an absolute http:// or https:// URL.");

        if (!_benchGate.Wait(0))
        {
            await WriteJsonErrorAsync(stream, 429, "A benchmark run is already in progress. Wait for it to finish.", ct).ConfigureAwait(false);
            return;
        }

        try
        {
            using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
                ? _findCert(input.CertThumbprint.Trim())
                  ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
                : null;

            int count = Math.Clamp(input.Count <= 0 ? 50 : input.Count, 1, 5000);
            int concurrency = Math.Clamp(input.Concurrency <= 0 ? 4 : input.Concurrency, 1, 64);
            int streams = Math.Clamp(input.Streams <= 0 ? 1 : input.Streams, 1, 32);
            int pipelineDepth = Math.Clamp(input.PipelineDepth <= 0 ? 1 : input.PipelineDepth, 1, 64);
            if (pipelineDepth > 1 && streams > 1)
                throw new ArgumentException("Cannot combine pipelineDepth > 1 with HTTP/2 streams > 1.");

            bool useRaw = input.RawEngine || streams > 1 || pipelineDepth > 1;
            HttpVersionMode version = streams > 1
                ? HttpVersionMode.Http2
                : pipelineDepth > 1 ? HttpVersionMode.Http11 : HttpVersionMode.Auto;

            var transport = new TransportOptions
            {
                IgnoreServerCertificateErrors = input.Insecure,
                Retries = 0,
                Version = version
            };
            var opts = new BenchOptions(count, concurrency, UseRawEngine: useRaw, StreamsPerConnection: streams, PipelineDepth: pipelineDepth);
            using var benchCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            benchCts.CancelAfter(TimeSpan.FromSeconds(60));
            var result = await Bench.RunAsync(new ApiRequest { Method = HttpMethod.Get, Url = url },
                cert, transport, opts, progress: null, benchCts.Token).ConfigureAwait(false);

            double p95 = result.Histogram is { TotalCount: > 0 } h1 ? h1.PercentileMs(95) : result.P90Ms;
            double p999 = result.Histogram is { TotalCount: > 0 } h2 ? h2.PercentileMs(99.9) : result.P99Ms;
            var buckets = result.Histogram is { TotalCount: > 0 } h3
                ? h3.ToLinearBuckets(12).Select(b => new UiBenchBucketItem { LowerMs = b.LowerMs, UpperMs = b.UpperMs, Count = b.Count }).ToList()
                : new List<UiBenchBucketItem>();
            string reportId = CacheReport("bench", "certapi-bench-report.html", () => HtmlReportBuilder.RenderBench(result, "GET", url));

            var resp = new UiBenchResponse
            {
                Sent = result.Sent,
                Succeeded = result.Succeeded,
                Failed = result.Failed,
                RequestsPerSecond = result.RequestsPerSecond,
                MinMs = result.MinMs,
                P50Ms = result.P50Ms,
                P90Ms = result.P90Ms,
                P95Ms = p95,
                P99Ms = result.P99Ms,
                P999Ms = p999,
                MaxMs = result.MaxMs,
                ClosedByServer = result.ClosedByServer,
                ReportId = reportId,
                Buckets = buckets,
                StatusCounts = result.StatusCounts.OrderBy(kv => kv.Key)
                    .Select(kv => new UiBenchCountItem { Key = kv.Key.ToString(CultureInfo.InvariantCulture), Count = kv.Value }).ToList(),
                ErrorCounts = result.ErrorCounts.OrderByDescending(kv => kv.Value)
                    .Select(kv => new UiBenchCountItem { Key = kv.Key, Count = kv.Value }).ToList()
            };
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiBenchResponse);
            await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
        }
        finally
        {
            try { _benchGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task HandleListChainsAsync(Stream stream, CancellationToken ct)
    {
        var resp = new UiChainsListResponse();
        lock (_workspaceLock)
        {
            if (WorkspaceStore.Exists(_options.WorkspacePath))
            {
                var state = WorkspaceStore.PeekFrom(_options.WorkspacePath);
                foreach (var chain in state.Chains)
                {
                    var item = new UiChainItem
                    {
                        Id = chain.Id,
                        Name = chain.Name,
                        EnvironmentName = chain.EnvironmentName
                    };
                    for (int i = 0; i < chain.Steps.Count; i++)
                    {
                        var step = chain.Steps[i];
                        var node = FindCollectionRequestById(state.Collections, step.RequestId);
                        string rawUrl = node?.Request is { } r ? RequestUrl.Effective(r.BaseUrl, r.Path, r.EnabledParams()) : "";
                        item.Steps.Add(new UiChainStepSummary
                        {
                            Number = i + 1,
                            RequestId = step.RequestId,
                            Name = node is null ? "(missing request)" : RedactDisplayText(node.Name),
                            Method = node?.Request?.Method ?? "",
                            Url = MarkdownSecrets.RedactUrl(rawUrl),
                            StopOnFailure = step.StopOnFailure,
                            Missing = node is null
                        });
                    }
                    resp.Chains.Add(item);
                }
            }
        }
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiChainsListResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleRunChainAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiChainRunRequest)
            ?? throw new ArgumentException("Chain run payload is required.");
        string name = (input.Name ?? "").Trim();
        if (string.IsNullOrEmpty(name))
            throw new ArgumentException("Chain name (name) is required.");

        if (!_chainGate.Wait(0))
        {
            await WriteJsonErrorAsync(stream, 429, "A chain run is already in progress. Wait for it to finish.", ct).ConfigureAwait(false);
            return;
        }

        try
        {
            AppState state;
            lock (_workspaceLock)
            {
                if (!WorkspaceStore.Exists(_options.WorkspacePath))
                    throw new KeyNotFoundException("Workspace does not exist yet.");
                state = WorkspaceStore.LoadFrom(_options.WorkspacePath);
            }

            var chain = state.Chains.FirstOrDefault(c =>
                c.Name.Equals(name, StringComparison.OrdinalIgnoreCase) ||
                c.Id.Equals(name, StringComparison.OrdinalIgnoreCase))
                ?? throw new KeyNotFoundException($"No chain named '{name}' found in workspace.");

            IReadOnlyList<ResolvedChainStep> steps;
            try { steps = ChainRunner.Resolve(state, chain); }
            catch (ChainRunException ex) { throw new ArgumentException(ex.Message); }

            if (steps.Count > 50)
                throw new ArgumentException("Studio chain runner supports at most 50 steps per chain.");

            if (_options.SafeMode)
            {
                foreach (var st in steps)
                {
                    string m = st.Node.Request?.Method ?? "GET";
                    if (SafeModePolicy.DescribeHttpBlock(m) is { } block)
                    {
                        await WriteJsonErrorAsync(stream, 403, $"{RedactDisplayText(st.Label)}: {block}", ct).ConfigureAwait(false);
                        return;
                    }
                }
            }

            string? targetEnv;
            if (!string.IsNullOrWhiteSpace(input.EnvironmentName))
            {
                string requested = input.EnvironmentName.Trim();
                var namedEnv = state.Environments.FirstOrDefault(e =>
                    e.Name.Equals(requested, StringComparison.OrdinalIgnoreCase) ||
                    e.Id.Equals(requested, StringComparison.OrdinalIgnoreCase))
                    ?? throw new KeyNotFoundException($"Environment '{requested}' was not found in workspace.");
                state.ActiveEnvironmentId = namedEnv.Id;
                targetEnv = namedEnv.Name;
            }
            else
            {
                targetEnv = ChainRunner.PrepareCaptureEnvironment(state, chain);
            }

            using X509Certificate2? defaultCert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
                ? _findCert(input.CertThumbprint.Trim())
                  ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
                : null;

            var loadedCerts = new Dictionary<string, X509Certificate2?>(StringComparer.OrdinalIgnoreCase);
            X509Certificate2? FindAndTrackCert(string thumbprint)
            {
                if (loadedCerts.TryGetValue(thumbprint, out var cached)) return cached;
                var found = _findCert(thumbprint);
                loadedCerts[thumbprint] = found;
                return found;
            }

            ChainRunResult result;
            var sw = Stopwatch.StartNew();
            try
            {
                var ctx = new RequestRunContext
                {
                    State = state,
                    Client = _client,
                    Predicates = new TrustPredicates(state),
                    FindCertificate = FindAndTrackCert,
                    DefaultCertificate = defaultCert,
                    TransportOverride = input.Insecure ? (t => t with { IgnoreServerCertificateErrors = true }) : null
                };
                var vars = new RunVariables(() => BuildEnvironmentVariables(state, targetEnv ?? state.ActiveEnvironmentId, stripSecrets: false));

                using var chainCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                chainCts.CancelAfter(TimeSpan.FromSeconds(60));
                result = await ChainRunner.RunAsync(steps, ctx, vars, progress: null, chainCts.Token).ConfigureAwait(false);
            }
            finally
            {
                foreach (var c in loadedCerts.Values) c?.Dispose();
            }
            sw.Stop();

            var stepOutputs = new List<UiChainStepOutcome>(result.Steps.Count);
            var reportRows = new List<RunReportRow>(result.Steps.Count);
            foreach (var o in result.Steps)
            {
                string redactedLabel = RedactDisplayText(o.Label);
                string redactedUrl = MarkdownSecrets.RedactUrl(o.Url);
                string? redactedErr = o.Response.Error is null ? null : HtmlReportBuilder.RedactFreeText(o.Response.Error.Message);
                string? preview = null;
                if (o.Response.Body.Length > 0)
                {
                    int take = Math.Min(o.Response.Body.Length, 8192);
                    string rawText = Encoding.UTF8.GetString(o.Response.Body, 0, take);
                    string payloadRedacted = CassetteArchive.RedactTextPayload(rawText, o.Response.ContentType);
                    preview = HtmlReportBuilder.RedactFreeText(payloadRedacted);
                    if (o.Response.Body.Length > take) preview += "\n... (truncated preview)";
                }

                var assertions = (o.Assertions ?? Array.Empty<AssertionResult>())
                    .Select(a => new UiChainStepAssertion
                    {
                        Description = HtmlReportBuilder.RedactFreeText(a.Description),
                        Passed = a.Passed,
                        Actual = a.Actual is null ? null : HtmlReportBuilder.RedactFreeText(a.Actual)
                    }).ToList();

                // Variable names + ok/error ONLY — never emit captured secret values.
                var captures = o.Captures.Select(c => new UiChainStepCapture
                {
                    Variable = c.Variable,
                    Ok = c.Ok,
                    Error = c.Error is null ? null : HtmlReportBuilder.RedactFreeText(c.Error)
                }).ToList();

                stepOutputs.Add(new UiChainStepOutcome
                {
                    Label = redactedLabel,
                    Method = o.Request.Method,
                    Url = redactedUrl,
                    StatusCode = o.Response.StatusCode,
                    ElapsedMs = (long)Math.Round(o.Response.Elapsed.TotalMilliseconds),
                    Passed = o.Passed,
                    Error = redactedErr,
                    BodyPreview = preview,
                    Assertions = assertions,
                    Captures = captures
                });

                reportRows.Add(new RunReportRow(
                    redactedLabel, o.Request.Method, redactedUrl, o.Response.StatusCode,
                    o.Response.Elapsed, o.Response.BodyLength, o.Passed,
                    o.Assertions ?? Array.Empty<AssertionResult>(), redactedErr, o.Captures));
            }

            var redactedSkipped = result.SkippedLabels.Select(RedactDisplayText).ToList();
            var runReport = new RunReport(chain.Name, reportRows, redactedSkipped, sw.Elapsed);
            string reportId = CacheReport("chain", "certapi-chain-report.html", () => HtmlReportBuilder.RenderRun(runReport));

            var resp = new UiChainRunResponse
            {
                ChainName = chain.Name,
                Passed = result.Passed,
                Failed = result.Failed,
                ElapsedMs = sw.ElapsedMilliseconds,
                ReportId = reportId,
                Steps = stepOutputs,
                Skipped = redactedSkipped
            };
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiChainRunResponse);
            await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
        }
        finally
        {
            try { _chainGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task HandleInspectAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiInspectRequest)
            ?? throw new ArgumentException("Inspect payload is required.");
        string text = input.Text ?? "";
        if (string.IsNullOrWhiteSpace(text))
            throw new ArgumentException("Input text (text) is required.");
        if (text.Length > AuthTokenInspector.MaxCompressedSamlBytes)
            throw new ArgumentException($"Input text exceeds {AuthTokenInspector.MaxCompressedSamlBytes} character limit.");

        var inspected = AuthTokenInspector.InspectText(text, string.IsNullOrWhiteSpace(input.Type) ? "auto" : input.Type.Trim());
        var resp = new UiInspectResponse
        {
            Kind = inspected.Kind,
            Summary = inspected.Summary,
            SignatureVerified = inspected.SignatureVerified,
            Fields = inspected.Fields.Select(f => new UiInspectFieldItem { Name = f.Name, Value = f.Value }).ToList(),
            Warnings = inspected.Warnings.ToList(),
            Asn1Tree = inspected.Asn1Tree?.Select(n => new UiAsn1NodeItem { Depth = n.Depth, Tag = n.Tag, Length = n.Length, Value = n.Value }).ToList(),
            RawJson = inspected.RawJson
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiInspectResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleCertHealthAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiCertHealthRequest)
            ?? throw new ArgumentException("Certificate health payload is required.");

        var urls = new List<string>();
        if (input.Urls is not null)
        {
            foreach (string raw in input.Urls)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string trimmed = raw.Trim();
                if (trimmed.StartsWith('@') ||
                    !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
                    uri.Scheme is not ("https" or "http"))
                    throw new ArgumentException($"Invalid target URL '{trimmed}'. Only absolute https:// or http:// URLs are permitted.");
                urls.Add(trimmed);
            }
        }
        if (urls.Count > 50)
            throw new ArgumentException("Fleet certificate health accepts at most 50 target URLs per request.");

        bool includeStore = input.IncludeStore ?? true;
        int warnDays = Math.Clamp(input.WarnDays ?? 30, 0, 3650);
        int failDays = Math.Clamp(input.FailDays ?? 14, 0, 3650);
        int concurrency = Math.Clamp(input.Concurrency ?? 8, 1, 16);

        if (!_radarGate.Wait(0))
        {
            await WriteJsonErrorAsync(stream, 429, "A certificate health scan is already in progress. Wait for it to finish.", ct).ConfigureAwait(false);
            return;
        }

        IReadOnlyList<CertificateInfo> storeCerts = Array.Empty<CertificateInfo>();
        try
        {
            using X509Certificate2? clientCert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
                ? _findCert(input.CertThumbprint.Trim())
                  ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
                : null;

            if (includeStore)
                storeCerts = _listCerts(true);

            TrustPredicates? trustPredicates = null;
            lock (_workspaceLock)
            {
                if (WorkspaceStore.Exists(_options.WorkspacePath))
                {
                    var state = WorkspaceStore.PeekFrom(_options.WorkspacePath);
                    if (state.TrustedServerCerts.Count > 0)
                        trustPredicates = new TrustPredicates(state);
                }
            }

            var transport = new TransportOptions
            {
                IgnoreServerCertificateErrors = input.Insecure,
                Retries = 0
            };
            using var radarCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            radarCts.CancelAfter(TimeSpan.FromSeconds(45));

            var report = await CertHealthRadar.RunAsync(
                storeCerts, urls, transport, trustPredicates, clientCert,
                checkRevocation: input.CheckRevocation,
                warnDays: warnDays,
                failDays: failDays,
                concurrency: concurrency,
                timeout: TimeSpan.FromSeconds(10),
                ct: radarCts.Token).ConfigureAwait(false);

            string reportId = CacheReport("certs-health", "certapi-cert-health-report.html", () => CertHealthRadar.RenderHtml(report));

            var resp = new UiCertHealthResponse
            {
                CheckedUtc = report.CheckedUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                WarnDays = report.WarnDays,
                FailDays = report.FailDays,
                OkCount = report.OkCount,
                WarnCount = report.WarnCount,
                FailCount = report.FailCount,
                AllHealthy = report.AllHealthy,
                ReportId = reportId,
                Items = report.Items.Select(i => new UiCertHealthItem
                {
                    Source = i.Source,
                    Name = i.Source == "remote" ? MarkdownSecrets.RedactUrl(i.Name) : i.Name,
                    Status = i.Status,
                    Subject = i.Subject,
                    Issuer = i.Issuer,
                    Thumbprint = i.Thumbprint,
                    NotAfterUtc = i.NotAfterUtc?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                    DaysRemaining = i.DaysRemaining,
                    Trusted = i.Trusted,
                    Revoked = i.Revoked,
                    Protocol = i.Protocol,
                    Detail = HtmlReportBuilder.RedactFreeText(i.Detail ?? "")
                }).ToList()
            };
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiCertHealthResponse);
            await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
        }
        finally
        {
            foreach (var c in storeCerts) c.Certificate?.Dispose();
            try { _radarGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task HandleGraphQlIntrospectAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiGraphQlIntrospectRequest)
            ?? throw new ArgumentException("GraphQL introspect payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("GraphQL endpoint URL must be an absolute http:// or https:// URL.");

        var headers = ParseValidatedUiHeaders(input.Headers, out _);
        using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
            ? _findCert(input.CertThumbprint.Trim())
              ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
            : null;

        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = input.Insecure,
            Proxy = input.NoProxy ? ProxyMode.None : ProxyMode.System,
            MaxResponseBytes = 2 * 1024 * 1024
        };
        var apiReq = new ApiRequest
        {
            Method = HttpMethod.Post,
            Url = url,
            Headers = headers,
            Body = GraphQL.BuildBody(GraphQL.IntrospectionQuery),
            ContentType = "application/json"
        };

        var response = await _client.SendAsync(apiReq, cert, transport, cancellationToken: ct).ConfigureAwait(false);
        string rawBody = response.Body.Length > 0 ? Encoding.UTF8.GetString(response.Body) : "";
        bool hasErrors = HasGraphQlErrors(rawBody);
        string? summary = null;
        string? sdl = null;
        string? error = response.Error?.Message;

        if (error is null && !string.IsNullOrWhiteSpace(rawBody))
        {
            try
            {
                summary = GraphQL.FormatIntrospectionSummary(rawBody);
                sdl = GraphQL.RenderSdl(rawBody);
            }
            catch (Exception ex) when (ex is JsonException or FormatException)
            {
                error = hasErrors ? "GraphQL endpoint returned errors during introspection." : ex.Message;
            }
        }

        var resp = new UiGraphQlIntrospectResponse
        {
            StatusCode = response.StatusCode,
            ElapsedMs = (long)Math.Round(response.Elapsed.TotalMilliseconds),
            Summary = summary,
            Sdl = sdl,
            RawJson = rawBody.Length > MaxResponsePreviewBytes ? rawBody[..MaxResponsePreviewBytes] + "\n... (truncated preview)" : rawBody,
            HasGraphQlErrors = hasErrors,
            Error = error
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiGraphQlIntrospectResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleGraphQlQueryAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiGraphQlQueryRequest)
            ?? throw new ArgumentException("GraphQL query payload is required.");

        string url = (input.Url ?? "").Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) ||
            target.Scheme is not ("http" or "https"))
            throw new ArgumentException("GraphQL endpoint URL must be an absolute http:// or https:// URL.");
        if (string.IsNullOrWhiteSpace(input.Query))
            throw new ArgumentException("GraphQL document (query) is required.");

        if (_options.SafeMode && SafeModePolicy.DescribeHttpBlock("POST", input.Query, input.OperationName) is { } safeBlock)
        {
            await WriteJsonErrorAsync(stream, 403, safeBlock, ct).ConfigureAwait(false);
            return;
        }

        string body = GraphQL.BuildBody(input.Query, input.VariablesJson, input.OperationName);
        var headers = ParseValidatedUiHeaders(input.Headers, out _);

        using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
            ? _findCert(input.CertThumbprint.Trim())
              ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
            : null;

        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = input.Insecure,
            Proxy = input.NoProxy ? ProxyMode.None : ProxyMode.System,
            MaxResponseBytes = MaxResponsePreviewBytes
        };
        var apiReq = new ApiRequest
        {
            Method = HttpMethod.Post,
            Url = url,
            Headers = headers,
            Body = body,
            ContentType = "application/json"
        };

        var response = await _client.SendAsync(apiReq, cert, transport, cancellationToken: ct).ConfigureAwait(false);
        RecordRedactedHistory("POST", url, response);

        string? bodyText = null;
        if (response.Body.Length > 0)
        {
            int take = Math.Min(response.Body.Length, MaxResponsePreviewBytes);
            bodyText = Encoding.UTF8.GetString(response.Body, 0, take);
            if (response.BodyTruncated || response.Body.Length > take)
                bodyText += "\n... (truncated preview)";
        }

        var resp = new UiGraphQlQueryResponse
        {
            StatusCode = response.StatusCode,
            ReasonPhrase = response.ReasonPhrase,
            TlsProtocol = response.Connection?.TlsProtocol,
            ElapsedMs = (long)Math.Round(response.Elapsed.TotalMilliseconds),
            ContentType = response.ContentType,
            BodyBytes = response.BodyLength,
            BodyTruncated = response.BodyTruncated,
            Body = bodyText,
            HasGraphQlErrors = bodyText is not null && HasGraphQlErrors(bodyText),
            Headers = response.Headers.Select(h => new UiHeaderItem { Name = h.Key, Value = h.Value }).ToList(),
            Error = response.Error?.Message
        };
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiGraphQlQueryResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandleDiffEnvAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiDiffEnvRequest)
            ?? throw new ArgumentException("Environment drift payload is required.");

        if (_options.SafeMode && input.IncludeMutations)
        {
            await WriteJsonErrorAsync(stream, 403, SafeModePolicy.DescribeBlockedAction("diff-env includeMutations"), ct).ConfigureAwait(false);
            return;
        }

        string? leftUrl = string.IsNullOrWhiteSpace(input.LeftBaseUrl) ? null : input.LeftBaseUrl.Trim();
        string? rightUrl = string.IsNullOrWhiteSpace(input.RightBaseUrl) ? null : input.RightBaseUrl.Trim();
        if (leftUrl is not null && (!Uri.TryCreate(leftUrl, UriKind.Absolute, out var lu) || lu.Scheme is not ("http" or "https")))
            throw new ArgumentException("leftBaseUrl must be an absolute http:// or https:// URL.");
        if (rightUrl is not null && (!Uri.TryCreate(rightUrl, UriKind.Absolute, out var ru) || ru.Scheme is not ("http" or "https")))
            throw new ArgumentException("rightBaseUrl must be an absolute http:// or https:// URL.");

        string? origin = string.IsNullOrWhiteSpace(input.Origin) ? null : input.Origin.Trim();
        if (origin is not null)
        {
            if (origin.IndexOfAny(['\r', '\n']) >= 0 ||
                !Uri.TryCreate(origin, UriKind.Absolute, out var ou) ||
                ou.Scheme is not ("http" or "https"))
                throw new ArgumentException("origin must be a valid http:// or https:// origin with no CR/LF characters.");
        }

        int samples = Math.Clamp(input.Samples ?? 1, 1, 10);
        int concurrency = Math.Clamp(input.Concurrency ?? 4, 1, 8);

        var pathList = new List<string>();
        if (input.Paths is not null)
        {
            foreach (string p in input.Paths)
                if (!string.IsNullOrWhiteSpace(p)) pathList.Add(p.Trim());
        }
        if (pathList.Count > 50)
            throw new ArgumentException("diff-env accepts at most 50 paths per request.");

        if (!_driftGate.Wait(0))
        {
            await WriteJsonErrorAsync(stream, 429, "An environment drift comparison is already in progress. Wait for it to finish.", ct).ConfigureAwait(false);
            return;
        }

        try
        {
            AppState? state = null;
            lock (_workspaceLock)
            {
                if (WorkspaceStore.Exists(_options.WorkspacePath))
                    state = WorkspaceStore.LoadFrom(_options.WorkspacePath);
            }

            string? leftEnvName = string.IsNullOrWhiteSpace(input.LeftEnv) ? null : input.LeftEnv.Trim();
            string? rightEnvName = string.IsNullOrWhiteSpace(input.RightEnv) ? null : input.RightEnv.Trim();

            Dictionary<string, string> leftVars = new(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> rightVars = new(StringComparer.OrdinalIgnoreCase);
            bool anyLeftCrossOrigin = false;
            bool anyRightCrossOrigin = false;
            var leftCrossOps = new HashSet<DriftOperation>(ReferenceEqualityComparer.Instance);
            var rightCrossOps = new HashSet<DriftOperation>(ReferenceEqualityComparer.Instance);

            List<DriftOperation> ops;
            if (pathList.Count > 0)
            {
                if (leftUrl is null || rightUrl is null)
                    throw new ArgumentException("When passing explicit paths, both leftBaseUrl and rightBaseUrl are required.");
                ops = EnvironmentDriftRunner.FromPaths(pathList);
            }
            else
            {
                if (leftUrl is null && leftEnvName is null)
                    throw new ArgumentException("Specify the Left baseline side using leftBaseUrl and/or leftEnv.");
                if (rightUrl is null && rightEnvName is null)
                    throw new ArgumentException("Specify the Right candidate side using rightBaseUrl and/or rightEnv.");
                if (state is null)
                    throw new ArgumentException("No paths provided and no workspace exists yet.");
                if (leftEnvName is not null && !state.Environments.Any(e =>
                        e.Name.Equals(leftEnvName, StringComparison.OrdinalIgnoreCase) ||
                        e.Id.Equals(leftEnvName, StringComparison.OrdinalIgnoreCase)))
                    throw new KeyNotFoundException($"Left environment '{leftEnvName}' was not found in workspace.");
                if (rightEnvName is not null && !state.Environments.Any(e =>
                        e.Name.Equals(rightEnvName, StringComparison.OrdinalIgnoreCase) ||
                        e.Id.Equals(rightEnvName, StringComparison.OrdinalIgnoreCase)))
                    throw new KeyNotFoundException($"Right environment '{rightEnvName}' was not found in workspace.");

                var rawOps = EnvironmentDriftRunner.FromWorkspace(state, input.Collection);
                if (rawOps.Count == 0)
                    throw new ArgumentException("No saved requests found in workspace matching the filter.");
                if (rawOps.Count > 50)
                    throw new ArgumentException($"Workspace collection contains {rawOps.Count} operations (Studio cap is 50). Narrow 'collection' or pass explicit 'paths'.");

                string? activeEnvName = string.IsNullOrWhiteSpace(state.ActiveEnvironmentId)
                    ? null
                    : state.Environments.FirstOrDefault(e =>
                        e.Id.Equals(state.ActiveEnvironmentId, StringComparison.OrdinalIgnoreCase) ||
                        e.Name.Equals(state.ActiveEnvironmentId, StringComparison.OrdinalIgnoreCase))?.Name;
                var baselineVars = activeEnvName is not null
                    ? BuildEnvironmentVariables(state, activeEnvName, stripSecrets: false)
                    : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var fullLeftVars = leftEnvName is not null
                    ? BuildEnvironmentVariables(state, leftEnvName, stripSecrets: false)
                    : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var fullRightVars = rightEnvName is not null
                    ? BuildEnvironmentVariables(state, rightEnvName, stripSecrets: false)
                    : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                ops = rawOps;
                foreach (var op in rawOps)
                {
                    string? baseOrig = ResolveDriftBaselineUrl(op, baselineVars);
                    string? leftOrig = (leftEnvName is not null ? ResolveDriftBaselineUrl(op, fullLeftVars) : null) ?? baseOrig;
                    string? rightOrig = (rightEnvName is not null ? ResolveDriftBaselineUrl(op, fullRightVars) : null) ?? baseOrig;
                    bool leftCross = leftUrl is not null && (leftOrig is null || RequestGuards.OriginChanged(leftOrig, leftUrl) is not null);
                    bool rightCross = rightUrl is not null && (rightOrig is null || RequestGuards.OriginChanged(rightOrig, rightUrl) is not null);
                    if (leftCross)
                    {
                        anyLeftCrossOrigin = true;
                        leftCrossOps.Add(op);
                    }
                    if (rightCross)
                    {
                        anyRightCrossOrigin = true;
                        rightCrossOps.Add(op);
                    }
                }

                if (leftEnvName is not null)
                    leftVars = BuildEnvironmentVariables(state, leftEnvName, stripSecrets: anyLeftCrossOrigin);
                if (rightEnvName is not null)
                    rightVars = BuildEnvironmentVariables(state, rightEnvName, stripSecrets: anyRightCrossOrigin);
            }

            using X509Certificate2? cert = !string.IsNullOrWhiteSpace(input.CertThumbprint)
                ? _findCert(input.CertThumbprint.Trim())
                  ?? throw new KeyNotFoundException($"Certificate '{input.CertThumbprint}' not found.")
                : null;

            var predicates = state is not null ? new TrustPredicates(state) : null;
            var transport = new TransportOptions
            {
                IgnoreServerCertificateErrors = input.Insecure,
                Retries = 0,
                MaxResponseBytes = MaxResponsePreviewBytes
            };
            var leftSide = new DriftSideConfig
            {
                Name = !string.IsNullOrWhiteSpace(input.LeftName) ? input.LeftName.Trim() : (leftEnvName ?? CassetteArchive.RedactUrlOrRelative(leftUrl ?? "left")),
                BaseUrl = leftUrl,
                Variables = leftVars,
                ClientCertificate = cert,
                Transport = transport,
                TrustForHost = predicates is null ? null : host => predicates.For(host),
                PrepareOperation = leftCrossOps.Count > 0 ? (o => leftCrossOps.Contains(o) ? StripCrossOriginSecrets(o) : o) : null,
                EnvironmentLookup = (pathList.Count > 0 || anyLeftCrossOrigin) ? (_ => null) : null
            };
            var rightSide = new DriftSideConfig
            {
                Name = !string.IsNullOrWhiteSpace(input.RightName) ? input.RightName.Trim() : (rightEnvName ?? CassetteArchive.RedactUrlOrRelative(rightUrl ?? "right")),
                BaseUrl = rightUrl,
                Variables = rightVars,
                ClientCertificate = cert,
                Transport = transport,
                TrustForHost = predicates is null ? null : host => predicates.For(host),
                PrepareOperation = rightCrossOps.Count > 0 ? (o => rightCrossOps.Contains(o) ? StripCrossOriginSecrets(o) : o) : null,
                EnvironmentLookup = (pathList.Count > 0 || anyRightCrossOrigin) ? (_ => null) : null
            };

            var runOpts = new DriftRunOptions
            {
                IncludeMutations = input.IncludeMutations,
                SafeMode = _options.SafeMode,
                Origin = origin,
                Samples = samples,
                Concurrency = concurrency,
                Timeout = TimeSpan.FromSeconds(15),
                EnvironmentLookup = pathList.Count > 0 ? (_ => null) : null,
                IgnorePaths = (input.IgnorePaths ?? new List<string>()).Where(s => !string.IsNullOrWhiteSpace(s)).Take(32).ToList(),
                IgnoreHeaders = (input.IgnoreHeaders ?? new List<string>()).Where(s => !string.IsNullOrWhiteSpace(s)).Take(32).ToList()
            };

            using var driftCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            driftCts.CancelAfter(TimeSpan.FromSeconds(60));
            var report = await EnvironmentDriftRunner.RunAsync(_client, ops, leftSide, rightSide, runOpts, driftCts.Token).ConfigureAwait(false);
            string reportId = CacheReport("diff-env", "certapi-diff-env-report.html", () => EnvironmentDriftRunner.RenderHtmlReport(report));

            var resp = new UiDiffEnvResponse
            {
                LeftName = report.LeftName,
                RightName = report.RightName,
                TotalOperations = report.TotalOperations,
                ComparedCount = report.ComparedCount,
                SkippedCount = report.SkippedCount,
                ParityCount = report.ParityCount,
                BreakingCount = report.BreakingCount,
                WarningCount = report.WarningCount,
                InfoCount = report.InfoCount,
                ElapsedMs = report.ElapsedMs,
                ReportId = reportId,
                Operations = report.Operations.Select(o => new UiDiffOperationItem
                {
                    Name = RedactDisplayText(o.Name),
                    Method = o.Method,
                    LeftUrl = o.LeftUrl,
                    RightUrl = o.RightUrl,
                    Skipped = o.Skipped,
                    SkipReason = o.SkipReason,
                    HighestSeverity = o.HighestSeverity,
                    LeftStatus = o.LeftStatus,
                    RightStatus = o.RightStatus,
                    LeftTlsProtocol = o.LeftTlsProtocol,
                    RightTlsProtocol = o.RightTlsProtocol,
                    LeftError = o.LeftError,
                    RightError = o.RightError,
                    LeftP50Ms = o.LeftP50Ms,
                    LeftP99Ms = o.LeftP99Ms,
                    RightP50Ms = o.RightP50Ms,
                    RightP99Ms = o.RightP99Ms,
                    Samples = o.Samples,
                    Findings = o.Findings.Select(f => new UiDiffFindingItem
                    {
                        Severity = f.Severity,
                        Category = f.Category,
                        Message = f.Message,
                        Path = f.Path,
                        LeftValue = f.LeftValue,
                        RightValue = f.RightValue
                    }).ToList()
                }).ToList()
            };
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(resp, UiJsonContext.Default.UiDiffEnvResponse);
            await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
        }
        finally
        {
            try { _driftGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private string CacheReport(string kind, string fileName, Func<string> renderHtml)
    {
        string id = Guid.NewGuid().ToString("n")[..12];
        lock (_reportCacheLock)
        {
            var node = _reportRing.AddLast((id, kind, fileName, renderHtml));
            _reportById[id] = node;
            _latestReportByKind[kind] = id;
            while (_reportRing.Count > MaxCachedReports && _reportRing.First is { } oldest)
            {
                _reportRing.RemoveFirst();
                _reportById.Remove(oldest.Value.Id);
            }
        }
        return id;
    }

    private bool TryGetCachedReport(string id, out string fileName, out Func<string> renderHtml)
    {
        lock (_reportCacheLock)
        {
            if (_reportById.TryGetValue(id, out var node))
            {
                fileName = node.Value.FileName;
                renderHtml = node.Value.RenderHtml;
                return true;
            }
        }
        fileName = "";
        renderHtml = () => "";
        return false;
    }

    private bool TryGetLatestCachedReport(string kind, out string fileName, out Func<string> renderHtml)
    {
        lock (_reportCacheLock)
        {
            if (_latestReportByKind.TryGetValue(kind, out var id) && _reportById.TryGetValue(id, out var node))
            {
                fileName = node.Value.FileName;
                renderHtml = node.Value.RenderHtml;
                return true;
            }
        }
        fileName = "";
        renderHtml = () => "";
        return false;
    }

    private static CollectionNode? FindCollectionRequestById(IEnumerable<CollectionNode> nodes, string id)
    {
        foreach (var n in nodes)
        {
            if (!n.IsFolder && n.Request is not null && string.Equals(n.Id, id, StringComparison.OrdinalIgnoreCase))
                return n;
            if (FindCollectionRequestById(n.Children, id) is { } found)
                return found;
        }
        return null;
    }

    private static Dictionary<string, string> BuildEnvironmentVariables(AppState state, string? envName, bool stripSecrets)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(envName)) return map;
        var env = state.Environments.FirstOrDefault(e =>
            e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase) ||
            e.Id.Equals(envName, StringComparison.OrdinalIgnoreCase));
        if (env is null) return map;
        foreach (var v in env.Variables)
        {
            if (string.IsNullOrWhiteSpace(v.Key)) continue;
            if (stripSecrets && v.Secret) continue;
            map[v.Key.Trim()] = v.Value ?? "";
        }
        return map;
    }

    private static string RedactDisplayText(string text) =>
        string.IsNullOrWhiteSpace(text) ? text : HtmlReportBuilder.RedactFreeText(CassetteArchive.RedactUrlOrRelative(text));

    private static string? ResolveDriftBaselineUrl(DriftOperation op, IReadOnlyDictionary<string, string> vars)
    {
        string rawBase = op.BaseUrlTemplate is null ? "" : VariableResolver.Resolve(op.BaseUrlTemplate, vars, _ => null).Result;
        string rawPath = VariableResolver.Resolve(op.UrlTemplate, vars, _ => null).Result;
        string combined = UrlHelper.Combine(rawBase, rawPath);
        if (Uri.TryCreate(combined, UriKind.Absolute, out var uri) && uri.Scheme is ("http" or "https"))
            return uri.AbsoluteUri;
        return null;
    }

    private static bool IsSecretQueryParamName(string rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName)) return false;
        string candidate = rawName.Trim();
        if (MarkdownSecrets.IsSecretParameter(candidate) || SecretHeaders.IsSecret(candidate))
            return true;
        // Decode percent-encoded names (e.g. api%5Fkey or double-encoded api%255Fkey) so encoding
        // cannot bypass cross-origin stripping before .NET Uri canonicalizes them back.
        for (int pass = 0; pass < 2; pass++)
        {
            string normalized = candidate.Replace('+', ' ');
            string decoded;
            try { decoded = Uri.UnescapeDataString(normalized).Trim(); }
            catch (UriFormatException) { break; }
            if (string.Equals(decoded, candidate, StringComparison.Ordinal)) break;
            candidate = decoded;
            if (MarkdownSecrets.IsSecretParameter(candidate) || SecretHeaders.IsSecret(candidate))
                return true;
        }
        return false;
    }

    private static DriftOperation StripCrossOriginSecrets(DriftOperation op) => new()
    {
        Name = op.Name,
        Method = op.Method,
        UrlTemplate = StripSecretQueryFromTemplate(op.UrlTemplate),
        BaseUrlTemplate = op.BaseUrlTemplate is null ? null : StripSecretQueryFromTemplate(op.BaseUrlTemplate),
        QueryParams = op.QueryParams.Where(q => !IsSecretQueryParamName(q.Key)).ToList(),
        DefaultPathParams = op.DefaultPathParams,
        Headers = op.Headers.Where(h => !SecretHeaders.IsSecret(h.Key)).ToList(),
        AuthType = "None",
        AuthUserTemplate = null,
        AuthSecretTemplate = null,
        AuthScope = null,
        BodyTemplate = null,
        ContentType = op.ContentType,
        DeclaredResponseStatuses = op.DeclaredResponseStatuses,
        ResponseSchemas = op.ResponseSchemas,
        SchemaRoot = op.SchemaRoot
    };

    private static string StripSecretQueryFromTemplate(string template)
    {
        int q = template.IndexOf('?');
        if (q < 0) return template;
        string before = template[..q];
        string rest = template[(q + 1)..];
        string frag = "";
        int h = rest.IndexOf('#');
        if (h >= 0) { frag = rest[h..]; rest = rest[..h]; }
        var kept = new List<string>();
        foreach (string part in rest.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            string key = eq >= 0 ? part[..eq] : part;
            if (!IsSecretQueryParamName(key))
                kept.Add(part);
        }
        return kept.Count > 0 ? before + "?" + string.Join('&', kept) + frag : before + frag;
    }

    private static List<KeyValuePair<string, string>> ParseValidatedUiHeaders(List<UiHeaderItem>? items, out string? contentType)
    {
        contentType = null;
        var list = new List<KeyValuePair<string, string>>();
        if (items is null) return list;
        if (items.Count > 64)
            throw new ArgumentException("At most 64 custom request headers are permitted.");
        foreach (var h in items)
        {
            if (string.IsNullOrWhiteSpace(h.Name)) continue;
            string name = h.Name.Trim();
            string value = h.Value ?? "";
            if (name.IndexOfAny(['\r', '\n', ':']) >= 0 || value.IndexOfAny(['\r', '\n']) >= 0)
                throw new ArgumentException($"Invalid header name or value for '{name}'.");
            if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                contentType = value;
            else
                list.Add(new KeyValuePair<string, string>(name, value));
        }
        return list;
    }

    private static bool HasGraphQlErrors(string jsonText)
    {
        if (string.IsNullOrWhiteSpace(jsonText)) return false;
        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("errors", out var errs) &&
                   errs.ValueKind == JsonValueKind.Array &&
                   errs.GetArrayLength() > 0;
        }
        catch (JsonException) { return false; }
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
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiInitAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        if (_options.SafeMode)
        {
            await WriteJsonErrorAsync(stream, 403, SafeModePolicy.DescribeBlockedAction("POST /api/pki/init"), ct).ConfigureAwait(false);
            return;
        }
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiPkiInitRequest)
            ?? throw new ArgumentException("PKI init payload is required.");
        string dir = ValidatePkiDirectory(input.Directory);
        LocalPki.Init(
            dir,
            rootCn: string.IsNullOrWhiteSpace(input.RootCn) ? "certapi Local Root CA" : input.RootCn.Trim(),
            intermediateCn: string.IsNullOrWhiteSpace(input.IntermediateCn) ? "certapi Local Issuing CA" : input.IntermediateCn.Trim());
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiIssueAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        if (_options.SafeMode)
        {
            await WriteJsonErrorAsync(stream, 403, SafeModePolicy.DescribeBlockedAction("POST /api/pki/issue"), ct).ConfigureAwait(false);
            return;
        }
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiPkiIssueRequest)
            ?? throw new ArgumentException("PKI issue payload is required.");
        string dir = ValidatePkiDirectory(input.Directory);
        if (string.IsNullOrWhiteSpace(input.CommonName))
            throw new ArgumentException("Common Name (commonName) is required.");
        LocalPki.Issue(dir, input.CommonName.Trim(), dnsSans: input.DnsSans, serverAuth: true, clientAuth: input.ClientAuth);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    private async Task HandlePkiRevokeAsync(Stream stream, ParsedHttpRequest req, CancellationToken ct)
    {
        if (_options.SafeMode)
        {
            await WriteJsonErrorAsync(stream, 403, SafeModePolicy.DescribeBlockedAction("POST /api/pki/revoke"), ct).ConfigureAwait(false);
            return;
        }
        var input = DeserializeBody(req.Body, UiJsonContext.Default.UiPkiRevokeRequest)
            ?? throw new ArgumentException("PKI revoke payload is required.");
        string dir = ValidatePkiDirectory(input.Directory);
        if (string.IsNullOrWhiteSpace(input.SerialHex))
            throw new ArgumentException("Serial hex (serialHex) is required.");
        LocalPki.Revoke(dir, input.SerialHex.Trim());
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new UiOkResponse(), UiJsonContext.Default.UiOkResponse);
        await WriteJsonAsync(stream, 200, payload, null, ct).ConfigureAwait(false);
    }

    internal string ValidatePkiDirectory(string? rawDir)
    {
        string d = string.IsNullOrWhiteSpace(rawDir) ? "./pki" : rawDir.Trim();
        // Reject UNC, mixed-slash UNC (\/, /\), and NT device paths (\??\, \\.\, \\?\) before normalization.
        if ((d.Length >= 2 && (d[0] is '\\' or '/') && (d[1] is '\\' or '/')) ||
            d.StartsWith(@"\??\", StringComparison.Ordinal) ||
            d.StartsWith("/??/", StringComparison.Ordinal))
            throw new ArgumentException("UNC and device paths are not permitted for PKI directories.");

        string full = Path.IsPathFullyQualified(d)
            ? Path.GetFullPath(d)
            : Path.GetFullPath(Path.Combine(_baseDirectory, d));

        // Re-check after canonicalization so no mixed-slash or relative trick can resolve to UNC/device.
        if (full.StartsWith(@"\\", StringComparison.Ordinal) ||
            (Uri.TryCreate(full, UriKind.Absolute, out var uri) && uri.IsUnc))
            throw new ArgumentException("UNC and device paths are not permitted for PKI directories.");

        string[] blockedRoots =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };
        foreach (var root in blockedRoots)
        {
            if (IsSameOrSubPath(full, root))
                throw new ArgumentException("PKI directory cannot target a Windows system or Program Files folder.");
        }
        return full;
    }

    private static bool IsSameOrSubPath(string candidate, string root)
    {
        if (string.IsNullOrWhiteSpace(root)) return false;
        string cleanRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string cleanCand = Path.GetFullPath(candidate).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return cleanCand.Equals(cleanRoot, StringComparison.OrdinalIgnoreCase) ||
               cleanCand.StartsWith(cleanRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private void RecordRedactedHistory(string method, string url, ApiResponse response)
    {
        try
        {
            // O(1) append-only WAL persistence: zero state.json rewrite, zero StateLock, zero LSASS DPAPI.
            var entry = new HistoryEntry
            {
                Timestamp = DateTime.UtcNow,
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
            };
            _wal.AppendAndMaintain(entry, RedactedWalProtector);
        }
        catch { /* best-effort history persistence; never clobber existing workspace */ }
    }

    internal static HttpVersionMode ParseHttpVersion(string? raw) => (raw ?? "").Trim().ToLowerInvariant() switch
    {
        "1.1" or "http1.1" or "http11" => HttpVersionMode.Http11,
        "2" or "2.0" or "http2" => HttpVersionMode.Http2,
        "3" or "3.0" or "http3" => HttpVersionMode.Http3,
        _ => HttpVersionMode.Auto
    };

    private static string FormatHttpVersion(HttpVersionMode mode) => mode switch
    {
        HttpVersionMode.Http11 => "1.1",
        HttpVersionMode.Http2 => "2",
        HttpVersionMode.Http3 => "3",
        _ => "auto"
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
        return WriteJsonAsync(stream, status, payload, null, ct);
    }

    private static Task WriteJsonAsync(Stream stream, int status, byte[] body, string? extraHeaders, CancellationToken ct) =>
        WriteResponseAsync(stream, status, "application/json; charset=utf-8", body, "no-store", extraHeaders, headOnly: false, ct);

    private static async Task WriteResponseAsync(
        Stream stream, int status, string contentType, byte[] body, string cacheControl,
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
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            503 => "Service Unavailable",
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
        sb.Append($"Cache-Control: {cacheControl}\r\n");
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
            headerEnd = FindHeaderEnd(ms.GetBuffer().AsSpan(0, (int)ms.Length));
            if (headerEnd > MaxHeaderBytes || (headerEnd < 0 && ms.Length > MaxHeaderBytes))
                return new ParsedHttpRequest { ErrorStatus = 431, ErrorMessage = "Request headers exceed 32 KiB limit." };
        }

        string headerText = Encoding.ASCII.GetString(ms.GetBuffer(), 0, headerEnd);
        string[] lines = headerText.Split("\r\n");
        if (lines.Length == 0 || string.IsNullOrEmpty(lines[0]))
            return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Empty HTTP request." };

        // Reject bare CR or LF inside any header line (RFC 9112 §2.2).
        foreach (var line in lines)
        {
            if (line.IndexOf('\r') >= 0 || line.IndexOf('\n') >= 0)
                return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Bare CR or LF in HTTP header block." };
        }

        string[] parts = lines[0].Split(' ');
        if (parts.Length != 3 || !parts[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
            return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Malformed HTTP/1.x request line." };

        string method = parts[0];
        string rawTarget = parts[1];
        string path = rawTarget;
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int qIdx = rawTarget.IndexOf('?');
        if (qIdx >= 0)
        {
            path = rawTarget[..qIdx];
            string qs = rawTarget[(qIdx + 1)..];
            try
            {
                foreach (var kv in qs.Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    int eq = kv.IndexOf('=');
                    if (eq > 0)
                    {
                        string rawKey = kv[..eq];
                        string rawVal = kv[(eq + 1)..];
                        if (!HasValidPercentEncoding(rawKey) || !HasValidPercentEncoding(rawVal))
                            return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Malformed percent-encoding in query string." };
                        query[Uri.UnescapeDataString(rawKey)] = Uri.UnescapeDataString(rawVal.Replace('+', ' '));
                    }
                }
            }
            catch (UriFormatException)
            {
                return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Malformed percent-encoding in query string." };
            }
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            int colon = line.IndexOf(':');
            if (colon <= 0)
                return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Malformed HTTP header line." };
            string rawName = line[..colon];
            if (rawName.Any(char.IsWhiteSpace))
                return new ParsedHttpRequest { ErrorStatus = 400, ErrorMessage = "Whitespace is not permitted in HTTP header names." };
            string name = rawName.ToLowerInvariant();
            string val = line[(colon + 1)..].Trim();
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

    private static bool HasValidPercentEncoding(string s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] != '%') continue;
            if (i + 2 >= s.Length || !Uri.IsHexDigit(s[i + 1]) || !Uri.IsHexDigit(s[i + 2]))
                return false;
            i += 2;
        }
        return true;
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

        var pending = _activeConnections.Keys.ToArray();
        if (pending.Length > 0)
        {
            try { await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { /* bounded shutdown drain */ }
        }

        if (_ownsClient) _client.Dispose();
        _benchGate.Dispose();
        _chainGate.Dispose();
        _radarGate.Dispose();
        _driftGate.Dispose();
        _concurrency.Dispose();
        _cts.Dispose();
    }
}
