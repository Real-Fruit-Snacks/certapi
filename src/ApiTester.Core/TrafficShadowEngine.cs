using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace ApiTester.Core;

public sealed record ShadowOptions(
    Uri ShadowBaseUri,
    double Rate = 1.0,
    X509Certificate2? ClientCertificate = null,
    bool Insecure = false,
    ExtraRootSet? ExtraRoots = null,
    TimeSpan? Timeout = null,
    int MaxBodyBytes = 1024 * 1024,
    IReadOnlyList<string>? IgnoreJsonPaths = null,
    string? DiffOutputPath = null,
    string? ExportSuitePath = null,
    bool IncludeSecrets = false,
    int QueueCapacity = 512,
    int MaxWorkers = 4,
    int? Seed = null)
{
    /// <summary>The connection settings of the command. What says how this machine connects holds for
    /// the shadow as well; what belongs to one server (a proxy, a pipe, --sni, --pinnedpubkey) does not.</summary>
    public TransportOptions? Transport { get; init; }

    /// <summary>The shadow host's `certapi trust add` pins.</summary>
    public Func<X509Certificate2?, bool>? Trust { get; init; }

    /// <summary>The options that accept an untrusted shadow certificate, for the error about one.</summary>
    public string? AcceptWith { get; init; }
}

public sealed record ShadowDiffRecord(
    DateTime TimestampUtc,
    string Method,
    string PathAndQuery,
    string ShadowUrl,
    int PrimaryStatus,
    int? ShadowStatus,
    double PrimaryMs,
    double ShadowMs,
    bool Identical,
    string? ShadowError,
    IReadOnlyList<HeaderDiff> HeaderDiffs,
    IReadOnlyList<BodyDiff> BodyDiffs);

public sealed record ShadowJob(
    string Method,
    string PathAndQuery,
    IReadOnlyList<KeyValuePair<string, string>> RequestHeaders,
    string? RequestContentType,
    byte[] RequestBody,
    ResponseSnapshot PrimaryResponse,
    double PrimaryMs);

/// <summary>Asynchronous, non-blocking live traffic shadowing and response-diff engine shared by
/// <c>certapi serve --shadow</c> (both <see cref="HttpListener"/> and <see cref="Http2GatewayServer"/>)
/// and <c>certapi twin --diff</c>. Uses a bounded non-blocking channel, enforces
/// <c>X-Certapi-Shadow: 1</c> loop prevention and target authority pinning, redacts secrets via
/// <see cref="HarWriter.RecordedUrl"/>, <see cref="SecretHeaders"/>, and
/// <see cref="MarkdownSecrets"/>, compares responses with <see cref="ResponseDiff"/>, and optionally
/// exports a runnable <see cref="AppState"/> regression suite.</summary>
public sealed class TrafficShadowEngine : IAsyncDisposable
{
    public const string LoopHeaderName = "X-Certapi-Shadow";
    internal const int MaxStoredDiffs = 5_000;
    internal const int MaxExportedRequests = 500;
    private static readonly string[] UrlHeaders = { "Location", "Content-Location", "Refresh", "Referer" };

    private readonly ShadowOptions _options;
    private readonly Action<ShadowDiffRecord>? _onDiff;
    private readonly DiffOptions _diffOptions;
    private readonly Channel<ShadowJob> _channel;
    private readonly HttpClient _http;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task[] _workers;
    private readonly MtlsGateway.HandshakeNotes _notes = new();
    private readonly LinkedList<ShadowDiffRecord> _diffs = new();                        // guards both, and the two counts
    private readonly Queue<LinkedListNode<ShadowDiffRecord>> _identicalDiffs = new();   // where they are in _diffs
    private long _diffsLeftOut, _driftsLeftOut;
    private readonly ConcurrentQueue<CollectionNode> _exportedRequests = new();
    private readonly object _rngLock = new();
    private readonly Random _rng;

    private long _enqueued;
    private long _completed;
    private long _drifted;
    private long _errors;
    private long _dropped;
    private long _skippedOversized;
    private int _exportedCount;
    private int _flushed;
    private int _disposed;

    public int MaxBodyBytes => _options.MaxBodyBytes;
    public long EnqueuedCount => Interlocked.Read(ref _enqueued);
    public long CompletedCount => Interlocked.Read(ref _completed);
    public long DriftedCount => Interlocked.Read(ref _drifted);
    public long ErrorCount => Interlocked.Read(ref _errors);
    public long DroppedCount => Interlocked.Read(ref _dropped);
    public long SkippedOversizedCount => Interlocked.Read(ref _skippedOversized);

    /// <summary>Compared exchanges the report has no room for.</summary>
    public long DiffsLeftOut { get { lock (_diffs) return _diffsLeftOut; } }

    /// <summary>Those of <see cref="DiffsLeftOut"/> that drifted or failed.</summary>
    public long DriftsLeftOut { get { lock (_diffs) return _driftsLeftOut; } }

    /// <summary>Exchanges the exported suite has no room for.</summary>
    public long SuiteLeftOut => Math.Max(0, Volatile.Read(ref _exportedCount) - MaxExportedRequests);

    /// <summary>What the files leave out, in a sentence each, or "" when they are whole.</summary>
    public string LeftOut()
    {
        var said = new StringBuilder();
        if (SkippedOversizedCount is > 0 and var skipped)
            said.Append($" {skipped} not compared (a body over {MaxBodyBytes} B, or an event stream).");
        if (!string.IsNullOrWhiteSpace(_options.DiffOutputPath) && DiffsLeftOut is > 0 and var diffs)
            said.Append($" The report holds {MaxStoredDiffs} and leaves out {diffs}, identical ones first" +
                        (DriftsLeftOut is > 0 and var drifts ? $"; {drifts} of them were not identical." : "."));
        if (SuiteLeftOut is > 0 and var requests)
            said.Append($" The suite holds the first {MaxExportedRequests} requests and leaves out {requests}.");
        return said.ToString();
    }

    public TrafficShadowEngine(ShadowOptions options, Action<ShadowDiffRecord>? onDiff = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _onDiff = onDiff;
        _rng = options.Seed is { } seed ? new Random(seed) : new Random();
        var normalizedIgnores = (options.IgnoreJsonPaths ?? Array.Empty<string>())
            .Select(p => p.Trim())
            .Select(p => p.StartsWith("$.", StringComparison.Ordinal) ? p[2..] : p.TrimStart('$', '.'))
            .Where(p => p.Length > 0)
            .ToList();
        var ignoredHeaders = DiffOptions.DefaultIgnoredHeaders.Concat(new[] { "Content-Length", "Connection", "Transfer-Encoding" }).ToList();
        _diffOptions = new DiffOptions
        {
            IgnorePaths = normalizedIgnores,
            IgnoreHeaders = ignoredHeaders
        };

        int cap = Math.Max(1, options.QueueCapacity);
        // FullMode.Wait makes non-blocking ChannelWriter.TryWrite return false when full so
        // DroppedCount accurately reflects backpressure drops without blocking the primary path.
        _channel = Channel.CreateBounded<ShadowJob>(new BoundedChannelOptions(cap)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = false,
            SingleWriter = false
        });

        var given = options.Transport ?? new TransportOptions();
        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = options.Insecure,
            ExtraRoots = options.ExtraRoots,
            Proxy = ProxyMode.None,
            Resolve = given.Resolve,
            // Not a rule for any host: it would send the shadow where the site is, to be compared with itself.
            ConnectTo = given.ConnectTo.Where(c => c.FromHost.Length > 0).ToList(),
            LocalAddress = given.LocalAddress,
            AddressFamily = given.AddressFamily,
            MinTls = given.MinTls,
            ConnectTimeout = given.ConnectTimeout,
            Offline = given.Offline,
            Revocation = given.Revocation,
            RevocationStrict = given.RevocationStrict
        };
        var handler = StreamTransport.CreateHandler(options.ClientCertificate, transport, options.Trust, options.ShadowBaseUri);
        handler.SslOptions.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
            StreamTransport.Judge(transport, options.ShadowBaseUri.IdnHost, (options.ShadowBaseUri.IdnHost, options.ShadowBaseUri.Port),
                cert, chain, errors, options.Trust, why => _notes.Refused = why, options.AcceptWith);
        handler.SslOptions.LocalCertificateSelectionCallback =
            ApiClient.NoticeRequest(options.ClientCertificate, (_, _) => _notes.CertificateWanted = true);
        handler.AllowAutoRedirect = false;
        // The headers a job carries are the gateway's: see MtlsGateway.HeadBytes.
        handler.RequestHeaderEncodingSelector = static (_, _) => MtlsGateway.HeadBytes;
        handler.ResponseHeaderEncodingSelector = static (_, _) => MtlsGateway.HeadBytes;
        handler.UseCookies = false;   // one handler for all callers: a kept cookie would go out with somebody else's request
        _http = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = options.Timeout is { Ticks: > 0 } t ? t : TimeSpan.FromSeconds(10)
        };

        int workerCount = Math.Clamp(options.MaxWorkers, 1, 16);
        _workers = new Task[workerCount];
        for (int i = 0; i < workerCount; i++)
            _workers[i] = Task.Run(() => WorkerLoopAsync(_cts.Token), CancellationToken.None);
    }

    /// <summary>Resolves <paramref name="rawPathAndQuery"/> safely against <paramref name="baseUri"/>,
    /// preserving any non-root base path prefix on <paramref name="baseUri"/> and rejecting any
    /// protocol-relative (<c>//evil</c>), backslash-prefixed, or absolute off-host URI.</summary>
    public static Uri? ResolveShadowUri(Uri baseUri, string? rawPathAndQuery)
    {
        string raw = string.IsNullOrEmpty(rawPathAndQuery) ? "/" : rawPathAndQuery;
        if (raw.StartsWith("//", StringComparison.Ordinal) || raw.StartsWith("\\\\", StringComparison.Ordinal))
            return null;

        int queryIdx = raw.IndexOf('?');
        string pathPart = queryIdx >= 0 ? raw[..queryIdx] : raw;
        string queryPart = queryIdx >= 0 ? raw[queryIdx..] : "";
        if (pathPart.Contains("://", StringComparison.Ordinal) || pathPart.Contains('\\'))
            return null;
        if (!pathPart.StartsWith('/'))
            return null;

        string basePath = baseUri.AbsolutePath;
        string combinedPath;
        if (basePath.Length <= 1)
        {
            combinedPath = pathPart;
        }
        else
        {
            string trimmedBase = basePath.TrimEnd('/');
            combinedPath = trimmedBase + pathPart;
        }

        string candidateStr = $"{baseUri.Scheme}://{baseUri.Authority}{combinedPath}{queryPart}";
        if (!Uri.TryCreate(candidateStr, UriKind.Absolute, out var resolved))
            return null;

        if (!resolved.Scheme.Equals(baseUri.Scheme, StringComparison.OrdinalIgnoreCase) ||
            !resolved.IdnHost.Equals(baseUri.IdnHost, StringComparison.OrdinalIgnoreCase) ||
            resolved.Port != baseUri.Port)
            return null;

        return resolved;
    }

    /// <summary>Returns true when a request should be shadowed (checks loop header, sampling rate,
    /// and optional declared content length).</summary>
    public bool ShouldShadow(IReadOnlyList<KeyValuePair<string, string>> requestHeaders, long? contentLength = null)
    {
        if (Volatile.Read(ref _disposed) != 0) return false;
        foreach (var h in requestHeaders)
        {
            if (h.Key.Equals(LoopHeaderName, StringComparison.OrdinalIgnoreCase))
                return false;
            if (h.Key.Equals("Upgrade", StringComparison.OrdinalIgnoreCase))
                return false;
        }
        if (contentLength is { } cl && cl > _options.MaxBodyBytes)
        {
            Interlocked.Increment(ref _skippedOversized);
            return false;
        }
        if (_options.Rate <= 0.0) return false;
        if (_options.Rate >= 1.0) return true;
        lock (_rngLock) return _rng.NextDouble() <= _options.Rate;
    }

    public static bool IsStreamingResponse(IReadOnlyList<KeyValuePair<string, string>> responseHeaders)
    {
        foreach (var h in responseHeaders)
        {
            if (h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) &&
                h.Value.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public void RecordSkippedOversized() => Interlocked.Increment(ref _skippedOversized);

    public bool TryEnqueue(ShadowJob job)
    {
        if (Volatile.Read(ref _disposed) != 0) return false;
        if (_channel.Writer.TryWrite(job))
        {
            Interlocked.Increment(ref _enqueued);
            return true;
        }
        Interlocked.Increment(ref _dropped);
        return false;
    }

    public IReadOnlyList<ShadowDiffRecord> GetDiffs() { lock (_diffs) return _diffs.ToArray(); }

    private async Task WorkerLoopAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var job in _channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                await ExecuteJobAsync(job, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task ExecuteJobAsync(ShadowJob job, CancellationToken ct)
    {
        var targetUri = ResolveShadowUri(_options.ShadowBaseUri, job.PathAndQuery);
        if (targetUri is null)
        {
            string safeBase = HarWriter.RecordedUrl(_options.ShadowBaseUri.AbsoluteUri, _options.IncludeSecrets);
            var rejected = new ShadowDiffRecord(
                DateTime.UtcNow,
                job.Method,
                HarWriter.RecordedUrl(job.PathAndQuery, _options.IncludeSecrets),
                safeBase,
                job.PrimaryResponse.StatusCode,
                ShadowStatus: null,
                Math.Round(job.PrimaryMs, 2),
                ShadowMs: 0,
                Identical: false,
                ShadowError: "Refused off-host or invalid shadow request target.",
                Array.Empty<HeaderDiff>(),
                Array.Empty<BodyDiff>());
            RecordDiff(rejected, job, safeBase, exportEligible: false);
            Interlocked.Increment(ref _errors);
            Interlocked.Increment(ref _completed);
            return;
        }

        string safeUrl = HarWriter.RecordedUrl(targetUri.AbsoluteUri, _options.IncludeSecrets);
        var sw = Stopwatch.StartNew();

        try
        {
            using var req = new HttpRequestMessage(new HttpMethod(job.Method), targetUri);
            req.Headers.TryAddWithoutValidation(LoopHeaderName, "1");
            var bodyHeaders = new List<KeyValuePair<string, string>>();
            foreach (var h in job.RequestHeaders)
            {
                if (HopByHop.Is(h.Key) ||
                    h.Key.Equals(LoopHeaderName, StringComparison.OrdinalIgnoreCase) ||
                    h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!req.Headers.TryAddWithoutValidation(h.Key, h.Value))
                    bodyHeaders.Add(h);
            }

            bool allowsBody = job.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                || job.Method.Equals("PUT", StringComparison.OrdinalIgnoreCase)
                || job.Method.Equals("PATCH", StringComparison.OrdinalIgnoreCase);
            if (job.RequestBody.Length > 0 || allowsBody)
            {
                req.Content = new ByteArrayContent(job.RequestBody);
                if (!string.IsNullOrEmpty(job.RequestContentType) && MediaTypeHeaderValue.TryParse(job.RequestContentType, out var mt))
                    req.Content.Headers.ContentType = mt;
                foreach (var bh in bodyHeaders)
                    req.Content.Headers.TryAddWithoutValidation(bh.Key, bh.Value);
            }

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            _notes.CertificateWanted = false;   // it answers without one
            var shadowHeaders = new List<KeyValuePair<string, string>>();
            string? location = MtlsGateway.AddressAsSent(resp.Headers, "Location");
            string? contentLocation = MtlsGateway.AddressAsSent(resp.Content.Headers, "Content-Location");
            foreach (var h in resp.Headers)
                if (!HopByHop.Is(h.Key))
                    foreach (var v in h.Value) shadowHeaders.Add(new(h.Key, h.Key == "Location" ? location ?? v : v));
            foreach (var h in resp.Content.Headers)
                if (!HopByHop.Is(h.Key))
                    foreach (var v in h.Value) shadowHeaders.Add(new(h.Key, h.Key == "Content-Location" ? contentLocation ?? v : v));

            if (IsStreamingResponse(shadowHeaders))
            {
                RecordSkippedOversized();
                return;
            }

            var (shadowBody, shadowExceeded) = await ReadBoundedAsync(resp.Content, _options.MaxBodyBytes, ct).ConfigureAwait(false);
            if (shadowExceeded)
            {
                RecordSkippedOversized();
                return;
            }
            sw.Stop();

            string? shadowCt = resp.Content.Headers.ContentType?.ToString();
            var shadowSnap = new ResponseSnapshot((int)resp.StatusCode, shadowHeaders, shadowBody, shadowCt);
            var diff = ResponseDiff.Compare(job.PrimaryResponse, shadowSnap, _diffOptions);

            var safeHeaderDiffs = RedactHeaderDiffs(diff.Headers, _options.IncludeSecrets);
            var safeBodyDiffs = RedactBodyDiffs(diff.Body, job.PrimaryResponse.ContentType ?? shadowCt, _options.IncludeSecrets);
            var record = new ShadowDiffRecord(
                DateTime.UtcNow,
                job.Method,
                HarWriter.RecordedUrl(job.PathAndQuery, _options.IncludeSecrets),
                safeUrl,
                job.PrimaryResponse.StatusCode,
                (int)resp.StatusCode,
                Math.Round(job.PrimaryMs, 2),
                Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                diff.Identical,
                ShadowError: null,
                safeHeaderDiffs,
                safeBodyDiffs);

            RecordDiff(record, job, safeUrl, exportEligible: true);
            if (!diff.Identical) Interlocked.Increment(ref _drifted);
            Interlocked.Increment(ref _completed);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            var record = new ShadowDiffRecord(
                DateTime.UtcNow,
                job.Method,
                HarWriter.RecordedUrl(job.PathAndQuery, _options.IncludeSecrets),
                safeUrl,
                job.PrimaryResponse.StatusCode,
                ShadowStatus: null,
                Math.Round(job.PrimaryMs, 2),
                Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                Identical: false,
                ShadowError: MtlsGateway.Explain(ex, _notes, _options.ClientCertificate),
                Array.Empty<HeaderDiff>(),
                Array.Empty<BodyDiff>());

            RecordDiff(record, job, safeUrl, exportEligible: true);
            Interlocked.Increment(ref _errors);
            Interlocked.Increment(ref _completed);
        }
    }

    private static async Task<(byte[] Bytes, bool Exceeded)> ReadBoundedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is { } declared && declared > maxBytes)
            return (Array.Empty<byte>(), true);

        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buf = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int n;
            while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
            {
                if (ms.Length + n > maxBytes)
                    return (Array.Empty<byte>(), true);
                ms.Write(buf, 0, n);
            }
            return (ms.ToArray(), false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static string RedactHeaderValue(string name, string value, bool includeSecrets)
    {
        if (includeSecrets) return value;
        if (SecretHeaders.IsSecret(name)) return "[REDACTED]";
        if (UrlHeaders.Contains(name, StringComparer.OrdinalIgnoreCase))
            return HarWriter.RecordedUrl(value, includeSecrets: false);
        return value;
    }

    private static IReadOnlyList<HeaderDiff> RedactHeaderDiffs(IReadOnlyList<HeaderDiff> diffs, bool includeSecrets)
    {
        if (includeSecrets || diffs.Count == 0) return diffs;
        var list = new List<HeaderDiff>(diffs.Count);
        foreach (var d in diffs)
        {
            string? before = d.Before is null ? null : RedactHeaderValue(d.Name, d.Before, false);
            string? after = d.After is null ? null : RedactHeaderValue(d.Name, d.After, false);
            list.Add(new HeaderDiff(d.Name, before, after));
        }
        return list;
    }

    private static bool PathNamesSecretField(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string normalized = path.StartsWith("$.", StringComparison.Ordinal) ? path[2..] : path.TrimStart('$', '.');
        foreach (string rawSeg in normalized.Split('.'))
        {
            string seg = rawSeg;
            int bracket = seg.IndexOf('[');
            if (bracket >= 0) seg = seg[..bracket];
            if (seg.Length > 0 && MarkdownSecrets.IsSecretField(seg))
                return true;
        }
        return false;
    }

    private static IReadOnlyList<BodyDiff> RedactBodyDiffs(IReadOnlyList<BodyDiff> diffs, string? contentType, bool includeSecrets)
    {
        if (includeSecrets || diffs.Count == 0) return diffs;
        var list = new List<BodyDiff>(diffs.Count);
        foreach (var d in diffs)
        {
            if (PathNamesSecretField(d.Path))
            {
                list.Add(new BodyDiff(d.Path, d.Kind, d.Before is null ? null : "[REDACTED]", d.After is null ? null : "[REDACTED]"));
            }
            else if (d.Path == "(body)")
            {
                string? before = d.Before is null ? null : MarkdownSecrets.RedactBody(d.Before, contentType, false);
                string? after = d.After is null ? null : MarkdownSecrets.RedactBody(d.After, contentType, false);
                list.Add(new BodyDiff(d.Path, d.Kind, before, after));
            }
            else
            {
                list.Add(d);
            }
        }
        return list;
    }

    private static string FormatExportedBody(byte[] body, string? contentType, bool includeSecrets)
    {
        if (body.Length == 0) return "";
        if (contentType is not null &&
            (contentType.Contains("octet-stream", StringComparison.OrdinalIgnoreCase) ||
             contentType.Contains("protobuf", StringComparison.OrdinalIgnoreCase) ||
             contentType.Contains("application/grpc", StringComparison.OrdinalIgnoreCase)))
            return "";
        if (Array.IndexOf(body, (byte)0) >= 0)
            return "";
        string text = Encoding.UTF8.GetString(body);
        if (text.Contains('\uFFFD'))
            return "";
        return MarkdownSecrets.RedactBody(text, contentType, includeSecrets);
    }

    private void RecordDiff(ShadowDiffRecord record, ShadowJob job, string safeUrl, bool exportEligible)
    {
        KeepDiff(record);

        if (exportEligible &&
            _options.ExportSuitePath is not null &&
            Interlocked.Increment(ref _exportedCount) <= MaxExportedRequests)
        {
            var model = new RequestModel
            {
                Method = job.Method,
                Path = safeUrl,
                ContentType = job.RequestContentType ?? "application/json",
                Body = FormatExportedBody(job.RequestBody, job.RequestContentType, _options.IncludeSecrets),
                AuthType = "None"
            };
            foreach (var h in job.RequestHeaders)
            {
                if (HopByHop.Is(h.Key) || h.Key.Equals(LoopHeaderName, StringComparison.OrdinalIgnoreCase))
                    continue;
                model.Headers.Add(new HeaderRow
                {
                    Name = h.Key,
                    Value = RedactHeaderValue(h.Key, h.Value, _options.IncludeSecrets),
                    Enabled = true
                });
            }
            model.Assertions.Add(new AssertionRule
            {
                Enabled = true,
                Target = AssertTarget.Status,
                Op = AssertOp.Equals,
                Value = job.PrimaryResponse.StatusCode.ToString()
            });
            _exportedRequests.Enqueue(new CollectionNode
            {
                Name = $"{job.Method} {record.PathAndQuery}",
                IsFolder = false,
                Request = model
            });
        }

        _onDiff?.Invoke(record);
    }

    /// <summary>Keeps a record for the report, within its limit. One that found no difference says
    /// the least, so those go first, the oldest before the rest: a drift near the start is still in the
    /// report after thousands of exchanges that agree.</summary>
    private void KeepDiff(ShadowDiffRecord record)
    {
        lock (_diffs)
        {
            if (_diffs.Count >= MaxStoredDiffs)
            {
                _diffsLeftOut++;
                if (_identicalDiffs.TryDequeue(out var least)) _diffs.Remove(least);
                else if (record.Identical) return;
                else { _diffs.RemoveFirst(); _driftsLeftOut++; }
            }
            var kept = _diffs.AddLast(record);
            if (record.Identical) _identicalDiffs.Enqueue(kept);
        }
    }

    private static void WriteFileAtomic(string path, string contents)
    {
        string full = Path.GetFullPath(path);
        if (Path.GetDirectoryName(full) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);
        string tmp = $"{full}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmp, contents, new UTF8Encoding(false));
            AppState.ReplaceWithRetry(tmp, full);
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    /// <summary>Completes the queue, drains in-flight shadow requests up to <paramref name="drainTimeout"/>,
    /// and atomically writes <c>--shadow-diff</c> / <c>--shadow-export-suite</c> files once if configured.</summary>
    public async Task FlushAndWriteOutputsAsync(TimeSpan? drainTimeout = null)
    {
        if (Interlocked.Exchange(ref _flushed, 1) != 0) return;
        _channel.Writer.TryComplete();
        var wait = drainTimeout ?? TimeSpan.FromSeconds(5);
        try { await Task.WhenAll(_workers).WaitAsync(wait).ConfigureAwait(false); }
        catch { /* timeout or cancel during shutdown */ }

        try
        {
            if (!string.IsNullOrWhiteSpace(_options.DiffOutputPath))
                WriteFileAtomic(_options.DiffOutputPath, ExportDiffReportJson());
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(_options.ExportSuitePath))
                WriteFileAtomic(_options.ExportSuitePath, ExportSuiteJson());
        }
    }

    public string ExportDiffReportJson()
    {
        var items = GetDiffs();
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("shadowTarget", HarWriter.RecordedUrl(_options.ShadowBaseUri.AbsoluteUri, _options.IncludeSecrets));
            w.WriteNumber("rate", _options.Rate);
            w.WriteNumber("enqueued", EnqueuedCount);
            w.WriteNumber("completed", CompletedCount);
            w.WriteNumber("drifted", DriftedCount);
            w.WriteNumber("errors", ErrorCount);
            w.WriteNumber("dropped", DroppedCount);
            w.WriteNumber("skippedOversized", SkippedOversizedCount);
            w.WriteNumber("diffsLeftOut", DiffsLeftOut);
            w.WriteNumber("driftsLeftOut", DriftsLeftOut);
            w.WriteStartArray("diffs");
            foreach (var d in items)
            {
                w.WriteStartObject();
                w.WriteString("timestampUtc", d.TimestampUtc.ToString("O"));
                w.WriteString("method", d.Method);
                w.WriteString("path", d.PathAndQuery);
                w.WriteString("shadowUrl", d.ShadowUrl);
                w.WriteNumber("primaryStatus", d.PrimaryStatus);
                if (d.ShadowStatus is { } ss) w.WriteNumber("shadowStatus", ss); else w.WriteNull("shadowStatus");
                w.WriteNumber("primaryMs", d.PrimaryMs);
                w.WriteNumber("shadowMs", d.ShadowMs);
                w.WriteBoolean("identical", d.Identical);
                if (d.ShadowError is not null) w.WriteString("shadowError", d.ShadowError);
                w.WriteStartArray("headerDiffs");
                foreach (var hd in d.HeaderDiffs)
                {
                    w.WriteStartObject();
                    w.WriteString("name", hd.Name);
                    if (hd.Before is not null) w.WriteString("before", hd.Before); else w.WriteNull("before");
                    if (hd.After is not null) w.WriteString("after", hd.After); else w.WriteNull("after");
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteStartArray("bodyDiffs");
                foreach (var bd in d.BodyDiffs)
                {
                    w.WriteStartObject();
                    w.WriteString("path", bd.Path);
                    w.WriteString("kind", bd.Kind.ToString());
                    if (bd.Before is not null) w.WriteString("before", bd.Before); else w.WriteNull("before");
                    if (bd.After is not null) w.WriteString("after", bd.After); else w.WriteNull("after");
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public string ExportSuiteJson()
    {
        var folder = new CollectionNode
        {
            Name = "Shadowed Traffic Suite",
            IsFolder = true
        };
        foreach (var node in _exportedRequests) folder.Children.Add(node);
        var state = new AppState
        {
            SchemaVersion = AppState.CurrentSchemaVersion,
            Collections = new List<CollectionNode> { folder }
        };
        return JsonSerializer.Serialize(state, AppStateJson.Indented.AppState);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await FlushAndWriteOutputsAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        try { _cts.Cancel(); } catch { }
        try { await Task.WhenAll(_workers).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _http.Dispose();
        _cts.Dispose();
    }
}

/// <summary>Thread-safe forward-only bounded tee stream that copies up to <paramref name="maxBytes"/>
/// as the caller reads through <paramref name="inner"/>. Releases its capture buffer immediately if
/// the stream exceeds <paramref name="maxBytes"/>, and invokes <paramref name="onCompleted"/> once
/// only when EOF is reached (so aborted/disconnected downloads never enqueue truncated diffs).</summary>
internal sealed class ShadowTeeStream : Stream
{
    private readonly Stream _inner;
    private readonly int _maxBytes;
    private readonly Action<byte[], bool> _onCompleted;
    private readonly bool _leaveInnerOpen;
    private readonly object _gate = new();
    private MemoryStream? _capture = new();
    private byte[]? _finalBytes;
    private bool _exceeded;
    private bool _completed;

    public ShadowTeeStream(Stream inner, int maxBytes, Action<byte[], bool> onCompleted, bool leaveInnerOpen = false)
    {
        _inner = inner;
        _maxBytes = Math.Max(0, maxBytes);
        _onCompleted = onCompleted;
        _leaveInnerOpen = leaveInnerOpen;
    }

    public (byte[] Bytes, bool Exceeded) GetSnapshot()
    {
        lock (_gate)
        {
            if (_exceeded) return (Array.Empty<byte>(), true);
            if (_finalBytes is not null) return (_finalBytes, false);
            return (_capture is null ? Array.Empty<byte>() : _capture.ToArray(), false);
        }
    }

    private void Record(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return;
        lock (_gate)
        {
            if (_exceeded || _completed || _capture is null) return;
            if (_capture.Length + data.Length > _maxBytes)
            {
                _exceeded = true;
                _capture.Dispose();
                _capture = null;
                return;
            }
            _capture.Write(data);
        }
    }

    private void CompleteOnEof()
    {
        byte[] bytes;
        bool exceeded;
        lock (_gate)
        {
            if (_completed) return;
            _completed = true;
            exceeded = _exceeded;
            bytes = exceeded || _capture is null ? Array.Empty<byte>() : _capture.ToArray();
            _finalBytes = bytes;
            _capture?.Dispose();
            _capture = null;
        }
        try { _onCompleted(bytes, exceeded); } catch { }
    }

    private void AbandonOnDispose()
    {
        lock (_gate)
        {
            if (_completed) return;
            _completed = true;
            _finalBytes = _exceeded || _capture is null ? Array.Empty<byte>() : _capture.ToArray();
            _capture?.Dispose();
            _capture = null;
        }
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        int n = _inner.Read(buffer, offset, count);
        if (n > 0) Record(buffer.AsSpan(offset, n));
        else CompleteOnEof();
        return n;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        int n = await _inner.ReadAsync(buffer, ct).ConfigureAwait(false);
        if (n > 0) Record(buffer.Span[..n]);
        else CompleteOnEof();
        return n;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _inner.Flush();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            AbandonOnDispose();
            if (!_leaveInnerOpen) _inner.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        AbandonOnDispose();
        if (!_leaveInnerOpen) await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}
