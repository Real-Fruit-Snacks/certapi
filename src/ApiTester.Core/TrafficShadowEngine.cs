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
    int? Seed = null);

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
/// and <c>certapi twin --diff</c>. Uses a bounded drop-oldest/drop-write channel, enforces
/// <c>X-Certapi-Shadow: 1</c> loop prevention, redacts secrets via <see cref="HarWriter.RecordedUrl"/>
/// and <see cref="SecretHeaders"/>, compares responses with <see cref="ResponseDiff"/>, and optionally
/// exports a runnable <see cref="AppState"/> regression suite.</summary>
public sealed class TrafficShadowEngine : IAsyncDisposable
{
    public const string LoopHeaderName = "X-Certapi-Shadow";
    private const int MaxStoredDiffs = 5_000;
    private const int MaxExportedRequests = 500;

    private readonly ShadowOptions _options;
    private readonly Action<ShadowDiffRecord>? _onDiff;
    private readonly DiffOptions _diffOptions;
    private readonly Channel<ShadowJob> _channel;
    private readonly HttpClient _http;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task[] _workers;
    private readonly ConcurrentQueue<ShadowDiffRecord> _diffs = new();
    private readonly ConcurrentQueue<CollectionNode> _exportedRequests = new();
    private readonly object _rngLock = new();
    private readonly Random _rng;

    private long _enqueued;
    private long _completed;
    private long _drifted;
    private long _errors;
    private long _dropped;
    private long _skippedOversized;
    private int _disposed;

    public int MaxBodyBytes => _options.MaxBodyBytes;
    public long EnqueuedCount => Interlocked.Read(ref _enqueued);
    public long CompletedCount => Interlocked.Read(ref _completed);
    public long DriftedCount => Interlocked.Read(ref _drifted);
    public long ErrorCount => Interlocked.Read(ref _errors);
    public long DroppedCount => Interlocked.Read(ref _dropped);
    public long SkippedOversizedCount => Interlocked.Read(ref _skippedOversized);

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
        _channel = Channel.CreateBounded<ShadowJob>(new BoundedChannelOptions(cap)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = false,
            SingleWriter = false
        });

        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = options.Insecure,
            ExtraRoots = options.ExtraRoots,
            Proxy = ProxyMode.None
        };
        var handler = StreamTransport.CreateHandler(options.ClientCertificate, transport, null, options.ShadowBaseUri);
        handler.AllowAutoRedirect = false;
        _http = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = options.Timeout is { Ticks: > 0 } t ? t : TimeSpan.FromSeconds(10)
        };

        int workerCount = Math.Clamp(options.MaxWorkers, 1, 16);
        _workers = new Task[workerCount];
        for (int i = 0; i < workerCount; i++)
            _workers[i] = Task.Run(() => WorkerLoopAsync(_cts.Token), CancellationToken.None);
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

    public IReadOnlyList<ShadowDiffRecord> GetDiffs() => _diffs.ToArray();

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
        var targetUri = new Uri(_options.ShadowBaseUri, job.PathAndQuery);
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

            if (job.RequestBody.Length > 0 || job.Method is "POST" or "PUT" or "PATCH")
            {
                req.Content = new ByteArrayContent(job.RequestBody);
                if (!string.IsNullOrEmpty(job.RequestContentType) && MediaTypeHeaderValue.TryParse(job.RequestContentType, out var mt))
                    req.Content.Headers.ContentType = mt;
                foreach (var bh in bodyHeaders)
                    req.Content.Headers.TryAddWithoutValidation(bh.Key, bh.Value);
            }

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            byte[] shadowBody = await ReadBoundedAsync(resp.Content, _options.MaxBodyBytes, ct).ConfigureAwait(false);
            sw.Stop();

            var shadowHeaders = new List<KeyValuePair<string, string>>();
            foreach (var h in resp.Headers)
                if (!HopByHop.Is(h.Key))
                    foreach (var v in h.Value) shadowHeaders.Add(new(h.Key, v));
            foreach (var h in resp.Content.Headers)
                if (!HopByHop.Is(h.Key))
                    foreach (var v in h.Value) shadowHeaders.Add(new(h.Key, v));

            string? shadowCt = resp.Content.Headers.ContentType?.ToString();
            var shadowSnap = new ResponseSnapshot((int)resp.StatusCode, shadowHeaders, shadowBody, shadowCt);
            var diff = ResponseDiff.Compare(job.PrimaryResponse, shadowSnap, _diffOptions);

            var safeHeaderDiffs = RedactHeaderDiffs(diff.Headers, _options.IncludeSecrets);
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
                diff.Body);

            RecordDiff(record, job, safeUrl);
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
                ShadowError: ex.Message,
                Array.Empty<HeaderDiff>(),
                Array.Empty<BodyDiff>());

            RecordDiff(record, job, safeUrl);
            Interlocked.Increment(ref _errors);
            Interlocked.Increment(ref _completed);
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buf = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int n;
            while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
            {
                int remaining = maxBytes - (int)ms.Length;
                if (remaining <= 0) break;
                ms.Write(buf, 0, Math.Min(n, remaining));
            }
            return ms.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static IReadOnlyList<HeaderDiff> RedactHeaderDiffs(IReadOnlyList<HeaderDiff> diffs, bool includeSecrets)
    {
        if (includeSecrets || diffs.Count == 0) return diffs;
        var list = new List<HeaderDiff>(diffs.Count);
        foreach (var d in diffs)
        {
            if (SecretHeaders.IsSecret(d.Name))
                list.Add(new HeaderDiff(d.Name, d.Before is null ? null : "[REDACTED]", d.After is null ? null : "[REDACTED]"));
            else
                list.Add(d);
        }
        return list;
    }

    private void RecordDiff(ShadowDiffRecord record, ShadowJob job, string safeUrl)
    {
        while (_diffs.Count >= MaxStoredDiffs) _diffs.TryDequeue(out _);
        _diffs.Enqueue(record);

        if (_options.ExportSuitePath is not null && _exportedRequests.Count < MaxExportedRequests)
        {
            var model = new RequestModel
            {
                Method = job.Method,
                Path = safeUrl,
                ContentType = job.RequestContentType ?? "application/json",
                Body = job.RequestBody.Length > 0 ? Encoding.UTF8.GetString(job.RequestBody) : "",
                AuthType = "None"
            };
            foreach (var h in job.RequestHeaders)
            {
                if (HopByHop.Is(h.Key) || h.Key.Equals(LoopHeaderName, StringComparison.OrdinalIgnoreCase))
                    continue;
                model.Headers.Add(new HeaderRow
                {
                    Name = h.Key,
                    Value = !_options.IncludeSecrets && SecretHeaders.IsSecret(h.Key) ? "[REDACTED]" : h.Value,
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

    /// <summary>Completes the queue, drains in-flight shadow requests up to <paramref name="drainTimeout"/>,
    /// and writes <c>--shadow-diff</c> / <c>--shadow-export-suite</c> files if configured.</summary>
    public async Task FlushAndWriteOutputsAsync(TimeSpan? drainTimeout = null)
    {
        _channel.Writer.TryComplete();
        var wait = drainTimeout ?? TimeSpan.FromSeconds(5);
        try { await Task.WhenAll(_workers).WaitAsync(wait).ConfigureAwait(false); }
        catch { /* timeout or cancel during shutdown */ }

        if (!string.IsNullOrWhiteSpace(_options.DiffOutputPath))
        {
            if (Path.GetDirectoryName(Path.GetFullPath(_options.DiffOutputPath)) is { Length: > 0 } dir)
                Directory.CreateDirectory(dir);
            File.WriteAllText(_options.DiffOutputPath, ExportDiffReportJson(), new UTF8Encoding(false));
        }

        if (!string.IsNullOrWhiteSpace(_options.ExportSuitePath))
        {
            if (Path.GetDirectoryName(Path.GetFullPath(_options.ExportSuitePath)) is { Length: > 0 } dir)
                Directory.CreateDirectory(dir);
            File.WriteAllText(_options.ExportSuitePath, ExportSuiteJson(), new UTF8Encoding(false));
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
        return JsonSerializer.Serialize(state, AppStateJsonIndented.Default.AppState);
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

/// <summary>Forward-only bounded tee stream that copies up to <paramref name="maxBytes"/> as the
/// caller reads through <paramref name="inner"/>. Releases its capture buffer immediately if the
/// stream exceeds <paramref name="maxBytes"/>, and invokes <paramref name="onCompleted"/> once on
/// EOF or disposal.</summary>
internal sealed class ShadowTeeStream : Stream
{
    private readonly Stream _inner;
    private readonly int _maxBytes;
    private readonly Action<byte[], bool> _onCompleted;
    private MemoryStream? _capture = new();
    private bool _exceeded;
    private int _completed;

    public ShadowTeeStream(Stream inner, int maxBytes, Action<byte[], bool> onCompleted)
    {
        _inner = inner;
        _maxBytes = Math.Max(0, maxBytes);
        _onCompleted = onCompleted;
    }

    public byte[] CapturedBytes => _exceeded || _capture is null ? Array.Empty<byte>() : _capture.ToArray();
    public bool Exceeded => _exceeded;

    private void Record(ReadOnlySpan<byte> data)
    {
        if (_exceeded || _capture is null || data.Length == 0) return;
        if (_capture.Length + data.Length > _maxBytes)
        {
            _exceeded = true;
            _capture.Dispose();
            _capture = null;
            return;
        }
        _capture.Write(data);
    }

    private void CompleteOnce()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0) return;
        byte[] bytes = _exceeded || _capture is null ? Array.Empty<byte>() : _capture.ToArray();
        _capture?.Dispose();
        _capture = null;
        try { _onCompleted(bytes, _exceeded); } catch { }
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        int n = _inner.Read(buffer, offset, count);
        if (n > 0) Record(buffer.AsSpan(offset, n));
        else CompleteOnce();
        return n;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        int n = await _inner.ReadAsync(buffer, ct).ConfigureAwait(false);
        if (n > 0) Record(buffer.Span[..n]);
        else CompleteOnce();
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
            CompleteOnce();
            _inner.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        CompleteOnce();
        await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}
