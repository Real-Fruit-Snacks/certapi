using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

public sealed class GuardTargetConfig
{
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string Method { get; set; } = "GET";
    public int ExpectedStatus { get; set; } = 200;
    public double MaxLatencyMs { get; set; } = 2000;
    public int CertWarnDays { get; set; } = 30;
}

public sealed class GuardTargetSnapshot
{
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public bool Healthy { get; set; }
    public int? LastStatusCode { get; set; }
    public string? LastError { get; set; }
    public double LastLatencyMs { get; set; }
    public double P50Ms { get; set; }
    public double P95Ms { get; set; }
    public double P99Ms { get; set; }
    public double? CertExpiryDays { get; set; }
    public bool CertExpiringSoon { get; set; }
    public bool SloBreached { get; set; }
    public long TotalProbes { get; set; }
    public long FailedProbes { get; set; }
    public long SloBreaches { get; set; }
    public DateTime LastCheckedUtc { get; set; }
}

public sealed class GuardSummary
{
    public DateTime GeneratedUtc { get; set; } = DateTime.UtcNow;
    public bool AllHealthy { get; set; }
    public List<GuardTargetSnapshot> Targets { get; set; } = new();
}

[JsonSerializable(typeof(GuardSummary))]
[JsonSerializable(typeof(GuardTargetSnapshot))]
[JsonSerializable(typeof(List<GuardTargetConfig>))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true)]
internal sealed partial class PostureGuardJsonContext : JsonSerializerContext { }

/// <summary>Continuous mTLS and API posture monitor tracking endpoint reachability, status SLOs,
/// HDR-histogram latency percentiles, server certificate expiry countdowns, strict Prometheus 0.0.4
/// metrics exposition (LF-only, grouped by metric family, secret-redacted labels), and webhook alerts.</summary>
public sealed class PostureGuard : IAsyncDisposable
{
    private sealed class TargetState
    {
        public required GuardTargetConfig Config;
        public readonly object Sync = new();
        public readonly HdrHistogram Latency = new();
        public double LatencySumMs;
        public GuardTargetSnapshot Snapshot = new();
        public bool? LastAlertedHealthy;
    }

    private readonly ApiClient _client;
    private readonly X509Certificate2? _clientCert;
    private readonly TransportOptions _transport;
    private readonly Func<string, Func<X509Certificate2?, bool>>? _trustForHost;
    private readonly string? _webhookUrl;
    private readonly List<TargetState> _targets;
    private HttpListener? _metricsListener;
    private CancellationTokenSource? _metricsCts;
    private Task? _metricsLoop;

    public int MetricsPort { get; private set; }

    public PostureGuard(
        ApiClient client,
        IReadOnlyList<GuardTargetConfig> targets,
        X509Certificate2? clientCert = null,
        TransportOptions? transport = null,
        Func<string, Func<X509Certificate2?, bool>>? trustForHost = null,
        string? webhookUrl = null)
    {
        _client = client;
        _clientCert = clientCert;
        _transport = transport ?? new TransportOptions { Retries = 0 };
        _trustForHost = trustForHost;
        _webhookUrl = webhookUrl;
        _targets = targets.Select(t =>
        {
            string safeUrl = RedactUrl(t.Url);
            string safeName = string.IsNullOrWhiteSpace(t.Name) ? safeUrl : RedactUrl(t.Name);
            return new TargetState
            {
                Config = t,
                Snapshot = new GuardTargetSnapshot { Name = safeName, Url = safeUrl }
            };
        }).ToList();
    }

    public async Task<GuardSummary> ProbeOnceAsync(CancellationToken ct = default)
    {
        var tasks = _targets.Select(t => ProbeTargetAsync(t, ct)).ToArray();
        await Task.WhenAll(tasks).ConfigureAwait(false);
        return GetSummary();
    }

    private async Task ProbeTargetAsync(TargetState state, CancellationToken ct)
    {
        var cfg = state.Config;
        string host = TokenService.HostOf(cfg.Url);
        HttpMethod method;
        try { method = new HttpMethod(string.IsNullOrWhiteSpace(cfg.Method) ? "GET" : cfg.Method.Trim()); }
        catch { method = HttpMethod.Get; }

        var req = new ApiRequest
        {
            Method = method,
            Url = cfg.Url,
            DiscardBody = true
        };
        var resp = await _client.SendAsync(req, _clientCert, _transport, _trustForHost?.Invoke(host), cancellationToken: ct).ConfigureAwait(false);
        double ms = resp.Elapsed.TotalMilliseconds;
        double? certDays = resp.Connection?.ServerCertificateNotAfter is { } na
            ? (na.ToUniversalTime() - DateTime.UtcNow).TotalDays
            : null;
        bool certSoon = certDays is { } d && d <= cfg.CertWarnDays;
        bool statusOk = resp.Error is null && resp.StatusCode == cfg.ExpectedStatus;
        bool sloBreach = cfg.MaxLatencyMs > 0 && ms > cfg.MaxLatencyMs;
        bool healthy = statusOk && !certSoon && !sloBreach;

        bool transitionToAlert = false;
        GuardTargetSnapshot snapCopy;
        lock (state.Sync)
        {
            state.Snapshot.TotalProbes++;
            if (statusOk)
            {
                state.Latency.RecordMs(ms);
                state.LatencySumMs += ms;
            }
            else
            {
                state.Snapshot.FailedProbes++;
            }
            if (sloBreach) state.Snapshot.SloBreaches++;
            state.Snapshot.Healthy = healthy;
            state.Snapshot.LastStatusCode = resp.StatusCode;
            state.Snapshot.LastError = resp.Error?.Message;
            state.Snapshot.LastLatencyMs = Math.Round(ms, 2);
            state.Snapshot.P50Ms = Math.Round(state.Latency.PercentileMs(50), 2);
            state.Snapshot.P95Ms = Math.Round(state.Latency.PercentileMs(95), 2);
            state.Snapshot.P99Ms = Math.Round(state.Latency.PercentileMs(99), 2);
            state.Snapshot.CertExpiryDays = certDays is { } cd ? Math.Round(cd, 2) : null;
            state.Snapshot.CertExpiringSoon = certSoon;
            state.Snapshot.SloBreached = sloBreach;
            state.Snapshot.LastCheckedUtc = DateTime.UtcNow;

            if (state.LastAlertedHealthy != healthy && (!healthy || state.LastAlertedHealthy == false))
                transitionToAlert = true;
            snapCopy = CloneSnapshot(state.Snapshot);
        }

        if (transitionToAlert)
        {
            bool delivered = string.IsNullOrWhiteSpace(_webhookUrl);
            if (!delivered)
            {
                try
                {
                    string body = JsonSerializer.Serialize(snapCopy, PostureGuardJsonContext.Default.GuardTargetSnapshot);
                    var alertReq = new ApiRequest
                    {
                        Method = HttpMethod.Post,
                        Url = _webhookUrl!,
                        Body = body,
                        ContentType = "application/json",
                        Timeout = TimeSpan.FromSeconds(5),
                        DiscardBody = true
                    };
                    var alertResp = await _client.SendAsync(alertReq, null, new TransportOptions { Retries = 0 }, cancellationToken: ct).ConfigureAwait(false);
                    delivered = alertResp.IsSuccess;
                }
                catch { delivered = false; }
            }
            if (delivered)
                lock (state.Sync) state.LastAlertedHealthy = healthy;
        }
    }

    public GuardSummary GetSummary()
    {
        var list = new List<GuardTargetSnapshot>(_targets.Count);
        foreach (var t in _targets)
            lock (t.Sync) list.Add(CloneSnapshot(t.Snapshot));
        return new GuardSummary
        {
            GeneratedUtc = DateTime.UtcNow,
            AllHealthy = list.All(s => s.Healthy),
            Targets = list
        };
    }

    public string FormatSummaryJson() =>
        JsonSerializer.Serialize(GetSummary(), PostureGuardJsonContext.Default.GuardSummary);

    /// <summary>Formats all target posture metrics in strict Prometheus text exposition format 0.0.4:
    /// LF-only newlines, grouped strictly by metric family, with query strings redacted.</summary>
    public string FormatPrometheusMetrics()
    {
        var sb = new StringBuilder();
        var items = new List<(GuardTargetSnapshot Snap, double SumMs, long OkCount)>(_targets.Count);
        foreach (var t in _targets)
            lock (t.Sync) items.Add((CloneSnapshot(t.Snapshot), t.LatencySumMs, t.Latency.TotalCount));

        // Family 1: certapi_guard_up
        sb.Append("# HELP certapi_guard_up 1 if target meets status, latency SLO, and certificate expiry checks, else 0.\n");
        sb.Append("# TYPE certapi_guard_up gauge\n");
        foreach (var (s, _, _) in items)
            sb.Append("certapi_guard_up{").Append(LabelsFor(s)).Append("} ").Append(s.Healthy ? "1\n" : "0\n");

        // Family 2: certapi_guard_latency_ms (summary)
        sb.Append("# HELP certapi_guard_latency_ms Target latency summary in milliseconds.\n");
        sb.Append("# TYPE certapi_guard_latency_ms summary\n");
        foreach (var (s, sumMs, okCount) in items)
        {
            string lbl = LabelsFor(s);
            sb.Append("certapi_guard_latency_ms{").Append(lbl).Append(",quantile=\"0.5\"} ").Append(s.P50Ms.ToString("F2", CultureInfo.InvariantCulture)).Append('\n');
            sb.Append("certapi_guard_latency_ms{").Append(lbl).Append(",quantile=\"0.95\"} ").Append(s.P95Ms.ToString("F2", CultureInfo.InvariantCulture)).Append('\n');
            sb.Append("certapi_guard_latency_ms{").Append(lbl).Append(",quantile=\"0.99\"} ").Append(s.P99Ms.ToString("F2", CultureInfo.InvariantCulture)).Append('\n');
            sb.Append("certapi_guard_latency_ms_sum{").Append(lbl).Append("} ").Append(sumMs.ToString("F2", CultureInfo.InvariantCulture)).Append('\n');
            sb.Append("certapi_guard_latency_ms_count{").Append(lbl).Append("} ").Append(okCount).Append('\n');
        }

        // Family 3: certapi_guard_cert_expiry_days (only emitted when any target has TLS cert data)
        if (items.Any(i => i.Snap.CertExpiryDays is not null))
        {
            sb.Append("# HELP certapi_guard_cert_expiry_days Days remaining until server TLS certificate expiry.\n");
            sb.Append("# TYPE certapi_guard_cert_expiry_days gauge\n");
            foreach (var (s, _, _) in items)
                if (s.CertExpiryDays is { } days)
                    sb.Append("certapi_guard_cert_expiry_days{").Append(LabelsFor(s)).Append("} ").Append(days.ToString("F2", CultureInfo.InvariantCulture)).Append('\n');
        }

        // Family 4: certapi_guard_requests_total
        sb.Append("# HELP certapi_guard_requests_total Total probes executed per target.\n");
        sb.Append("# TYPE certapi_guard_requests_total counter\n");
        foreach (var (s, _, _) in items)
            sb.Append("certapi_guard_requests_total{").Append(LabelsFor(s)).Append("} ").Append(s.TotalProbes).Append('\n');

        // Family 5: certapi_guard_slo_breaches_total
        sb.Append("# HELP certapi_guard_slo_breaches_total Total latency SLO breaches per target.\n");
        sb.Append("# TYPE certapi_guard_slo_breaches_total counter\n");
        foreach (var (s, _, _) in items)
            sb.Append("certapi_guard_slo_breaches_total{").Append(LabelsFor(s)).Append("} ").Append(s.SloBreaches).Append('\n');

        return sb.ToString();
    }

    public void StartMetricsServer(int port = 0)
    {
        if (port == 0)
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                using var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                int candidate = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                var listener = new HttpListener();
                try
                {
                    listener.Prefixes.Add($"http://127.0.0.1:{candidate}/");
                    listener.Start();
                    _metricsListener = listener;
                    MetricsPort = candidate;
                    break;
                }
                catch (HttpListenerException)
                {
                    try { listener.Close(); } catch { }
                    if (attempt >= 7) throw;
                }
            }
        }
        else
        {
            _metricsListener = new HttpListener();
            MetricsPort = port;
            _metricsListener.Prefixes.Add($"http://127.0.0.1:{port}/");
            _metricsListener.Start();
        }
        _metricsCts = new CancellationTokenSource();
        _metricsLoop = Task.Run(() => ServeMetricsAsync(_metricsCts.Token));
    }

    private async Task ServeMetricsAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _metricsListener is not null)
        {
            HttpListenerContext? ctx;
            try { ctx = await ListenerAccept.NextAsync(_metricsListener, ct).WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            if (ctx is null) break;
            _ = Task.Run(() => HandleMetricsRequestAsync(ctx, ct), CancellationToken.None);
        }
    }

    private async Task HandleMetricsRequestAsync(HttpListenerContext ctx, CancellationToken ct)
    {
        try
        {
            string path = ctx.Request.Url?.AbsolutePath ?? "/";
            byte[] body;
            string contentType;
            int status = 200;
            if (path == "/metrics")
            {
                body = Encoding.UTF8.GetBytes(FormatPrometheusMetrics());
                contentType = "text/plain; version=0.0.4; charset=utf-8";
            }
            else if (path is "/health" or "/")
            {
                var summary = GetSummary();
                status = summary.AllHealthy ? 200 : 503;
                body = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(summary, PostureGuardJsonContext.Default.GuardSummary));
                contentType = "application/json";
            }
            else
            {
                status = 404;
                body = Encoding.UTF8.GetBytes("Not Found");
                contentType = "text/plain";
            }
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = contentType;
            ctx.Response.ContentLength64 = body.Length;
            await ctx.Response.OutputStream.WriteAsync(body, ct).ConfigureAwait(false);
            ctx.Response.Close();
        }
        catch { try { ctx.Response.Close(); } catch { } }
    }

    public static List<GuardTargetConfig> LoadTargetsFromFile(string path) =>
        JsonSerializer.Deserialize(File.ReadAllText(path), PostureGuardJsonContext.Default.ListGuardTargetConfig)
        ?? new List<GuardTargetConfig>();

    private static string LabelsFor(GuardTargetSnapshot s) =>
        $"target=\"{EscapeLabel(s.Name)}\",url=\"{EscapeLabel(s.Url)}\"";

    private static string RedactUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var u)) return value;
        var b = new UriBuilder(u) { UserName = "", Password = "", Query = "", Fragment = "" };
        return b.Uri.AbsoluteUri;
    }

    private static string EscapeLabel(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "\\n");

    private static GuardTargetSnapshot CloneSnapshot(GuardTargetSnapshot s) => new()
    {
        Name = s.Name,
        Url = s.Url,
        Healthy = s.Healthy,
        LastStatusCode = s.LastStatusCode,
        LastError = s.LastError,
        LastLatencyMs = s.LastLatencyMs,
        P50Ms = s.P50Ms,
        P95Ms = s.P95Ms,
        P99Ms = s.P99Ms,
        CertExpiryDays = s.CertExpiryDays,
        CertExpiringSoon = s.CertExpiringSoon,
        SloBreached = s.SloBreached,
        TotalProbes = s.TotalProbes,
        FailedProbes = s.FailedProbes,
        SloBreaches = s.SloBreaches,
        LastCheckedUtc = s.LastCheckedUtc
    };

    public async ValueTask DisposeAsync()
    {
        try { _metricsCts?.Cancel(); } catch { }
        try { _metricsListener?.Stop(); _metricsListener?.Close(); } catch { }
        if (_metricsLoop is not null)
            try { await _metricsLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _metricsCts?.Dispose();
    }
}
