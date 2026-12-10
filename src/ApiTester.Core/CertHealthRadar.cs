using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

public sealed record CertHealthItem(
    string Source,
    string Name,
    string Status,
    string? Subject,
    string? Issuer,
    string? Thumbprint,
    DateTimeOffset? NotAfterUtc,
    double? DaysRemaining,
    bool Trusted,
    bool Revoked,
    string? Protocol,
    string Detail);

public sealed record CertHealthReport(
    DateTimeOffset CheckedUtc,
    int WarnDays,
    int FailDays,
    int OkCount,
    int WarnCount,
    int FailCount,
    IReadOnlyList<CertHealthItem> Items)
{
    public bool AllHealthy => FailCount == 0;
}

[JsonSerializable(typeof(CertHealthReport))]
[JsonSerializable(typeof(CertHealthItem))]
[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal sealed partial class CertHealthJsonContext : JsonSerializerContext { }

/// <summary>Fleet &amp; store certificate health radar: audits local store client certificates and
/// optional remote TLS endpoints concurrently for expiry windows, trust/pin validation, and
/// optional OCSP/CRL revocation.</summary>
public static class CertHealthRadar
{
    public static string SerializeJson(CertHealthReport report) =>
        JsonSerializer.Serialize(report, CertHealthJsonContext.Default.CertHealthReport);

    public static async Task<CertHealthReport> RunAsync(
        IReadOnlyList<CertificateInfo> storeCerts,
        IReadOnlyList<string> targetUrls,
        TransportOptions transport,
        TrustPredicates? trustPredicates = null,
        X509Certificate2? clientCertificate = null,
        bool checkRevocation = false,
        int warnDays = 30,
        int failDays = 14,
        int concurrency = 8,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var items = new ConcurrentBag<CertHealthItem>();

        // 1. Local Windows/OS store certificates
        foreach (var c in storeCerts)
        {
            var notAfterUtc = c.NotAfter.Kind == DateTimeKind.Utc
                ? new DateTimeOffset(c.NotAfter, TimeSpan.Zero)
                : new DateTimeOffset(c.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            double daysLeft = (notAfterUtc - now).TotalDays;
            bool revoked = false;
            string revNote = "";
            if (checkRevocation && c.Certificate is not null)
            {
                var details = CertificateInspector.Inspect(c.Certificate, checkRevocation: true);
                if (details.ChainStatus.Any(e => e.Contains("Revoked", StringComparison.OrdinalIgnoreCase)))
                {
                    revoked = true;
                    revNote = "revoked";
                }
            }

            string status = EvaluateStatus(daysLeft, trusted: true, revoked, warnDays, failDays);
            string detail = revoked
                ? $"REVOKED ({daysLeft:0.#} d remaining)"
                : daysLeft <= 0
                    ? $"expired {Math.Abs(daysLeft):0.#} d ago"
                    : string.Create(CultureInfo.InvariantCulture, $"expires in {daysLeft:0.#} d ({notAfterUtc:yyyy-MM-dd})");

            items.Add(new CertHealthItem(
                Source: "store",
                Name: c.Subject,
                Status: status,
                Subject: c.Subject,
                Issuer: c.Issuer,
                Thumbprint: c.Thumbprint,
                NotAfterUtc: notAfterUtc,
                DaysRemaining: Math.Round(daysLeft, 1),
                Trusted: true,
                Revoked: revoked,
                Protocol: null,
                Detail: string.IsNullOrEmpty(revNote) ? detail : $"{detail}; {revNote}"));
        }

        // 2. Remote TLS endpoints (bounded concurrency)
        int maxConc = Math.Clamp(concurrency, 1, 64);
        var perTargetTimeout = timeout ?? TimeSpan.FromSeconds(15);
        using var gate = new SemaphoreSlim(maxConc, maxConc);
        var tasks = new List<Task>(targetUrls.Count);

        foreach (string rawTarget in targetUrls)
        {
            string url = rawTarget.Trim();
            if (string.IsNullOrEmpty(url)) continue;

            tasks.Add(Task.Run(async () =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var item = await ProbeEndpointAsync(
                        url, transport, trustPredicates, clientCertificate,
                        checkRevocation, warnDays, failDays, perTargetTimeout, now, ct).ConfigureAwait(false);
                    items.Add(item);
                }
                finally
                {
                    gate.Release();
                }
            }, ct));
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);

        var ordered = items
            .OrderBy(i => i.Status == "fail" ? 0 : i.Status == "warn" ? 1 : 2)
            .ThenBy(i => i.DaysRemaining ?? double.MinValue)
            .ThenBy(i => i.Source, StringComparer.Ordinal)
            .ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new CertHealthReport(
            CheckedUtc: now,
            WarnDays: warnDays,
            FailDays: failDays,
            OkCount: ordered.Count(i => i.Status == "ok"),
            WarnCount: ordered.Count(i => i.Status == "warn"),
            FailCount: ordered.Count(i => i.Status == "fail"),
            Items: ordered);
    }

    private static async Task<CertHealthItem> ProbeEndpointAsync(
        string rawUrl,
        TransportOptions transport,
        TrustPredicates? trustPredicates,
        X509Certificate2? clientCertificate,
        bool checkRevocation,
        int warnDays,
        int failDays,
        TimeSpan timeout,
        DateTimeOffset now,
        CancellationToken ct)
    {
        string safeUrl = MarkdownSecrets.RedactUrl(rawUrl);
        string normalized = rawUrl.Contains("://", StringComparison.Ordinal) ? rawUrl : "https://" + rawUrl;
        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            return new CertHealthItem("endpoint", safeUrl, "fail", null, null, null, null, null, false, false, null, "Invalid target URL");
        }

        int port = uri.IsDefaultPort ? 443 : uri.Port;
        var probeTransport = checkRevocation && transport.Revocation == RevocationMode.None
            ? transport with { Revocation = RevocationMode.Online }
            : transport;

        var probe = await TlsProbe.ProbeAsync(
            uri.Host.Trim('[', ']'), port, StartTls.None, transport.Sni ?? uri.Host.Trim('[', ']'),
            clientCertificate, ["http/1.1"], probeTransport, timeout, ct).ConfigureAwait(false);

        if (!probe.Connected || probe.Error is not null)
        {
            return new CertHealthItem("endpoint", safeUrl, "fail", null, null, null, null, null, false, false,
                probe.Protocol, $"TLS probe failed: {probe.Error ?? "unable to connect"}");
        }

        var leaf = probe.Chain.FirstOrDefault();
        if (leaf is null)
        {
            return new CertHealthItem("endpoint", safeUrl, "fail", null, null, null, null, null, false, false,
                probe.Protocol, "Server presented no certificate.");
        }

        var notAfterUtc = leaf.NotAfter.Kind == DateTimeKind.Utc
            ? new DateTimeOffset(leaf.NotAfter, TimeSpan.Zero)
            : new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        double daysLeft = (notAfterUtc - now).TotalDays;

        bool trusted = probe.ServerTrusted || transport.IgnoreServerCertificateErrors;
        bool revoked = false;
        if (!trusted && trustPredicates is not null && probe.ChainPems is { Count: > 0 })
        {
            try
            {
                using var leafCert = X509Certificate2.CreateFromPem(probe.ChainPems[0]);
                if (trustPredicates.For(uri.Host)(leafCert))
                    trusted = true;
            }
            catch { /* fall back to probe trust verdict */ }
        }
        if (checkRevocation && probe.ChainPems is { Count: > 0 })
        {
            try
            {
                using var leafCert = X509Certificate2.CreateFromPem(probe.ChainPems[0]);
                var insp = CertificateInspector.Inspect(leafCert, checkRevocation: true);
                if (insp.ChainStatus.Any(e => e.Contains("Revoked", StringComparison.OrdinalIgnoreCase)))
                    revoked = true;
            }
            catch { /* best effort revocation check */ }
        }

        string status = EvaluateStatus(daysLeft, trusted, revoked, warnDays, failDays);
        var parts = new List<string>();
        if (revoked) parts.Add("REVOKED");
        if (!trusted) parts.Add($"untrusted ({probe.TrustProblem ?? "chain error"})");
        parts.Add(daysLeft <= 0
            ? $"expired {Math.Abs(daysLeft):0.#} d ago"
            : string.Create(CultureInfo.InvariantCulture, $"expires in {daysLeft:0.#} d ({notAfterUtc:yyyy-MM-dd})"));
        if (!string.IsNullOrEmpty(probe.Protocol)) parts.Add(probe.Protocol);

        return new CertHealthItem(
            Source: "endpoint",
            Name: safeUrl,
            Status: status,
            Subject: leaf.Subject,
            Issuer: leaf.Issuer,
            Thumbprint: leaf.Thumbprint,
            NotAfterUtc: notAfterUtc,
            DaysRemaining: Math.Round(daysLeft, 1),
            Trusted: trusted,
            Revoked: revoked,
            Protocol: probe.Protocol,
            Detail: string.Join(" · ", parts));
    }

    private static string EvaluateStatus(double daysLeft, bool trusted, bool revoked, int warnDays, int failDays)
    {
        if (revoked || !trusted || daysLeft <= failDays) return "fail";
        if (daysLeft <= warnDays) return "warn";
        return "ok";
    }

    public static string FormatText(CertHealthReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Certificate Health Radar ({report.Items.Count} total: {report.OkCount} ok, {report.WarnCount} warn, {report.FailCount} fail; warn<={report.WarnDays}d, fail<={report.FailDays}d)");
        foreach (var item in report.Items)
        {
            string tok = item.Status switch { "ok" => "[ok]", "warn" => "[!]", _ => "[x]" };
            string days = item.DaysRemaining is { } d ? string.Create(CultureInfo.InvariantCulture, $"{d,6:0.0}d") : "    n/a";
            sb.AppendLine($"  {tok} {item.Source,-8} {days}  {item.Name} — {item.Detail}");
        }
        return sb.ToString().TrimEnd();
    }

    public static string FormatPrometheus(CertHealthReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# HELP certapi_cert_expiry_days Days until certificate expiration (negative when expired).");
        sb.AppendLine("# TYPE certapi_cert_expiry_days gauge");
        sb.AppendLine("# HELP certapi_cert_health_ok 1 when certificate health is ok, 0 when warn or fail.");
        sb.AppendLine("# TYPE certapi_cert_health_ok gauge");
        foreach (var item in report.Items)
        {
            string src = EscapePromLabel(item.Source);
            string name = EscapePromLabel(item.Name);
            string status = EscapePromLabel(item.Status);
            if (item.DaysRemaining is { } d)
            {
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                    $"certapi_cert_expiry_days{{source=\"{src}\",name=\"{name}\"}} {d:0.0}"));
            }
            sb.AppendLine($"certapi_cert_health_ok{{source=\"{src}\",name=\"{name}\",status=\"{status}\"}} {(item.Status == "ok" ? 1 : 0)}");
        }
        return sb.ToString();
    }

    public static string RenderHtml(CertHealthReport report, string? version = null)
    {
        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Verdict", report.AllHealthy ? "[ok] HEALTHY" : "[x] ACTION NEEDED", report.AllHealthy ? "is-ok" : "is-fail"),
            ("Checked", report.Items.Count.ToString(CultureInfo.InvariantCulture), ""),
            ("Healthy", report.OkCount.ToString(CultureInfo.InvariantCulture), "is-ok"),
            ("Expiring Soon", report.WarnCount.ToString(CultureInfo.InvariantCulture), report.WarnCount > 0 ? "is-warn" : "is-ok"),
            ("Critical / Fail", report.FailCount.ToString(CultureInfo.InvariantCulture), report.FailCount > 0 ? "is-fail" : "is-ok")
        };

        var rows = new List<HtmlReportRow>(report.Items.Count);
        foreach (var item in report.Items)
        {
            string tok = item.Status switch { "ok" => "[ok]", "warn" => "[!]", _ => "[x]" };
            string days = item.DaysRemaining is { } d ? string.Create(CultureInfo.InvariantCulture, $"{d:0.0} d") : "n/a";
            string? detail = item.Subject is null ? null : $"Subject: {item.Subject}\nIssuer: {item.Issuer ?? "n/a"}\nThumbprint: {item.Thumbprint ?? "n/a"}";
            rows.Add(new HtmlReportRow(
                StatusToken: tok,
                Passed: item.Status == "ok",
                FilterBucket: item.Status == "ok" ? "pass" : "fail",
                Cells: [item.Source.ToUpperInvariant(), days, item.Name, item.Detail],
                Detail: detail));
        }

        return HtmlReportBuilder.RenderCustom(
            title: "Fleet Certificate Health Radar",
            subtitle: $"Warn <= {report.WarnDays}d · Fail <= {report.FailDays}d · {report.Items.Count} target(s)",
            cards: cards,
            columns: ["Status", "Source", "Remaining", "Target / Certificate", "Assessment"],
            rows: rows,
            generatedUtc: report.CheckedUtc,
            version: version);
    }

    private static string EscapePromLabel(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("\"", "\\\"", StringComparison.Ordinal)
             .Replace("\n", "\\n", StringComparison.Ordinal);
}
