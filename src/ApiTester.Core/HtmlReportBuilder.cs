using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>One table row in a generic ticket-ready HTML diagnostic report (used by fleet cert
/// health, contract drift, cassette diff, and custom reports).</summary>
public sealed record HtmlReportRow(
    string StatusToken,
    bool Passed,
    string FilterBucket,
    IReadOnlyList<string> Cells,
    string? Detail = null);

/// <summary>Self-contained, zero-CDN Cyclorama Dawn v2.3.2 HTML5 diagnostic report builder.
/// Enforces strict static SHA-256 CSP isolation (zero inline styles, zero inline event handlers,
/// zero script JSON islands, <c>http(s)</c>-only hrefs), default secret redaction via
/// <see cref="MarkdownSecrets"/>, dark mode (<c>LX 263</c>) default with opt-in light
/// (<c>LX 512</c>) toggle, print-ready styles, and client-side row search/filtering.</summary>
public static partial class HtmlReportBuilder
{
    private static readonly string StaticCss = RawStaticCss.Replace("\r\n", "\n").Replace('\r', '\n');
    private static readonly string StaticJs = RawStaticJs.Replace("\r\n", "\n").Replace('\r', '\n');
    private static readonly string CssSha256 = ComputeBase64Sha256(StaticCss);
    private static readonly string JsSha256 = ComputeBase64Sha256(StaticJs);

    private const string RawStaticCss = """
        :root {
          --bg: #050507;
          --surface: #0D1016;
          --surface-2: #141922;
          --border: #242C38;
          --ink: #EDF1F5;
          --muted: #8A94A3;
          --steel: #1F547A;
          --steel-hi: #4A98CC;
          --beacon: #F06E2B;
          --ok: #38C97E;
          --warn: #E8A838;
          --fail: #E85449;
          --code-bg: #0A0D12;
          --font-display: 'Big Shoulders Stencil', 'Impact', 'Arial Narrow', sans-serif;
          --font-sans: 'Albert Sans', system-ui, -apple-system, 'Segoe UI', sans-serif;
          --font-mono: 'Azeret Mono', ui-monospace, 'Cascadia Mono', Consolas, monospace;
        }
        [data-theme="light"] {
          --bg: #F5F7F9;
          --surface: #FFFFFF;
          --surface-2: #EDF1F6;
          --border: #CFD8E3;
          --ink: #0D1117;
          --muted: #4B5563;
          --steel: #1F547A;
          --steel-hi: #1F547A;
          --beacon: #C85018;
          --ok: #16794B;
          --warn: #9A5B00;
          --fail: #B82A22;
          --code-bg: #F0F4F8;
        }
        * { box-sizing: border-box; }
        html, body { margin: 0; padding: 0; background: var(--bg); color: var(--ink); font-family: var(--font-sans); line-height: 1.5; }
        .rfs-bar { height: 4px; background: linear-gradient(90deg in oklab, var(--steel), var(--beacon)); }
        .rfs-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 16px 24px; background: var(--surface); border-bottom: 1px solid var(--border); }
        .rfs-brand { display: flex; align-items: center; gap: 12px; }
        .rfs-title { margin: 0; font-family: var(--font-display); font-size: 32px; letter-spacing: 1px; text-transform: uppercase; line-height: 1.05; }
        .rfs-sub { margin: 2px 0 0; font-family: var(--font-mono); font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
        .rfs-actions { display: flex; flex-wrap: wrap; gap: 8px; }
        .rfs-btn { font-family: var(--font-mono); font-size: 12px; padding: 7px 12px; border-radius: 4px; border: 1px solid var(--border); background: var(--surface-2); color: var(--ink); cursor: pointer; }
        .rfs-btn:hover { border-color: var(--beacon); }
        .rfs-btn.is-active { border-color: var(--beacon); color: var(--beacon); }
        .rfs-main { max-width: 1180px; margin: 0 auto; padding: 24px; }
        .rfs-hero { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 24px; align-items: center; margin-bottom: 24px; }
        .rfs-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
        .rfs-card { background: var(--surface); border: 1px solid var(--border); border-radius: 4px; padding: 14px 16px; }
        .rfs-card-label { font-family: var(--font-mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
        .rfs-card-val { font-family: var(--font-display); font-size: 30px; letter-spacing: 0.6px; margin-top: 4px; }
        .rfs-card-val.is-ok { color: var(--ok); }
        .rfs-card-val.is-fail { color: var(--fail); }
        .rfs-card-val.is-warn { color: var(--warn); }
        .rfs-seal-wrap { display: flex; justify-content: center; }
        .seal-img { width: 240px; height: 240px; display: block; border-radius: 8px; }
        .seal-light { display: none; }
        [data-theme="light"] .seal-dark { display: none; }
        [data-theme="light"] .seal-light { display: block; }
        .chart-img { width: 100%; max-width: 720px; height: auto; display: block; border-radius: 4px; margin: 12px 0; }
        .rfs-toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin: 18px 0 12px; }
        .rfs-search { flex: 1 1 260px; max-width: 420px; font-family: var(--font-mono); font-size: 13px; padding: 8px 12px; border-radius: 4px; border: 1px solid var(--border); background: var(--code-bg); color: var(--ink); }
        .rfs-filters { display: flex; flex-wrap: wrap; gap: 6px; }
        .rfs-table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 4px; background: var(--surface); }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th { text-align: left; padding: 10px 12px; font-family: var(--font-mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--muted); background: var(--surface-2); border-bottom: 1px solid var(--border); }
        td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; overflow-wrap: anywhere; }
        tr:last-child td { border-bottom: none; }
        tr.is-hidden { display: none; }
        .rfs-tok { display: inline-block; font-family: var(--font-mono); font-size: 11px; font-weight: 700; padding: 2px 6px; border-radius: 4px; background: var(--code-bg); border: 1px solid var(--border); white-space: nowrap; }
        .rfs-tok.is-ok { color: var(--ok); border-color: var(--ok); }
        .rfs-tok.is-fail { color: var(--fail); border-color: var(--fail); }
        .rfs-tok.is-warn { color: var(--warn); border-color: var(--warn); }
        .rfs-tok.is-info { color: var(--steel-hi); border-color: var(--steel); }
        .rfs-detail { margin: 6px 0 0; padding: 8px 10px; border-radius: 4px; background: var(--code-bg); border: 1px solid var(--border); font-family: var(--font-mono); font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
        .rfs-advice { margin-top: 6px; padding: 6px 10px; border-left: 3px solid var(--beacon); background: var(--surface-2); font-size: 12px; }
        .rfs-mono { font-family: var(--font-mono); font-size: 12px; }
        a { color: var(--steel-hi); text-decoration: none; }
        a:hover { text-decoration: underline; }
        .rfs-footer { margin-top: 24px; padding-top: 12px; border-top: 1px solid var(--border); font-family: var(--font-mono); font-size: 11px; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; }
        @media (max-width: 760px) { .rfs-hero { grid-template-columns: 1fr; } .rfs-main { padding: 14px; } .rfs-header { padding: 12px 14px; } }
        @media print { .rfs-actions, .rfs-toolbar { display: none !important; } body, html { background: #fff; color: #000; } .rfs-card, .rfs-table-wrap { border-color: #bbb; } }
        """;

    private const string RawStaticJs = """
        (function () {
          var root = document.documentElement;
          var themeBtn = document.querySelector('[data-action="toggle-theme"]');
          function updateThemeLabel() {
            if (!themeBtn) return;
            var isLight = root.getAttribute('data-theme') === 'light';
            themeBtn.textContent = isLight ? 'LX 512 LIGHT' : 'LX 263 DARK';
          }
          if (themeBtn) {
            themeBtn.addEventListener('click', function () {
              var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
              root.setAttribute('data-theme', next);
              updateThemeLabel();
            });
            updateThemeLabel();
          }
          var printBtn = document.querySelector('[data-action="print"]');
          if (printBtn) {
            printBtn.addEventListener('click', function () { window.print(); });
          }
          var search = document.getElementById('report-filter');
          var filterBtns = Array.prototype.slice.call(document.querySelectorAll('[data-filter-bucket]'));
          var rows = Array.prototype.slice.call(document.querySelectorAll('tbody tr[data-bucket]'));
          var activeBucket = 'all';
          function applyFilters() {
            var q = search ? search.value.trim().toLowerCase() : '';
            rows.forEach(function (tr) {
              var bucket = tr.getAttribute('data-bucket') || '';
              var bucketOk = activeBucket === 'all' || bucket === activeBucket;
              var textOk = q.length === 0 || (tr.textContent || '').toLowerCase().indexOf(q) !== -1;
              if (bucketOk && textOk) tr.classList.remove('is-hidden');
              else tr.classList.add('is-hidden');
            });
          }
          if (search) search.addEventListener('input', applyFilters);
          filterBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
              activeBucket = btn.getAttribute('data-filter-bucket') || 'all';
              filterBtns.forEach(function (b) { b.classList.toggle('is-active', b === btn); });
              applyFilters();
            });
          });
        })();
        """;

    /// <summary>The exact static hash-locked Content-Security-Policy embedded in every generated report.</summary>
    public static string ContentSecurityPolicy =>
        $"default-src 'none'; img-src 'self' data:; style-src 'sha256-{CssSha256}'; script-src 'sha256-{JsSha256}'; base-uri 'none'; form-action 'none'";

    [GeneratedRegex(@"(?i)(Bearer\s+|Basic\s+)[A-Za-z0-9\-._~+/=]+", RegexOptions.CultureInvariant)]
    private static partial Regex AuthSchemeTokenRegex();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*\b", RegexOptions.CultureInvariant)]
    private static partial Regex JwtRegex();

    /// <summary>Renders a ticket-ready HTML diagnostic report for <c>certapi doctor</c>, including
    /// the embedded dark/light Cyclorama Dawn diagnostic seal SVG.</summary>
    public static string RenderDoctor(DoctorReport report, DateTimeOffset? generatedUtc = null, string? version = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        string safeUrl = MarkdownSecrets.RedactUrl(report.Url);
        int passed = report.Stages.Count(s => s.Ok);
        int failed = report.Stages.Count - passed;
        double totalMs = report.Stages.Sum(s => s.Elapsed.TotalMilliseconds);

        string darkSvgB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(DoctorSealSvg.Render(report, lightTheme: false, size: 320)));
        string lightSvgB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(DoctorSealSvg.Render(report, lightTheme: true, size: 320)));

        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Verdict", report.Ok ? "[ok] PASS" : "[x] FAIL", report.Ok ? "is-ok" : "is-fail"),
            ("Stages", $"{passed}/{report.Stages.Count} passed", failed == 0 ? "is-ok" : "is-fail"),
            ("Total Time", string.Create(CultureInfo.InvariantCulture, $"{totalMs:0} ms"), ""),
            ("Target", HostOf(safeUrl), "")
        };

        var rows = new List<HtmlReportRow>(report.Stages.Count);
        foreach (var st in report.Stages)
        {
            var detailSb = new StringBuilder();
            foreach (var d in st.Detail)
                detailSb.AppendLine(RedactFreeText(d));
            if (!string.IsNullOrWhiteSpace(st.Advice))
                detailSb.Append("Advice: ").Append(RedactFreeText(st.Advice));

            rows.Add(new HtmlReportRow(
                StatusToken: st.Ok ? "[ok]" : "[x]",
                Passed: st.Ok,
                FilterBucket: st.Ok ? "pass" : "fail",
                Cells:
                [
                    st.Name.ToUpperInvariant(),
                    string.Create(CultureInfo.InvariantCulture, $"{st.Elapsed.TotalMilliseconds:0} ms"),
                    RedactFreeText(st.Summary)
                ],
                Detail: detailSb.Length > 0 ? detailSb.ToString().TrimEnd() : null));
        }

        string sealHtml =
            $"<div class=\"rfs-seal-wrap\">" +
            $"<img class=\"seal-img seal-dark\" alt=\"Diagnostic seal\" src=\"data:image/svg+xml;base64,{darkSvgB64}\">" +
            $"<img class=\"seal-img seal-light\" alt=\"Diagnostic seal\" src=\"data:image/svg+xml;base64,{lightSvgB64}\">" +
            $"</div>";

        return RenderDocument(
            title: "Doctor Diagnostic Report",
            subtitle: safeUrl,
            subtitleLinkHref: safeUrl,
            cards: cards,
            heroAsideHtml: sealHtml,
            extraSectionHtml: null,
            columns: ["Status", "Stage", "Elapsed", "Summary & Evidence"],
            rows: rows,
            generatedUtc: generatedUtc,
            version: version);
    }

    /// <summary>Renders a ticket-ready HTML report for <c>certapi run</c> (collections, chains, or HAR replay).</summary>
    public static string RenderRun(RunReport report, DateTimeOffset? generatedUtc = null, string? version = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        int passed = report.Rows.Count(r => r.Passed);
        int failed = report.Rows.Count - passed;

        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Verdict", failed == 0 ? "[ok] PASS" : "[x] FAIL", failed == 0 ? "is-ok" : "is-fail"),
            ("Requests", $"{report.Rows.Count} total", ""),
            ("Passed", passed.ToString(CultureInfo.InvariantCulture), "is-ok"),
            ("Failed", failed.ToString(CultureInfo.InvariantCulture), failed > 0 ? "is-fail" : "is-ok"),
            ("Duration", string.Create(CultureInfo.InvariantCulture, $"{report.Elapsed.TotalSeconds:0.00} s"), "")
        };

        var rows = new List<HtmlReportRow>(report.Rows.Count + report.Skipped.Count);
        foreach (var r in report.Rows)
        {
            var detailSb = new StringBuilder();
            if (!string.IsNullOrWhiteSpace(r.Error))
                detailSb.AppendLine("Error: " + RedactFreeText(r.Error));
            foreach (var a in r.Assertions)
                detailSb.AppendLine($"{(a.Passed ? "[ok]" : "[x]")} {RedactFreeText(a.Description)}");
            foreach (var c in r.Captures)
                detailSb.AppendLine(c.Ok ? $"[i] captured {c.Variable}" : $"[!] capture {c.Variable}: {RedactFreeText(c.Error ?? "failed")}");

            rows.Add(new HtmlReportRow(
                StatusToken: r.Passed ? "[ok]" : "[x]",
                Passed: r.Passed,
                FilterBucket: r.Passed ? "pass" : "fail",
                Cells:
                [
                    r.Method.ToUpperInvariant(),
                    r.Status?.ToString(CultureInfo.InvariantCulture) ?? "ERR",
                    string.Create(CultureInfo.InvariantCulture, $"{r.Elapsed.TotalMilliseconds:0} ms"),
                    $"{r.Label} — {MarkdownSecrets.RedactUrl(r.Url)}"
                ],
                Detail: detailSb.Length > 0 ? detailSb.ToString().TrimEnd() : null));
        }
        foreach (var skip in report.Skipped)
        {
            rows.Add(new HtmlReportRow(
                StatusToken: "[!]",
                Passed: false,
                FilterBucket: "fail",
                Cells: ["SKIP", "—", "—", skip],
                Detail: "Skipped because an earlier chain step failed."));
        }

        string subtitle = string.IsNullOrWhiteSpace(report.ChainName)
            ? $"Suite run ({report.Rows.Count} request(s))"
            : $"Chain: {report.ChainName}";

        return RenderDocument(
            title: "Suite Run Report",
            subtitle: subtitle,
            subtitleLinkHref: null,
            cards: cards,
            heroAsideHtml: null,
            extraSectionHtml: null,
            columns: ["Status", "Method", "HTTP", "Elapsed", "Request & Assertions"],
            rows: rows,
            generatedUtc: generatedUtc,
            version: version);
    }

    /// <summary>Renders a ticket-ready HTML latency &amp; throughput report for <c>certapi bench</c>,
    /// including a zero-JS pure SVG percentile bar chart.</summary>
    public static string RenderBench(
        BenchResult result,
        string method,
        string targetUrl,
        string? savedPath = null,
        DateTimeOffset? generatedUtc = null,
        string? version = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        string safeUrl = MarkdownSecrets.RedactUrl(targetUrl);
        double errPct = result.Sent == 0 ? 0.0 : (double)result.Failed * 100.0 / result.Sent;

        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Throughput", string.Create(CultureInfo.InvariantCulture, $"{result.RequestsPerSecond:0.0} req/s"), "is-ok"),
            ("Requests", $"{result.Succeeded}/{result.Sent} ok", result.Failed == 0 ? "is-ok" : "is-warn"),
            ("Error Rate", string.Create(CultureInfo.InvariantCulture, $"{errPct:0.00}%"), result.Failed == 0 ? "is-ok" : "is-fail"),
            ("p50 / p99", string.Create(CultureInfo.InvariantCulture, $"{result.P50Ms:0.0} / {result.P99Ms:0.0} ms"), ""),
            ("Duration", string.Create(CultureInfo.InvariantCulture, $"{result.Elapsed.TotalSeconds:0.00} s"), "")
        };

        string darkChartB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(RenderBenchChartSvg(result, lightTheme: false)));
        string lightChartB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(RenderBenchChartSvg(result, lightTheme: true)));
        string chartHtml =
            $"<img class=\"chart-img seal-dark\" alt=\"Latency percentiles\" src=\"data:image/svg+xml;base64,{darkChartB64}\">" +
            $"<img class=\"chart-img seal-light\" alt=\"Latency percentiles\" src=\"data:image/svg+xml;base64,{lightChartB64}\">";

        var rows = new List<HtmlReportRow>();
        foreach (var kv in result.StatusCounts.OrderBy(k => k.Key))
        {
            bool ok = kv.Key is >= 200 and < 400;
            rows.Add(new HtmlReportRow(
                StatusToken: ok ? "[ok]" : "[!]",
                Passed: ok,
                FilterBucket: ok ? "pass" : "fail",
                Cells: ["HTTP Status", kv.Key.ToString(CultureInfo.InvariantCulture), kv.Value.ToString(CultureInfo.InvariantCulture)]));
        }
        foreach (var kv in result.ErrorCounts.OrderByDescending(k => k.Value))
        {
            rows.Add(new HtmlReportRow(
                StatusToken: "[x]",
                Passed: false,
                FilterBucket: "fail",
                Cells: ["Transport Error", RedactFreeText(kv.Key), kv.Value.ToString(CultureInfo.InvariantCulture)]));
        }
        rows.Add(new HtmlReportRow("[i]", true, "pass", ["Latency", "Min / p50 / p90 / p99 / Max",
            string.Create(CultureInfo.InvariantCulture, $"{result.MinMs:0.0} / {result.P50Ms:0.0} / {result.P90Ms:0.0} / {result.P99Ms:0.0} / {result.MaxMs:0.0} ms")]));

        string subtitle = savedPath is null ? $"{method.ToUpperInvariant()} {safeUrl}" : $"{savedPath} · {method.ToUpperInvariant()} {safeUrl}";
        return RenderDocument(
            title: "Benchmark Latency Report",
            subtitle: subtitle,
            subtitleLinkHref: safeUrl,
            cards: cards,
            heroAsideHtml: null,
            extraSectionHtml: chartHtml,
            columns: ["Status", "Category", "Metric / Code", "Value / Count"],
            rows: rows,
            generatedUtc: generatedUtc,
            version: version);
    }

    /// <summary>Renders a ticket-ready HTML security posture report for <c>certapi audit</c>.</summary>
    public static string RenderAudit(SecurityAuditReport report, DateTimeOffset? generatedUtc = null, string? version = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        string safeUrl = MarkdownSecrets.RedactUrl(report.TargetUrl);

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
        string grade = score switch { >= 90 => "A", >= 80 => "B", >= 70 => "C", >= 60 => "D", _ => "F" };
        int highOrCrit = report.Findings.Count(f => f.Severity >= AuditSeverity.High);

        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Grade", $"{grade} ({score}/100)", score >= 80 ? "is-ok" : score >= 60 ? "is-warn" : "is-fail"),
            ("Findings", report.Findings.Count.ToString(CultureInfo.InvariantCulture), highOrCrit > 0 ? "is-fail" : "is-ok"),
            ("HTTP Baseline", report.BaselineStatus?.ToString(CultureInfo.InvariantCulture) ?? "ERR", report.BaselineStatus is >= 200 and < 400 ? "is-ok" : "is-warn"),
            ("TLS Protocol", report.TlsProtocol ?? "none", string.IsNullOrEmpty(report.TlsProtocol) ? "is-fail" : "is-ok")
        };

        var rows = new List<HtmlReportRow>(report.Findings.Count);
        foreach (var f in report.Findings)
        {
            bool isFail = f.Severity >= AuditSeverity.Medium;
            string token = f.Severity switch
            {
                AuditSeverity.Critical or AuditSeverity.High => "[x]",
                AuditSeverity.Medium or AuditSeverity.Low => "[!]",
                _ => "[i]"
            };
            string detail = $"{RedactFreeText(f.Detail)}\nFix: {RedactFreeText(f.Recommendation)}";
            rows.Add(new HtmlReportRow(
                StatusToken: token,
                Passed: !isFail,
                FilterBucket: isFail ? "fail" : "pass",
                Cells: [f.Severity.ToString().ToUpperInvariant(), f.RuleId, RedactFreeText(f.Title)],
                Detail: detail));
        }

        if (rows.Count == 0)
        {
            rows.Add(new HtmlReportRow("[ok]", true, "pass", ["NONE", "CERTAPI-AUDIT-OK", "No security findings detected."]));
        }

        return RenderDocument(
            title: "Security Audit Report",
            subtitle: safeUrl,
            subtitleLinkHref: safeUrl,
            cards: cards,
            heroAsideHtml: null,
            extraSectionHtml: null,
            columns: ["Status", "Severity", "Rule", "Finding & Remediation"],
            rows: rows,
            generatedUtc: generatedUtc,
            version: version);
    }

    /// <summary>Renders a custom structured diagnostic report using the same hash-locked CSP,
    /// Cyclorama Dawn theme, and redaction guarantees (reused by cert health, cassette diff, and
    /// cross-environment drift reports).</summary>
    public static string RenderCustom(
        string title,
        string subtitle,
        IReadOnlyList<(string Label, string Value, string Tone)> cards,
        IReadOnlyList<string> columns,
        IReadOnlyList<HtmlReportRow> rows,
        string? subtitleLinkHref = null,
        string? extraSectionHtml = null,
        DateTimeOffset? generatedUtc = null,
        string? version = null) =>
        RenderDocument(title, subtitle, subtitleLinkHref, cards, null, extraSectionHtml, columns, rows, generatedUtc, version);

    /// <summary>Redacts credentials in URLs, Authorization schemes, and embedded JWTs before HTML encoding.</summary>
    public static string RedactFreeText(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        string s = AuthSchemeTokenRegex().Replace(value, "$1[REDACTED]");
        s = JwtRegex().Replace(s, "[REDACTED_JWT]");
        if (s.Contains("://", StringComparison.Ordinal) && (s.Contains('?') || s.Contains('@') || s.Contains('#')))
        {
            // Redact embedded http(s) URLs with credentials or secret query params.
            s = Regex.Replace(s, @"https?://[^\s""'<>]+", m => MarkdownSecrets.RedactUrl(m.Value));
        }
        return s;
    }

    /// <summary>True only for absolute <c>http://</c> or <c>https://</c> URIs (prevents
    /// <c>javascript:</c>, <c>data:</c>, or <c>vbscript:</c> href injection).</summary>
    public static bool IsSafeHttpHref(string? href) =>
        !string.IsNullOrWhiteSpace(href)
        && Uri.TryCreate(href.Trim(), UriKind.Absolute, out var uri)
        && (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
            || uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase));

    private static string RenderDocument(
        string title,
        string subtitle,
        string? subtitleLinkHref,
        IReadOnlyList<(string Label, string Value, string Tone)> cards,
        string? heroAsideHtml,
        string? extraSectionHtml,
        IReadOnlyList<string> columns,
        IReadOnlyList<HtmlReportRow> rows,
        DateTimeOffset? generatedUtc,
        string? version)
    {
        var when = (generatedUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        string safeSub = RedactFreeText(subtitle);
        string safeHref = subtitleLinkHref is null ? "" : MarkdownSecrets.RedactUrl(subtitleLinkHref);

        var sb = new StringBuilder(8192);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\" data-theme=\"dark\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"utf-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine("  <meta name=\"color-scheme\" content=\"dark\">");
        sb.Append("  <meta http-equiv=\"Content-Security-Policy\" content=\"").Append(Esc(ContentSecurityPolicy)).AppendLine("\">");
        sb.Append("  <title>certapi — ").Append(Esc(title)).AppendLine("</title>");
        sb.Append("  <style>").Append(StaticCss).AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("  <div class=\"rfs-bar\"></div>");
        sb.AppendLine("  <header class=\"rfs-header\">");
        sb.AppendLine("    <div class=\"rfs-brand\">");
        sb.AppendLine("      <div>");
        sb.Append("        <h1 class=\"rfs-title\">").Append(Esc(title)).AppendLine("</h1>");
        if (IsSafeHttpHref(safeHref))
            sb.Append("        <p class=\"rfs-sub\"><a href=\"").Append(Esc(safeHref)).Append("\" rel=\"noopener noreferrer\">").Append(Esc(safeSub)).AppendLine("</a></p>");
        else
            sb.Append("        <p class=\"rfs-sub\">").Append(Esc(safeSub)).AppendLine("</p>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </div>");
        sb.AppendLine("    <div class=\"rfs-actions\">");
        sb.AppendLine("      <button type=\"button\" class=\"rfs-btn\" data-action=\"toggle-theme\">LX 263 DARK</button>");
        sb.AppendLine("      <button type=\"button\" class=\"rfs-btn\" data-action=\"print\">Print / PDF</button>");
        sb.AppendLine("    </div>");
        sb.AppendLine("  </header>");

        sb.AppendLine("  <main class=\"rfs-main\">");
        sb.AppendLine(heroAsideHtml is null ? "    <section>" : "    <section class=\"rfs-hero\">");
        sb.AppendLine("      <div class=\"rfs-cards\">");
        foreach (var (label, value, tone) in cards)
        {
            string toneCls = string.IsNullOrEmpty(tone) ? "" : " " + tone;
            sb.AppendLine("        <div class=\"rfs-card\">");
            sb.Append("          <div class=\"rfs-card-label\">").Append(Esc(label)).AppendLine("</div>");
            sb.Append("          <div class=\"rfs-card-val").Append(toneCls).Append("\">").Append(Esc(value)).AppendLine("</div>");
            sb.AppendLine("        </div>");
        }
        sb.AppendLine("      </div>");
        if (heroAsideHtml is not null)
            sb.AppendLine("      " + heroAsideHtml);
        sb.AppendLine("    </section>");

        if (!string.IsNullOrEmpty(extraSectionHtml))
        {
            sb.AppendLine("    <section>");
            sb.AppendLine("      " + extraSectionHtml);
            sb.AppendLine("    </section>");
        }

        sb.AppendLine("    <div class=\"rfs-toolbar\">");
        sb.AppendLine("      <input id=\"report-filter\" class=\"rfs-search\" type=\"search\" placeholder=\"Filter rows (stage, rule, status, text)...\" aria-label=\"Filter report rows\">");
        sb.AppendLine("      <div class=\"rfs-filters\">");
        sb.AppendLine("        <button type=\"button\" class=\"rfs-btn is-active\" data-filter-bucket=\"all\">All</button>");
        sb.AppendLine("        <button type=\"button\" class=\"rfs-btn\" data-filter-bucket=\"fail\">Issues / Fail</button>");
        sb.AppendLine("        <button type=\"button\" class=\"rfs-btn\" data-filter-bucket=\"pass\">Pass / Info</button>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </div>");

        sb.AppendLine("    <div class=\"rfs-table-wrap\">");
        sb.AppendLine("      <table>");
        sb.AppendLine("        <thead><tr>");
        foreach (var col in columns)
            sb.Append("          <th>").Append(Esc(col)).AppendLine("</th>");
        sb.AppendLine("        </tr></thead>");
        sb.AppendLine("        <tbody>");
        foreach (var row in rows)
        {
            string tokTone = row.StatusToken switch
            {
                "[ok]" => "is-ok",
                "[x]" => "is-fail",
                "[!]" => "is-warn",
                _ => "is-info"
            };
            sb.Append("          <tr data-bucket=\"").Append(Esc(row.FilterBucket)).AppendLine("\">");
            sb.Append("            <td><span class=\"rfs-tok ").Append(tokTone).Append("\">").Append(Esc(row.StatusToken)).AppendLine("</span></td>");
            for (int i = 0; i < row.Cells.Count; i++)
            {
                bool isLast = i == row.Cells.Count - 1;
                sb.Append("            <td").Append(i < row.Cells.Count - 1 ? " class=\"rfs-mono\"" : "").Append(">");
                sb.Append(Esc(row.Cells[i]));
                if (isLast && !string.IsNullOrWhiteSpace(row.Detail))
                    sb.Append("<div class=\"rfs-detail\">").Append(Esc(row.Detail)).Append("</div>");
                sb.AppendLine("</td>");
            }
            sb.AppendLine("          </tr>");
        }
        sb.AppendLine("        </tbody>");
        sb.AppendLine("      </table>");
        sb.AppendLine("    </div>");

        sb.AppendLine("    <footer class=\"rfs-footer\">");
        sb.Append("      <span>Generated by certapi").Append(string.IsNullOrWhiteSpace(version) ? "" : " " + Esc(version)).Append(" · ").Append(when.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)).AppendLine("</span>");
        sb.AppendLine("      <span>Offline self-contained report · secrets redacted by default</span>");
        sb.AppendLine("    </footer>");
        sb.AppendLine("  </main>");
        sb.Append("  <script>").Append(StaticJs).AppendLine("</script>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }

    private static string RenderBenchChartSvg(BenchResult result, bool lightTheme)
    {
        string bg = lightTheme ? "#FFFFFF" : "#0D1016";
        string border = lightTheme ? "#CFD8E3" : "#242C38";
        string track = lightTheme ? "#E2E8F0" : "#1B212C";
        string steel = lightTheme ? "#1F547A" : "#4A98CC";
        string beacon = lightTheme ? "#C85018" : "#F06E2B";
        string ink = lightTheme ? "#0D1117" : "#EDF1F5";
        string muted = lightTheme ? "#4B5563" : "#8A94A3";

        var items = new (string Label, double Value, string Color)[]
        {
            ("MIN", result.MinMs, steel),
            ("P50", result.P50Ms, steel),
            ("P90", result.P90Ms, steel),
            ("P99", result.P99Ms, beacon),
            ("MAX", result.MaxMs, beacon)
        };
        double maxVal = Math.Max(0.1, items.Max(x => x.Value));

        var sb = new StringBuilder(1024);
        sb.Append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 680 170\" width=\"680\" height=\"170\" role=\"img\" aria-label=\"Latency percentile bar chart\">");
        sb.Append($"<rect x=\"0\" y=\"0\" width=\"680\" height=\"170\" rx=\"4\" fill=\"{bg}\" stroke=\"{border}\" stroke-width=\"1\"/>");
        sb.Append($"<text x=\"16\" y=\"24\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"11\" font-weight=\"700\" fill=\"{muted}\">LATENCY DISTRIBUTION (MS)</text>");

        for (int i = 0; i < items.Length; i++)
        {
            double y = 40 + (i * 24);
            double barW = Math.Max(2.0, (items[i].Value / maxVal) * 480.0);
            sb.Append(FormattableString.Invariant(
                $"<text x=\"16\" y=\"{y + 12:0}\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"11\" font-weight=\"700\" fill=\"{ink}\">{items[i].Label}</text>"));
            sb.Append(FormattableString.Invariant(
                $"<rect x=\"64\" y=\"{y:0}\" width=\"480\" height=\"14\" rx=\"2\" fill=\"{track}\"/>"));
            sb.Append(FormattableString.Invariant(
                $"<rect x=\"64\" y=\"{y:0}\" width=\"{barW:0.##}\" height=\"14\" rx=\"2\" fill=\"{items[i].Color}\"/>"));
            sb.Append(FormattableString.Invariant(
                $"<text x=\"556\" y=\"{y + 12:0}\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"11\" fill=\"{ink}\">{items[i].Value:0.0} ms</text>"));
        }

        sb.Append("</svg>");
        return sb.ToString();
    }

    private static string HostOf(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && !string.IsNullOrEmpty(u.Host) ? u.Host : "target";

    private static string ComputeBase64Sha256(string content) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    private static string Esc(string? value) => WebUtility.HtmlEncode(value ?? "");
}
