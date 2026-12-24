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

/// <summary>Self-contained, zero-CDN Cyclorama Dawn HTML5 diagnostic report builder.
/// Enforces strict static SHA-256 CSP isolation (zero inline styles, zero inline event handlers,
/// zero script JSON islands, <c>http(s)</c>-only hrefs), central secret redaction across every
/// rendered field, dark mode (<c>LX 263</c>) default with opt-in light (<c>LX 512</c>) toggle,
/// print-ready styles, and client-side row search/filtering.</summary>
public static partial class HtmlReportBuilder
{
    // The icon and fonts travel inside the report, so it looks the same with no network.
    private static string InlineAsset(string name, string mediaType)
    {
        using var stream = typeof(HtmlReportBuilder).Assembly.GetManifestResourceStream("ApiTester.Core.Report." + name)
            ?? throw new InvalidOperationException($"Missing report asset {name}");
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return $"data:{mediaType};base64,{Convert.ToBase64String(memory.ToArray())}";
    }

    private static string ReportFont(string family, string name, string weight) =>
        $"@font-face{{font-family:'{family}';font-weight:{weight};font-display:swap;" +
        $"src:url('{InlineAsset("fonts." + name + "-latin.woff2", "font/woff2")}') format('woff2')}}\n";

    private static readonly string IconUri = InlineAsset("icon.svg", "image/svg+xml");
    private static readonly string StaticCss =
        ReportFont("Albert Sans", "albert-sans", "100 900") +
        ReportFont("Big Shoulders Stencil", "big-shoulders-stencil", "700 900") +
        ReportFont("Azeret Mono", "azeret-mono", "400 600") +
        RawStaticCss.Replace("\r\n", "\n").Replace('\r', '\n');
    private static readonly string StaticJs = RawStaticJs.Replace("\r\n", "\n").Replace('\r', '\n');
    private static readonly string CssSha256 = ComputeBase64Sha256(StaticCss);
    private static readonly string JsSha256 = ComputeBase64Sha256(StaticJs);

    // The report carries only the color and layout rules it uses.
    private const string RawStaticCss = """
        :root {
          color-scheme: dark;
          --bg: #050507;
          --surface: #0C0C10;
          --surface-2: #14141A;
          --border: rgba(255, 255, 255, 0.14);
          --ink: #F4F5F8;
          --muted: #B3B5C0;
          --steel: #1F547A;
          --steel-hi: #74B8E8;
          --beacon: #FF9254;
          --ok: #3DDC97;
          --warn: #FFC247;
          --fail: #FF5C6C;
          --code-bg: #08080B;
          --font-display: 'Big Shoulders Stencil', 'Arial Narrow', sans-serif;
          --font-sans: 'Albert Sans', system-ui, -apple-system, 'Segoe UI', sans-serif;
          --font-mono: 'Azeret Mono', ui-monospace, 'Cascadia Code', Consolas, monospace;
        }
        [data-theme="light"] {
          color-scheme: light;
          --bg: #F5F7F9;
          --surface: #FFFFFF;
          --surface-2: #EAEFF2;
          --border: rgba(13, 16, 22, 0.16);
          --ink: #0D1016;
          --muted: #474D59;
          --steel: #1F547A;
          --steel-hi: #164669;
          --beacon: #AD3D0A;
          --ok: #127247;
          --warn: #885800;
          --fail: #B91C2E;
          --code-bg: #EEF2F5;
        }
        * { box-sizing: border-box; }
        html { overflow: clip; height: 100%; background: var(--bg); color: var(--ink); font-family: var(--font-sans); line-height: 1.5; }
        body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--ink); }
        .rfs-shell { position: fixed; inset: 0; display: flex; flex-direction: column; overflow: clip; }
        .rfs-bar { height: 4px; flex: none; background: linear-gradient(90deg in oklab, var(--steel), var(--beacon)); }
        .rfs-header { flex: none; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 24px; background: var(--surface); border-bottom: 1px solid var(--border); }
        .rfs-scroll { flex: 1 1 auto; overflow-y: auto; overflow-x: hidden; }
        .rfs-brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
        .rfs-title { margin: 0; font-family: var(--font-display); font-size: clamp(1.52rem, 2.7vw, 2.25rem); font-weight: 820; letter-spacing: .02em; text-transform: uppercase; line-height: 1.1; overflow-wrap: anywhere; }
        .rfs-sub { margin: 2px 0 0; font-family: var(--font-mono); font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
        .rfs-actions { display: flex; flex-wrap: wrap; gap: 8px; }
        .rfs-btn { font: 680 .9rem/1.25 var(--font-sans); min-height: 44px; padding: 8px 14px; border-radius: 4px; border: 1px solid var(--border); background: var(--surface-2); color: var(--ink); cursor: pointer; }
        .rfs-btn:hover { border-color: var(--beacon); }
        .rfs-btn.is-active { border-color: var(--beacon); color: var(--beacon); }
        .rfs-main { max-width: 1180px; margin: 0 auto; padding: 24px; }
        .rfs-hero { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 24px; align-items: center; margin-bottom: 24px; }
        .rfs-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
        .rfs-card { background: var(--surface); border: 1px solid var(--border); border-radius: 4px; padding: 14px 16px; }
        .rfs-card-label { font-family: var(--font-mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
        .rfs-card-val { font-family: var(--font-sans); font-weight: 720; overflow-wrap: anywhere; font-size: 26px; letter-spacing: 0.6px; margin-top: 4px; }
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
        .rfs-mono { font-family: var(--font-mono); font-size: 12px; }
        a { color: var(--steel-hi); text-decoration: none; }
        a:hover { text-decoration: underline; }
        .rfs-footer { margin-top: 24px; padding-top: 12px; border-top: 1px solid var(--border); font-family: var(--font-mono); font-size: 11px; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; }
        .rfs-brand img { flex: none; }
        .rfs-brand > div { min-width: 0; }
        .rfs-brand { flex: 1 1 320px; }
        .rfs-search { min-width: 0; min-height: 44px; max-width: min(100%, 420px); }
        .rfs-search::placeholder { color: var(--muted); opacity: 1; }
        .rfs-btn, .rfs-search { border-color: var(--muted); }
        .rfs-filters { min-width: 0; }
        .rfs-toolbar [data-filter-bucket] { padding-inline: 10px; }
        .rfs-card { min-width: 0; border-radius: 8px; }
        .rfs-scroll { min-height: 0; }
        :focus-visible { outline: 2px solid var(--beacon); outline-offset: 3px; }
        @media (max-width: 760px) { .rfs-hero { grid-template-columns: 1fr; } .rfs-main { padding: 14px; } .rfs-header { padding: 12px 14px; } }
        @media print { html, body { overflow: visible; height: auto; background: #fff; color: #000; } .rfs-shell { position: static; overflow: visible; display: block; } .rfs-scroll { overflow: visible; } .rfs-actions, .rfs-toolbar { display: none !important; } .rfs-card, .rfs-table-wrap { border-color: #bbb; } }
        """;

    private const string RawStaticJs = """
        (function () {
          var root = document.documentElement;
          var colorMeta = document.querySelector('meta[name="color-scheme"]');
          var themeBtn = document.querySelector('[data-action="toggle-theme"]');
          function updateThemeUi() {
            var isLight = root.getAttribute('data-theme') === 'light';
            if (colorMeta) colorMeta.setAttribute('content', isLight ? 'light' : 'dark');
            if (themeBtn) themeBtn.textContent = isLight ? 'Dark theme' : 'Light theme';
          }
          if (themeBtn) {
            themeBtn.addEventListener('click', function () {
              var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
              root.setAttribute('data-theme', next);
              updateThemeUi();
            });
            updateThemeUi();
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
              filterBtns.forEach(function (b) {
                b.classList.toggle('is-active', b === btn);
                b.setAttribute('aria-pressed', String(b === btn));
              });
              applyFilters();
            });
          });
        })();
        """;

    /// <summary>The exact static hash-locked Content-Security-Policy embedded in every generated report.</summary>
    public static string ContentSecurityPolicy =>
        $"default-src 'none'; img-src 'self' data:; font-src data:; style-src 'sha256-{CssSha256}'; script-src 'sha256-{JsSha256}'; base-uri 'none'; form-action 'none'";

    [GeneratedRegex(@"(?i)\b(Bearer|Basic|Token|Digest|ApiKey|AWS4-HMAC-SHA256)\s+[A-Za-z0-9\-._~+/=,:=]+", RegexOptions.CultureInvariant)]
    private static partial Regex AuthSchemeTokenRegex();

    // Covers both signed JWS (3 parts, any base64url payload) and unsigned alg=none JWTs ending with a trailing dot.
    [GeneratedRegex(@"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*(?![A-Za-z0-9_\-\.])", RegexOptions.CultureInvariant)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?:https?|wss?|socks5?|mqtts?|ftp)://[^\s""'<>]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EmbeddedUrlRegex();

    [GeneratedRegex(@"(?im)^(\s*)([A-Za-z0-9\-_]+)(\s*:\s*)(.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderLineRegex();

    [GeneratedRegex(@"(?i)(""((?:[^""]*(?:password|passwd|secret)[^""]*)|(?:[^""]*[_\-])?(?:pwd|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|private[_-]?key|passphrase|credential|credentials|session[_-]?id|cookie|subscription[_-]?key|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential)|auth|authorization|sig|signature|session|key|code|pin|otp|totp)""\s*:\s*"")(?:\\.|[^""\\])*(?:""|$)", RegexOptions.CultureInvariant)]
    private static partial Regex JsonSecretStringRegex();

    [GeneratedRegex(@"(?i)(""((?:[^""]*(?:password|passwd|secret)[^""]*)|(?:[^""]*[_\-])?(?:pwd|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|private[_-]?key|passphrase|credential|credentials|session[_-]?id|cookie|subscription[_-]?key|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential)|auth|authorization|sig|signature|session|key|code|pin|otp|totp)""\s*:\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)", RegexOptions.CultureInvariant)]
    private static partial Regex JsonSecretNumberRegex();

    [GeneratedRegex(@"(?i)(?<![A-Za-z0-9_\-])((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|private[_-]?key|passphrase|credential|session(?:[_-]?id)?|subscription[_-]?key|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential|authorization|signature|sig|token|auth|key|code)\s*=\s*)((?:\\(?!"")|[^\s&;""'<>\\])+)", RegexOptions.CultureInvariant)]
    private static partial Regex KvSecretFieldRegex();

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
                detailSb.Append(d).Append('\n');
            if (!string.IsNullOrWhiteSpace(st.Advice))
                detailSb.Append("Advice: ").Append(st.Advice);

            rows.Add(new HtmlReportRow(
                StatusToken: st.Ok ? "[ok]" : "[x]",
                Passed: st.Ok,
                FilterBucket: st.Ok ? "pass" : "fail",
                Cells:
                [
                    st.Name.ToUpperInvariant(),
                    string.Create(CultureInfo.InvariantCulture, $"{st.Elapsed.TotalMilliseconds:0} ms"),
                    st.Summary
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
    public static string RenderRun(RunReport report, DateTimeOffset? generatedUtc = null, string? version = null, string? subtitleOverride = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        int passed = report.Rows.Count(r => r.Passed);
        int failed = report.Rows.Count - passed;
        bool overallPass = failed == 0 && !(report.Rows.Count == 0 && report.Skipped.Count > 0);

        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Verdict", overallPass ? "[ok] PASS" : "[x] FAIL", overallPass ? "is-ok" : "is-fail"),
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
                detailSb.Append("Error: ").Append(r.Error).Append('\n');
            foreach (var a in r.Assertions.Select(RunReportMarkdown.WithoutSecrets))
            {
                detailSb.Append(a.Passed ? "[ok] " : "[x] ").Append(a.Description);
                if (!a.Passed && !string.IsNullOrWhiteSpace(a.Actual))
                    detailSb.Append(" (actual: ").Append(a.Actual).Append(')');
                detailSb.Append('\n');
            }
            foreach (var c in r.Captures)
                detailSb.Append(c.Ok ? $"[i] captured {c.Variable}" : $"[!] capture {c.Variable}: {c.Error ?? "failed"}").Append('\n');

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

        string subtitle = !string.IsNullOrWhiteSpace(subtitleOverride)
            ? subtitleOverride
            : string.IsNullOrWhiteSpace(report.ChainName)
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
                Cells: ["Transport Error", kv.Key, kv.Value.ToString(CultureInfo.InvariantCulture)]));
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
            bool isIssue = f.Severity >= AuditSeverity.Low;
            string token = f.Severity switch
            {
                AuditSeverity.Critical or AuditSeverity.High => "[x]",
                AuditSeverity.Medium or AuditSeverity.Low => "[!]",
                _ => "[i]"
            };
            string detail = $"{f.Detail}\nFix: {f.Recommendation}";
            rows.Add(new HtmlReportRow(
                StatusToken: token,
                Passed: !isIssue,
                FilterBucket: isIssue ? "fail" : "pass",
                Cells: [f.Severity.ToString().ToUpperInvariant(), f.RuleId, f.Title],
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
    /// strict XSS escaping, and central secret redaction guarantees (reused by cert health,
    /// cassette diff, and cross-environment drift reports).</summary>
    public static string RenderCustom(
        string title,
        string subtitle,
        IReadOnlyList<(string Label, string Value, string Tone)> cards,
        IReadOnlyList<string> columns,
        IReadOnlyList<HtmlReportRow> rows,
        string? subtitleLinkHref = null,
        DateTimeOffset? generatedUtc = null,
        string? version = null) =>
        RenderDocument(title, subtitle, subtitleLinkHref, cards, null, null, columns, rows, generatedUtc, version);

    /// <summary>Redacts credentials in URLs (http/https/ws/wss/socks/mqtt/ftp), secret headers,
    /// Authorization schemes, signed &amp; unsigned JWTs, and JSON/form secret fields.</summary>
    public static string RedactFreeText(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        string s = value;

        // 1. Secret HTTP headers on any line (Cookie, Set-Cookie, X-Api-Key, Authorization, etc.)
        if (s.Contains(':', StringComparison.Ordinal))
        {
            s = HeaderLineRegex().Replace(s, m =>
            {
                string name = m.Groups[2].Value;
                if (!SecretHeaders.IsSecret(name)) return m.Value;
                return $"{m.Groups[1].Value}{name}{m.Groups[3].Value}[REDACTED]";
            });
        }

        // 2. Authorization / credential schemes inline
        s = AuthSchemeTokenRegex().Replace(s, "$1 [REDACTED]");

        // 3. Embedded JWTs (including unsigned alg=none ending with '.')
        s = JwtRegex().Replace(s, "[REDACTED_JWT]");

        // 4. Embedded URLs across HTTP, WS, SOCKS, MQTT, FTP
        if (s.Contains("://", StringComparison.Ordinal))
            s = EmbeddedUrlRegex().Replace(s, m => MarkdownSecrets.RedactUrl(m.Value));

        // 5. JSON & key=value secret fields inside diffs / payloads (including escaped quotes, truncated values, and numeric secrets)
        s = JsonSecretStringRegex().Replace(s, "$1[REDACTED]\"");
        s = JsonSecretNumberRegex().Replace(s, "$1\"[REDACTED]\"");
        s = KvSecretFieldRegex().Replace(s, "$1REDACTED");

        return s;
    }

    /// <summary>True only for absolute <c>http://</c> or <c>https://</c> URIs (prevents
    /// <c>javascript:</c>, <c>data:</c>, or <c>vbscript:</c> href injection).</summary>
    public static bool IsSafeHttpHref(string? href) =>
        !string.IsNullOrWhiteSpace(href)
        && Uri.TryCreate(href.Trim(), UriKind.Absolute, out var uri)
        && (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
            || uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase));

    private static string SanitizeTone(string? tone) => tone switch
    {
        "is-ok" => " is-ok",
        "is-fail" => " is-fail",
        "is-warn" => " is-warn",
        _ => ""
    };

    private static string SanitizeBucket(string? bucket) =>
        string.Equals(bucket, "fail", StringComparison.OrdinalIgnoreCase) ? "fail" : "pass";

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
        sb.Append("<!DOCTYPE html>\n");
        sb.Append("<html lang=\"en\" data-theme=\"dark\">\n");
        sb.Append("<head>\n");
        sb.Append("  <meta charset=\"utf-8\">\n");
        sb.Append("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        sb.Append("  <meta name=\"color-scheme\" content=\"dark\">\n");
        sb.Append("  <meta http-equiv=\"Content-Security-Policy\" content=\"").Append(Esc(ContentSecurityPolicy)).Append("\">\n");
        sb.Append("  <link rel=\"icon\" type=\"image/svg+xml\" href=\"").Append(IconUri).Append("\">\n");
        sb.Append("  <title>CertAPI — ").Append(Esc(RedactFreeText(title))).Append("</title>\n");
        sb.Append("  <style>").Append(StaticCss).Append("</style>\n");
        sb.Append("</head>\n");
        sb.Append("<body>\n");
        sb.Append("<div class=\"rfs-shell\">\n");
        sb.Append("  <div class=\"rfs-bar\"></div>\n");
        sb.Append("  <header class=\"rfs-header\">\n");
        sb.Append("    <div class=\"rfs-brand\">\n");
        sb.Append("      <img alt=\"CertAPI\" width=\"40\" height=\"40\" src=\"").Append(IconUri).Append("\">\n");
        sb.Append("      <div>\n");
        sb.Append("        <h1 class=\"rfs-title\">").Append(Esc(RedactFreeText(title))).Append("</h1>\n");
        if (IsSafeHttpHref(safeHref))
            sb.Append("        <p class=\"rfs-sub\"><a href=\"").Append(Esc(safeHref)).Append("\" rel=\"noopener noreferrer\">").Append(Esc(safeSub)).Append("</a></p>\n");
        else
            sb.Append("        <p class=\"rfs-sub\">").Append(Esc(safeSub)).Append("</p>\n");
        sb.Append("      </div>\n");
        sb.Append("    </div>\n");
        sb.Append("    <div class=\"rfs-actions\">\n");
        sb.Append("      <button type=\"button\" class=\"rfs-btn\" data-action=\"toggle-theme\">Light theme</button>\n");
        sb.Append("      <button type=\"button\" class=\"rfs-btn\" data-action=\"print\">Print / PDF</button>\n");
        sb.Append("    </div>\n");
        sb.Append("  </header>\n");

        sb.Append("  <div class=\"rfs-scroll\">\n");
        sb.Append("  <main class=\"rfs-main\">\n");
        sb.Append(heroAsideHtml is null ? "    <section>\n" : "    <section class=\"rfs-hero\">\n");
        sb.Append("      <div class=\"rfs-cards\">\n");
        foreach (var (label, value, tone) in cards)
        {
            string toneCls = SanitizeTone(tone);
            sb.Append("        <div class=\"rfs-card\">\n");
            sb.Append("          <div class=\"rfs-card-label\">").Append(Esc(RedactFreeText(label))).Append("</div>\n");
            sb.Append("          <div class=\"rfs-card-val").Append(toneCls).Append("\">").Append(Esc(RedactFreeText(value))).Append("</div>\n");
            sb.Append("        </div>\n");
        }
        sb.Append("      </div>\n");
        if (heroAsideHtml is not null)
            sb.Append("      ").Append(heroAsideHtml).Append('\n');
        sb.Append("    </section>\n");

        if (!string.IsNullOrEmpty(extraSectionHtml))
        {
            sb.Append("    <section>\n");
            sb.Append("      ").Append(extraSectionHtml).Append('\n');
            sb.Append("    </section>\n");
        }

        sb.Append("    <div class=\"rfs-toolbar\">\n");
        sb.Append("      <input id=\"report-filter\" class=\"rfs-search\" type=\"search\" placeholder=\"Filter report rows\" aria-label=\"Filter report rows\">\n");
        sb.Append("      <div class=\"rfs-filters\">\n");
        sb.Append("        <button type=\"button\" class=\"rfs-btn is-active\" data-filter-bucket=\"all\" aria-pressed=\"true\">All</button>\n");
        sb.Append("        <button type=\"button\" class=\"rfs-btn\" data-filter-bucket=\"fail\" aria-pressed=\"false\">Issues / Fail</button>\n");
        sb.Append("        <button type=\"button\" class=\"rfs-btn\" data-filter-bucket=\"pass\" aria-pressed=\"false\">Pass / Info</button>\n");
        sb.Append("      </div>\n");
        sb.Append("    </div>\n");

        sb.Append("    <div class=\"rfs-table-wrap\">\n");
        sb.Append("      <table>\n");
        sb.Append("        <thead><tr>\n");
        foreach (var col in columns)
            sb.Append("          <th>").Append(Esc(col)).Append("</th>\n");
        sb.Append("        </tr></thead>\n");
        sb.Append("        <tbody>\n");
        foreach (var row in rows)
        {
            string tokTone = row.StatusToken switch
            {
                "[ok]" => "is-ok",
                "[x]" => "is-fail",
                "[!]" => "is-warn",
                _ => "is-info"
            };
            sb.Append("          <tr data-bucket=\"").Append(SanitizeBucket(row.FilterBucket)).Append("\">\n");
            sb.Append("            <td><span class=\"rfs-tok ").Append(tokTone).Append("\">").Append(Esc(row.StatusToken)).Append("</span></td>\n");
            for (int i = 0; i < row.Cells.Count; i++)
            {
                bool isLast = i == row.Cells.Count - 1;
                sb.Append("            <td").Append(i < row.Cells.Count - 1 ? " class=\"rfs-mono\"" : "").Append('>');
                sb.Append(Esc(RedactFreeText(row.Cells[i])));
                if (isLast && !string.IsNullOrWhiteSpace(row.Detail))
                    sb.Append("<div class=\"rfs-detail\">").Append(Esc(RedactFreeText(row.Detail))).Append("</div>");
                sb.Append("</td>\n");
            }
            sb.Append("          </tr>\n");
        }
        sb.Append("        </tbody>\n");
        sb.Append("      </table>\n");
        sb.Append("    </div>\n");

        sb.Append("    <footer class=\"rfs-footer\">\n");
        sb.Append("      <span>Generated by CertAPI").Append(string.IsNullOrWhiteSpace(version) ? "" : " " + Esc(version)).Append(" · ").Append(when.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)).Append("</span>\n");
        sb.Append("      <span>Offline self-contained report · secrets redacted by default</span>\n");
        sb.Append("    </footer>\n");
        sb.Append("  </main>\n");
        sb.Append("  </div>\n");
        sb.Append("</div>\n");
        sb.Append("  <script>").Append(StaticJs).Append("</script>\n");
        sb.Append("</body>\n");
        sb.Append("</html>\n");
        return sb.ToString();
    }

    private static string RenderBenchChartSvg(BenchResult result, bool lightTheme)
    {
        string bg = lightTheme ? "#FFFFFF" : "#0C0C10";
        string border = lightTheme ? "#C7CFD9" : "#26262E";
        string track = lightTheme ? "#E3E8EE" : "#14141A";
        string steel = lightTheme ? "#164669" : "#74B8E8";
        string beacon = lightTheme ? "#AD3D0A" : "#F06E2B";
        string ink = lightTheme ? "#0D1016" : "#F4F5F8";
        string muted = lightTheme ? "#474D59" : "#B3B5C0";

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
