using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>Pure-C# parametric SVG renderer producing the Cyclorama Dawn diagnostic concentric seal
/// for any <see cref="DoctorReport"/>. Uses exclusively SVG presentation attributes (zero
/// <c>&lt;style&gt;</c> blocks and zero inline <c>style="..."</c> attributes) so both
/// <c>&lt;img src="data:image/svg+xml,..."&gt;</c> and inline <c>DOMParser</c> rendering work
/// identically under strict <c>style-src 'self'</c> CSP policies.</summary>
public static class DoctorSealSvg
{
    private const double ViewSize = 380.0;
    private const double Center = 190.0;

    // Made at run time: compiled into the program, an expression takes several KB and is no faster here.
    private static Regex? _httpStatusRegex;
    private static Regex HttpStatusRegex() => _httpStatusRegex ??= new Regex(@"HTTP(?:/\d(?:\.\d)?)?\s+([1-5]\d{2})\b|^([1-5]\d{2})\s+[A-Za-z]", RegexOptions.CultureInvariant);

    /// <summary>Renders a complete standalone Cyclorama Dawn diagnostic seal SVG for
    /// <paramref name="report"/>. Handles any stage count (partial/failed &lt; 6 stages,
    /// HTTP-only without TLS, standard 6 stages, or extended 7–8 stages such as tunnel/CORS).</summary>
    public static string Render(DoctorReport report, bool lightTheme = false, int size = 380)
    {
        ArgumentNullException.ThrowIfNull(report);
        int clampedSize = Math.Clamp(size, 180, 1024);

        // Exact Cyclorama Dawn matte tokens from docs/rfs.css
        string bg = lightTheme ? "#F5F7F9" : "#050507";
        string ringBg = lightTheme ? "#E3E8EE" : "#14141A";
        string border = lightTheme ? "#C7CFD9" : "#26262E";
        string steel = lightTheme ? "#164669" : "#74B8E8";
        string beacon = lightTheme ? "#AD3D0A" : "#F06E2B";
        string okCol = lightTheme ? "#127247" : "#3DDC97";
        string failCol = lightTheme ? "#B91C2E" : "#FF5C6C";
        string ink = lightTheme ? "#0D1016" : "#F4F5F8";
        string muted = lightTheme ? "#474D59" : "#B3B5C0";

        var stages = report.Stages;
        string safeUrl = MarkdownSecrets.RedactUrl(report.Url);
        string hostLabel = ExtractHostLabel(safeUrl);
        string centerStamp = ExtractCenterStamp(report);
        bool hasClientCert = HasClientCertificateEvidence(report);
        string centerColor = report.Ok ? okCol : failCol;

        string titleText = $"certapi doctor seal — {hostLabel} ({(report.Ok ? "PASS" : "FAIL")})";
        string descText = $"{stages.Count} diagnostic stage(s): " +
            string.Join(", ", stages.Select(s => $"{s.Name.ToUpperInvariant()} {(s.Ok ? "OK" : "FAIL")} {Math.Round(s.Elapsed.TotalMilliseconds):0}ms"));

        var sb = new StringBuilder(4096);
        sb.Append(FormattableString.Invariant(
            $"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {ViewSize:0} {ViewSize:0}\" width=\"{clampedSize}\" height=\"{clampedSize}\" role=\"img\" aria-label=\"{Esc(titleText)}\">"));
        sb.Append($"<title>{Esc(titleText)}</title>");
        sb.Append($"<desc>{Esc(descText)}</desc>");

        sb.Append(FormattableString.Invariant(
            $"<rect x=\"0\" y=\"0\" width=\"{ViewSize:0}\" height=\"{ViewSize:0}\" rx=\"12\" fill=\"{bg}\" stroke=\"{border}\" stroke-width=\"1\"/>"));
        sb.Append(FormattableString.Invariant(
            $"<circle cx=\"{Center:0}\" cy=\"{Center:0}\" r=\"170\" fill=\"none\" stroke=\"{border}\" stroke-width=\"1\" stroke-dasharray=\"3 4\"/>"));

        int count = stages.Count;
        double outerR = 154.0;
        double innerR = 62.0;
        double step = count <= 1 ? 0.0 : (outerR - innerR) / (count - 1);
        double strokeW = count switch
        {
            <= 4 => 9.0,
            <= 6 => 7.0,
            _ => 5.5
        };

        double gapDeg = count > 6 ? 78.0 : 88.0;
        double arcSpanDeg = 360.0 - gapDeg;
        double startDeg = -90.0 + (gapDeg / 2.0);
        double endDeg = startDeg + arcSpanDeg;

        for (int i = 0; i < count; i++)
        {
            var stage = stages[i];
            double r = count == 1 ? 112.0 : outerR - (i * step);
            string ringColor = !stage.Ok
                ? failCol
                : (stage.Name.Equals("tls", StringComparison.OrdinalIgnoreCase) ||
                   stage.Name.Equals("quic", StringComparison.OrdinalIgnoreCase) ||
                   stage.Name.Equals("http", StringComparison.OrdinalIgnoreCase))
                    ? beacon
                    : (i % 2 == 0 ? steel : okCol);

            string trackPath = DescribeArc(Center, Center, r, startDeg, endDeg);
            sb.Append(FormattableString.Invariant(
                $"<path d=\"{trackPath}\" fill=\"none\" stroke=\"{ringBg}\" stroke-width=\"{strokeW:0.##}\" stroke-linecap=\"butt\"/>"));

            double activeEnd = stage.Ok ? endDeg : startDeg + (arcSpanDeg * 0.65);
            string activePath = DescribeArc(Center, Center, r, startDeg, activeEnd);
            string dashAttr = stage.Ok ? "" : " stroke-dasharray=\"8 4\"";
            sb.Append(FormattableString.Invariant(
                $"<path d=\"{activePath}\" fill=\"none\" stroke=\"{ringColor}\" stroke-width=\"{strokeW:0.##}\" stroke-linecap=\"butt\"{dashAttr}/>"));

            double labelY = Center - r + 3.0;
            double ms = Math.Round(stage.Elapsed.TotalMilliseconds);
            string shortName = stage.Name.ToUpperInvariant();
            if (shortName.Length > 7) shortName = shortName[..7];
            string tag = stage.Ok
                ? string.Create(CultureInfo.InvariantCulture, $"{shortName} {ms:0}MS")
                : $"{shortName} FAIL";
            double fontSize = count > 6 ? 7.5 : 8.5;
            sb.Append(FormattableString.Invariant(
                $"<text x=\"{Center:0}\" y=\"{labelY:0.##}\" text-anchor=\"middle\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"{fontSize:0.##}\" font-weight=\"700\" letter-spacing=\"0.6\" fill=\"{(stage.Ok ? ink : failCol)}\">{Esc(tag)}</text>"));
        }

        sb.Append(FormattableString.Invariant(
            $"<circle cx=\"{Center:0}\" cy=\"{Center:0}\" r=\"46\" fill=\"{bg}\" stroke=\"{centerColor}\" stroke-width=\"1.75\"/>"));
        sb.Append(FormattableString.Invariant(
            $"<text x=\"{Center:0}\" y=\"{Center + 8:0.##}\" text-anchor=\"middle\" font-family=\"'Big Shoulders Stencil', 'Impact', sans-serif\" font-size=\"36\" font-weight=\"700\" letter-spacing=\"1.5\" fill=\"{centerColor}\">{Esc(centerStamp)}</text>"));

        if (hasClientCert)
        {
            sb.Append(FormattableString.Invariant(
                $"<text x=\"{Center:0}\" y=\"{Center + 27:0.##}\" text-anchor=\"middle\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"8.5\" font-weight=\"700\" letter-spacing=\"1\" fill=\"{beacon}\">MTLS</text>"));
        }
        else
        {
            string sub = report.Ok ? "PASS" : "FAIL";
            sb.Append(FormattableString.Invariant(
                $"<text x=\"{Center:0}\" y=\"{Center + 27:0.##}\" text-anchor=\"middle\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"8.5\" font-weight=\"700\" letter-spacing=\"1\" fill=\"{muted}\">{sub}</text>"));
        }

        string footer = hostLabel.Length > 36 ? hostLabel[..33] + "..." : hostLabel;
        sb.Append(FormattableString.Invariant(
            $"<text x=\"{Center:0}\" y=\"368\" text-anchor=\"middle\" font-family=\"'Azeret Mono', ui-monospace, monospace\" font-size=\"9\" fill=\"{muted}\">{Esc(footer)}</text>"));

        sb.Append("</svg>");
        return sb.ToString();
    }

    private static string DescribeArc(double cx, double cy, double r, double startAngleDeg, double endAngleDeg)
    {
        double startRad = startAngleDeg * Math.PI / 180.0;
        double endRad = endAngleDeg * Math.PI / 180.0;
        double x1 = cx + (r * Math.Cos(startRad));
        double y1 = cy + (r * Math.Sin(startRad));
        double x2 = cx + (r * Math.Cos(endRad));
        double y2 = cy + (r * Math.Sin(endRad));
        int largeArc = (endAngleDeg - startAngleDeg) > 180.0 ? 1 : 0;
        return string.Create(CultureInfo.InvariantCulture,
            $"M {x1:0.##} {y1:0.##} A {r:0.##} {r:0.##} 0 {largeArc} 1 {x2:0.##} {y2:0.##}");
    }

    private static string ExtractHostLabel(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
            return uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        return string.IsNullOrWhiteSpace(url) ? "target" : url;
    }

    private static string ExtractCenterStamp(DoctorReport report)
    {
        var httpStage = report.Stages.FirstOrDefault(s => s.Name.Equals("http", StringComparison.OrdinalIgnoreCase));
        if (httpStage is not null)
        {
            var m = HttpStatusRegex().Match(httpStage.Summary.Trim());
            if (m.Success)
                return m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
        }
        return report.Ok ? "OK" : "ERR";
    }

    /// <summary>True ONLY when the <c>tls</c> or <c>quic</c> stage explicitly reports a presented
    /// client certificate (never matching ConnectionDoctor's plain-HTTPS issuer-list diagnostics like
    /// <c>"client certificate: the server named no authority..."</c>).</summary>
    internal static bool HasClientCertificateEvidence(DoctorReport report)
    {
        foreach (var stage in report.Stages)
        {
            bool isTls = stage.Name.Equals("tls", StringComparison.OrdinalIgnoreCase);
            bool isQuic = stage.Name.Equals("quic", StringComparison.OrdinalIgnoreCase);
            if (!isTls && !isQuic) continue;

            foreach (var raw in stage.Detail)
            {
                string line = raw.Trim();
                if (line.StartsWith("client certificate presented:", StringComparison.OrdinalIgnoreCase))
                {
                    string val = line["client certificate presented:".Length..].Trim();
                    if (val.Length > 0 && !val.Equals("none", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                else if (isQuic && line.StartsWith("client certificate:", StringComparison.OrdinalIgnoreCase))
                {
                    string val = line["client certificate:".Length..].Trim();
                    if (val.Length > 0 &&
                        !val.Equals("none", StringComparison.OrdinalIgnoreCase) &&
                        !val.StartsWith("the server ", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
        }
        return false;
    }

    private static string Esc(string value) => WebUtility.HtmlEncode(value ?? "");
}
