using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Zero-reflection SARIF 2.1.0 writer (<c>Utf8JsonWriter</c>, Native-AOT safe) for
/// <see cref="SecurityAuditReport"/> results, compatible with GitHub Code Scanning and Azure DevOps.</summary>
public static class SarifWriter
{
    public static string Write(SecurityAuditReport report, string? toolVersion = null)
    {
        toolVersion ??= typeof(SarifWriter).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
            w.WriteString("version", "2.1.0");
            w.WriteStartArray("runs");
            w.WriteStartObject();

            // tool.driver
            w.WriteStartObject("tool");
            w.WriteStartObject("driver");
            w.WriteString("name", "certapi");
            w.WriteString("version", toolVersion);
            w.WriteString("informationUri", "https://github.com/Real-Fruit-Snacks/certapi");
            w.WriteStartArray("rules");
            var seenRules = new HashSet<string>(StringComparer.Ordinal);
            foreach (var f in report.Findings)
            {
                if (!seenRules.Add(f.RuleId)) continue;
                w.WriteStartObject();
                w.WriteString("id", f.RuleId);
                w.WriteStartObject("shortDescription");
                w.WriteString("text", f.Title);
                w.WriteEndObject();
                w.WriteStartObject("help");
                w.WriteString("text", f.Recommendation);
                w.WriteEndObject();
                w.WriteStartObject("defaultConfiguration");
                w.WriteString("level", SarifLevel(f.Severity));
                w.WriteEndObject();
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndObject();

            // results
            w.WriteStartArray("results");
            foreach (var f in report.Findings)
            {
                w.WriteStartObject();
                w.WriteString("ruleId", f.RuleId);
                w.WriteString("level", SarifLevel(f.Severity));
                w.WriteStartObject("message");
                w.WriteString("text", $"{f.Title}: {f.Detail} Recommendation: {f.Recommendation} Address: {RedactTargetUri(f.TargetUrl)}");
                w.WriteEndObject();
                w.WriteStartArray("locations");
                w.WriteStartObject();
                w.WriteStartObject("physicalLocation");
                w.WriteStartObject("artifactLocation");
                w.WriteString("uri", FileUri(f.TargetUrl));
                w.WriteEndObject();
                w.WriteStartObject("region");
                w.WriteNumber("startLine", 1);
                w.WriteEndObject();
                w.WriteEndObject();
                w.WriteStartArray("logicalLocations");
                w.WriteStartObject();
                w.WriteString("fullyQualifiedName", RedactTargetUri(f.TargetUrl));
                w.WriteString("kind", "resource");
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
                w.WriteEndArray();
                w.WriteEndObject();
            }
            w.WriteEndArray();

            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>The address as a path in the repository, which is what the place of a result has to be:
    /// GitHub refuses a file whose places are web addresses. The address itself is the logical location.</summary>
    private static string FileUri(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return "endpoint";
        string host = string.Concat((u.IsDefaultPort ? u.IdnHost : $"{u.IdnHost}_{u.Port}").Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '_'));
        return (host + u.AbsolutePath).TrimEnd('/');
    }

    private static string RedactTargetUri(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return url;
        var b = new UriBuilder(u) { UserName = "", Password = "", Query = "", Fragment = "" };
        return b.Uri.AbsoluteUri;
    }

    private static string SarifLevel(AuditSeverity s) => s switch
    {
        AuditSeverity.Critical or AuditSeverity.High => "error",
        AuditSeverity.Medium => "warning",
        _ => "note"
    };
}
