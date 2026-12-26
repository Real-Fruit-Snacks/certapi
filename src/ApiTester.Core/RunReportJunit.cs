using System.Globalization;

namespace ApiTester.Core;

/// <summary>Renders a run as JUnit XML, the test-report format CI systems (Azure DevOps, GitHub
/// Actions reporters, GitLab, Jenkins) show as a test tab without any plugin of certapi's own.
/// One test case per request, a failure per failed request naming each failed assertion with what
/// arrived instead, and a skipped case for each chain step an earlier failure stopped. URLs and
/// what arrived are redacted the way every other export redacts them. Pure over the report.</summary>
public static class RunReportJunit
{
    public static string Render(RunReport report, DateTimeOffset when, bool includeSecrets = false)
    {
        if (!includeSecrets) report = RunReportMarkdown.WithoutSecrets(report);
        string suiteName = report.ChainName is { Length: > 0 } chain ? $"certapi chain: {chain}" : "certapi run";
        int failures = report.Rows.Count(r => !r.Passed && r.Error is null);
        int errors = report.Rows.Count(r => !r.Passed && r.Error is not null);

        int tests = report.Rows.Count + report.Skipped.Count;

        var text = new StringWriter();
        var xml = new IndentedXml(text).Declaration();
        xml.Start("testsuites").Attribute("name", Clean(suiteName)).Attribute("tests", tests)
            .Attribute("failures", failures).Attribute("errors", errors).Attribute("time", Seconds(report.Elapsed));
        xml.Start("testsuite").Attribute("name", Clean(suiteName)).Attribute("tests", tests)
            .Attribute("failures", failures).Attribute("errors", errors).Attribute("skipped", report.Skipped.Count)
            .Attribute("time", Seconds(report.Elapsed))
            .Attribute("timestamp", when.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture));

        foreach (var row in report.Rows)
        {
            string url = includeSecrets ? row.Url : MarkdownSecrets.RedactUrl(row.Url);
            xml.Start("testcase").Attribute("name", Clean(row.Label)).Attribute("classname", Clean(ClassName(row.Label))).Attribute("time", Seconds(row.Elapsed));
            if (row.Error is not null)
            {
                xml.Start("error").Attribute("message", Clean(row.Error)).Attribute("type", "request")
                    .Text(Clean($"{row.Method} {url}\n{row.Error}")).End();
            }
            else if (!row.Passed)
            {
                var failed = row.Assertions.Where(a => !a.Passed)
                    .Select(a => includeSecrets ? a : RunReportMarkdown.WithoutSecrets(a)).ToList();
                string message = failed.Count == 0
                    ? $"status {row.Status?.ToString(CultureInfo.InvariantCulture) ?? "none"}"
                    : string.Join("; ", failed.Select(a => a.Description));
                string detail = $"{row.Method} {url} -> {row.Status?.ToString(CultureInfo.InvariantCulture) ?? "no status"}\n" +
                    string.Join("\n", failed.Select(a => $"{a.Description}: got {a.Actual ?? "(nothing)"}"));
                xml.Start("failure").Attribute("message", Clean(message)).Attribute("type", "assertion").Text(Clean(detail)).End();
            }
            xml.Start("system-out").Text(Clean($"{row.Method} {url} -> {row.Status?.ToString(CultureInfo.InvariantCulture) ?? "no status"} in {row.Elapsed.TotalMilliseconds:F0} ms, {row.SizeBytes} bytes")).End();
            xml.End();
        }
        foreach (var label in report.Skipped)
            xml.Start("testcase").Attribute("name", Clean(label)).Attribute("classname", Clean(ClassName(label))).Attribute("time", "0")
                .Start("skipped").Attribute("message", "an earlier step failed").End().End();

        xml.End().End();
        return text.ToString();
    }

    /// <summary>The folder part of a saved request's path, dotted, so a CI report groups requests
    /// the way the collection does: "auth/login" is class "auth", test "auth/login".</summary>
    private static string ClassName(string label)
    {
        int slash = label.LastIndexOf('/');
        return slash <= 0 ? "certapi" : "certapi." + label[..slash].Replace('/', '.');
    }

    private static string Seconds(TimeSpan t) => t.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture);

    private static string Clean(string s) => IndentedXml.Clean(s);
}
