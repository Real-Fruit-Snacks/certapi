using System.Security;
using System.Text;

namespace ApiTester.Cli;

/// <summary>Shared writer for <c>--html-report &lt;file.html&gt;</c> across CLI commands.
/// Writes UTF-8 without BOM with normalized LF line endings, creates missing parent directories,
/// and warns on write errors without altering the command's own diagnostic exit code.</summary>
internal static class HtmlReportOutput
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static void Write(string path, string html, TextWriter stderr)
    {
        try
        {
            string full = Path.GetFullPath(path);
            if (Path.GetDirectoryName(full) is { Length: > 0 } dir)
                Directory.CreateDirectory(dir);
            string normalized = html.Replace("\r\n", "\n");
            File.WriteAllText(full, normalized, Utf8NoBom);
            stderr.WriteLine($"wrote HTML diagnostic report to {path}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or SecurityException)
        {
            stderr.WriteLine($"warning: could not write --html-report {path}: {ex.Message}");
        }
    }
}
