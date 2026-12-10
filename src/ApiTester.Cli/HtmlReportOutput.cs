using System.Text;

namespace ApiTester.Cli;

/// <summary>Shared writer for <c>--html-report &lt;file.html&gt;</c> across CLI commands.
/// Writes UTF-8 without BOM, creates missing parent directories, and warns on write errors
/// without altering the command's own diagnostic exit code.</summary>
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
            File.WriteAllText(full, html, Utf8NoBom);
            stderr.WriteLine($"wrote HTML diagnostic report to {path}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            stderr.WriteLine($"warning: could not write --html-report {path}: {ex.Message}");
        }
    }
}
