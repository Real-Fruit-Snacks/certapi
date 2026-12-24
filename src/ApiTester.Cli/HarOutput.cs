using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>Writes what --har captured.</summary>
internal static class HarOutput
{
    /// <summary>False when the file could not be written. That is reported rather than thrown: the
    /// requests have been sent by then, and their results are still owed to the user.</summary>
    public static bool Write(string path, List<HarEntry> entries, string creatorVersion, TextWriter stderr, bool quiet = false)
    {
        try
        {
            using var file = File.Create(path);
            HarWriter.WriteTo(file, entries, creatorVersion);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or OutOfMemoryException)
        {
            stderr.WriteLine($"error: could not write --har {path}: {ex.Message}");
            return false;
        }
        if (!quiet) stderr.WriteLine($"wrote HAR to {path} ({entries.Count} entr{(entries.Count == 1 ? "y" : "ies")})");
        return true;
    }
}
