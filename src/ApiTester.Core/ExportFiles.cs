using System.Text;

namespace ApiTester.Core;

/// <summary>What the exports that write one file per request share: the check that a path is not a
/// link, and the write itself. Both run thousands of times for a large workspace.</summary>
public static class ExportFiles
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>Whether something exists at <paramref name="path"/> and is a symbolic link or a junction,
    /// dangling or not. The link itself is looked at, never its target. Files and folders that OneDrive
    /// keeps in sync are marked in a similar way but lead nowhere else, so they are none.</summary>
    public static bool IsLink(string path)
    {
        var info = new FileInfo(path);
        // One query on Windows, where every kind of link carries the attribute. LinkTarget opens the path
        // as well, which costs several times as much for each folder above each file.
        if (OperatingSystem.IsWindows())
        {
            var attributes = info.Attributes;   // -1 when nothing is there
            if ((int)attributes == -1 || (attributes & FileAttributes.ReparsePoint) == 0) return false;
        }
        try { return info.LinkTarget is not null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }   // unknown: the safe answer
    }

    /// <summary>Writes <paramref name="content"/> as UTF-8 through <paramref name="temporary"/>, so a
    /// reader never sees half a file. A file that already holds exactly this is left alone: exporting
    /// again into a vault or a repository then touches only what changed.</summary>
    public static void WriteText(string path, string temporary, string content)
    {
        byte[] bytes = Utf8NoBom.GetBytes(content);
        if (Holds(path, bytes)) return;
        try
        {
            File.WriteAllBytes(temporary, bytes);
            AppState.ReplaceWithRetry(temporary, path);
        }
        catch
        {
            try { File.Delete(temporary); } catch { }
            throw;
        }
    }

    /// <summary>Deletes the file, waiting as <see cref="WriteText"/> does while a virus scanner, an
    /// indexer or another process has it open.</summary>
    public static void Delete(string path) => AppState.Retry(() => File.Delete(path), () => File.Exists(path));

    private static bool Holds(string path, byte[] bytes)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists && info.Length == bytes.Length && File.ReadAllBytes(path).AsSpan().SequenceEqual(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }
}
