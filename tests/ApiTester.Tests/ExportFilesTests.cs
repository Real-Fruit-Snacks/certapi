using System.Diagnostics;
using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

public class ExportFilesTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-export-files-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string At(string name) => Path.Combine(_dir, name);

    [Fact]
    public void Ordinary_and_missing_paths_are_not_links()
    {
        File.WriteAllText(At("file"), "x");
        Directory.CreateDirectory(At("folder"));
        Assert.False(ExportFiles.IsLink(At("file")));
        Assert.False(ExportFiles.IsLink(At("folder")));
        Assert.False(ExportFiles.IsLink(At("missing")));
        Assert.False(ExportFiles.IsLink(At(Path.Combine("no-folder", "missing"))));
    }

    /// <summary>A junction needs no special right on Windows, so this always runs there.</summary>
    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_link_is_found_even_after_its_target_is_gone()
    {
        string target = At("target"), link = At("link");
        Directory.CreateDirectory(target);
        if (OperatingSystem.IsWindows())
        {
            using var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }
        else Directory.CreateSymbolicLink(link, target);

        Assert.True(ExportFiles.IsLink(link));
        Directory.Delete(target);
        Assert.True(ExportFiles.IsLink(link));
        Directory.Delete(link);
    }

    [Fact]
    public void Only_a_file_whose_content_changed_is_written()
    {
        string path = At("note.md"), temporary = At(".note.tmp");
        ExportFiles.WriteText(path, temporary, "één");
        Assert.Equal(new byte[] { 0xC3, 0xA9, 0xC3, 0xA9, (byte)'n' }, File.ReadAllBytes(path));   // UTF-8, no byte order mark

        var before = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(path, before);
        ExportFiles.WriteText(path, temporary, "één");
        Assert.Equal(before, File.GetLastWriteTimeUtc(path));

        ExportFiles.WriteText(path, temporary, "twéé");
        Assert.Equal("twéé", File.ReadAllText(path));
        Assert.NotEqual(before, File.GetLastWriteTimeUtc(path));
        Assert.False(File.Exists(temporary));
    }
}
