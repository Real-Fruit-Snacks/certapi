using System.Diagnostics;
using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Two commands that save one file take turns, whichever way each of them reaches it.</summary>
public sealed class WorkspaceLockPathTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-lock-").FullName;
    private readonly string _real, _junction;

    public WorkspaceLockPathTests()
    {
        _real = Path.Combine(_dir, "real folder");
        _junction = Path.Combine(_dir, "jn");
        Directory.CreateDirectory(_real);
        using var made = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{_junction}\" \"{_real}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
        made.WaitForExit();
        Assert.Equal(0, made.ExitCode);
    }

    public void Dispose()
    {
        Directory.Delete(_junction);
        Directory.Delete(_dir, true);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_junction_and_the_folder_behind_it_have_one_lock()
    {
        string name = AppState.StateLockMutexName(Path.Combine(_real, "Ws.json"));
        Assert.Equal(name, AppState.StateLockMutexName(Path.Combine(_junction, "WS.JSON")));
        Assert.NotEqual(name, AppState.StateLockMutexName(Path.Combine(_junction, "Other.json")));
        Assert.Equal(AppState.StateLockMutexName(_real), AppState.StateLockMutexName(_junction));
        // What is not there yet goes by the folder it will be in.
        Assert.Equal(AppState.StateLockMutexName(Path.Combine(_real, "new", "sub", "Ws.json")), AppState.StateLockMutexName(Path.Combine(_junction, "new", "sub", "Ws.json")));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task Saves_through_both_paths_keep_every_value()
    {
        string real = Path.Combine(_real, "Ws.json");
        new AppState().SaveTo(real);
        var saves = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
        {
            string path = i % 2 == 0 ? real : Path.Combine(_junction, "Ws.json");
            WorkspaceStore.RunWithLock(path, () =>
            {
                var state = AppState.LoadFrom(path);
                state.SavedBaseUrls.Add("http://127.0.0.1/" + i);
                state.SaveTo(path);
            });
        }));
        await Task.WhenAll(saves);
        Assert.Equal(16, AppState.LoadFrom(real).SavedBaseUrls.Count);
        Assert.Equal(["Ws.json"], Directory.GetFileSystemEntries(_real).Select(Path.GetFileName));
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_lock_file_keeps_out_a_command_of_another_logon_session(bool folder)
    {
        string path = _real, lockFile = Path.Combine(_real, ".certapi.history.lock");
        if (folder)
        {
            FolderWorkspace.Init(_real);
            Assert.Contains(".certapi.history.*", File.ReadAllLines(Path.Combine(_real, ".gitignore")));
        }
        else
        {
            path = Path.Combine(_real, "Ws.json");
            lockFile = path + ".certapi-lock";
        }

        bool there = false;
        AppState.RunWithStateLock(path, () =>
        {
            there = File.Exists(lockFile);
            AppState.RunWithStateLock(path, () => { });   // a save inside an update
            Assert.True(File.Exists(lockFile));
        });
        Assert.True(there);
        Assert.False(File.Exists(lockFile));

        // The mutex of another session cannot be seen from here; its open file can.
        using (new FileStream(lockFile, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            Assert.Throws<TimeoutException>(() => AppState.RunWithStateLock(path, () => { }, TimeSpan.FromMilliseconds(60)));
        AppState.RunWithStateLock(path, () => { });
        Assert.False(File.Exists(lockFile));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void Without_a_place_for_the_lock_file_the_command_goes_on()
    {
        string path = Path.Combine(_real, "Ws.json");
        Directory.CreateDirectory(path + ".certapi-lock");
        Assert.Equal(1, AppState.RunWithStateLock(path, () => 1));
        Assert.True(Directory.Exists(path + ".certapi-lock"));
        Assert.Equal(2, AppState.RunWithStateLock(Path.Combine(_real, "missing", "Ws.json"), () => 2));
    }
}
