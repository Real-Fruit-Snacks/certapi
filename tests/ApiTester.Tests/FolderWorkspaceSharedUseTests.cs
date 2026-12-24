using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A folder workspace that other programs and other commands use at the same moment.</summary>
public sealed class FolderWorkspaceSharedUseTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "certapi-shared-" + Guid.NewGuid().ToString("N"));
    private string At(string relative) => Path.Combine(_root, relative);

    public void Dispose() { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); }

    private AppState Save()
    {
        var state = new AppState { ActiveEnvironmentId = "e" };
        state.Environments.Add(new ApiEnvironment { Id = "e", Name = "Dev", Variables = { new Variable { Key = "s", Value = "VALUE", Secret = true } } });
        state.Collections.Add(new CollectionNode { Id = "f", Name = "Empty", IsFolder = true });
        state.Collections.Add(new CollectionNode { Id = "r", Name = "r", Request = new RequestModel { Method = "GET", BaseUrl = "http://127.0.0.1", Path = "/" } });
        FolderWorkspace.Save(state, _root);
        return state;
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData(".env.local")]
    [InlineData("environments/dev.env")]
    [InlineData("collections/r.http")]
    [InlineData("certapi-workspace.json")]
    public void A_file_that_is_locked_for_a_moment_is_waited_for(string file)
    {
        Save();
        var held = new FileStream(At(file), FileMode.Open, FileAccess.Read, FileShare.None);
        new Thread(() => { Thread.Sleep(100); held.Dispose(); }).Start();
        var state = FolderWorkspace.Load(_root);
        Assert.Empty(state.SecretWarnings);
        Assert.Equal("VALUE", state.Environments.Single().Variables.Single().Value);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_request_is_not_sent_without_the_secrets_that_cannot_be_read()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        Save();
        using (new FileStream(At(".env.local"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var r = Run(5, "send", server.BaseUrl + "/?t={{s}}", "--workspace", _root, "--env", "Dev");
            Assert.Equal(3, r.Code);
            Assert.Contains("Could not read .env.local, which holds the secrets", r.Err);
        }
        Assert.Empty(server.Requests);

        // A damaged file is told of, and what needs nothing from it still works.
        File.WriteAllText(At(".env.local"), "{");
        var damaged = Run(5, "send", server.BaseUrl + "/", "--workspace", _root, "--env", "Dev");
        Assert.Equal(0, damaged.Code);
        Assert.Contains("warning: Could not read .env.local", damaged.Err);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_save_does_not_make_and_remove_the_folder_of_an_empty_collection()
    {
        var state = Save();
        var before = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        Directory.SetLastWriteTimeUtc(At("collections"), before);   // Windows renews it when an entry comes or goes
        state.SavedBaseUrls.Add("http://127.0.0.1/");
        FolderWorkspace.Save(state, _root);
        Assert.Equal(before, Directory.GetLastWriteTimeUtc(At("collections")));
        Assert.Contains(FolderWorkspace.Load(_root).Collections, c => c is { Name: "Empty", IsFolder: true });

        // It comes with the first request in it.
        state.Collections[0].Children.Add(new CollectionNode { Id = "r2", Name = "r2", Request = new RequestModel { Method = "GET", BaseUrl = "http://127.0.0.1", Path = "/2" } });
        FolderWorkspace.Save(state, _root);
        Assert.True(File.Exists(At("collections/empty/r2.http")));
        Assert.Equal("r2", FolderWorkspace.Load(_root).Collections.Single(c => c.IsFolder).Children.Single().Name);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_folder_that_goes_away_while_the_workspace_is_read_is_empty()
    {
        Save();
        using var stop = new CancellationTokenSource();
        var other = Task.Run(() =>
        {
            for (int i = 0; !stop.IsCancellationRequested; i++)
            {
                try
                {
                    Directory.CreateDirectory(At("collections/gone" + i % 8));
                    Directory.Delete(At("collections/gone" + i % 8));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }   // the reader has it open
            }
        });
        for (int i = 0; i < 150; i++)
            Assert.Contains(FolderWorkspace.Peek(_root).Collections, c => c.Name == "r");
        stop.Cancel();
        await other;
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void Line_ends_of_a_body_are_kept_or_the_change_is_told()
    {
        string dir = Directory.CreateTempSubdirectory("certapi-eol-").FullName;
        try
        {
            string source = Path.Combine(dir, "source.json"), back = Path.Combine(dir, "back.json");
            string[] bodies = ["a\r\nb\r\n", "a\nb\n", "{\r\n  \"password\": \"p\"\r\n}", "GET /x\r\nHost: y\r\n\r\nz", "a\r\nb\nc", "a\rb"];
            var state = new AppState();
            for (int i = 0; i < bodies.Length; i++)
                state.Collections.Add(new CollectionNode { Id = "r" + i, Name = "r" + i, Request = new RequestModel { Method = "POST", BaseUrl = "http://127.0.0.1", Path = "/", ContentType = i == 2 ? "application/json" : "text/plain", Body = bodies[i] } });
            state.SaveTo(source);

            var export = Run(5, "workspace", "export-dir", _root, "--workspace", source);
            Assert.True(export.Code == 0, export.Err);
            Assert.Contains("mixed line ends", export.Err);
            Assert.Contains(": r4, r5", export.Err);
            Assert.Contains("# @certapi.body-eol crlf\n", File.ReadAllText(At("collections/r0.http")));
            Assert.All(Directory.GetFiles(At("collections")).Where(f => !f.EndsWith("r5.http", StringComparison.Ordinal)), f => Assert.DoesNotContain('\r', File.ReadAllText(f)));
            Assert.DoesNotContain("body-eol", File.ReadAllText(At("collections/r1.http")));

            Assert.Equal(0, Run(5, "workspace", "import-dir", _root, "--workspace", back, "--replace").Code);
            Assert.Equal([.. bodies[..4], "a\nb\nc", "a\nb"], AppState.LoadFrom(back).Collections.Select(c => c.Request!.Body));

            // Saving it again changes nothing, and says nothing.
            string before = File.ReadAllText(At("collections/r0.http"));
            var saved = FolderWorkspace.Save(FolderWorkspace.Load(_root), _root);
            Assert.Empty(saved.MixedLineEnds);
            Assert.Equal(before, File.ReadAllText(At("collections/r0.http")));
        }
        finally { Directory.Delete(dir, true); }
    }
}
