using System.IO;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A folder workspace is written by hand as much as by certapi. A save must leave every file
/// whose content it does not change exactly as it was — its name, its place, its comments — and must
/// never lose what it could not read.</summary>
public sealed class FolderWorkspaceKeepsFilesTests : IDisposable
{
    /// <summary>Stands in for DPAPI. A different <paramref name="user"/> cannot read what another wrote.</summary>
    private sealed class FakeUser(byte user) : ISecretProtector
    {
        public bool IsAvailable => true;

        public string? Protect(string plaintext)
        {
            byte[] text = Encoding.UTF8.GetBytes(plaintext);
            byte[] buffer = new byte[Math.Max(40, text.Length + 5)];
            buffer[0] = user;
            BitConverter.GetBytes(text.Length).CopyTo(buffer, 1);
            text.CopyTo(buffer, 5);
            return SecretProtection.Prefix + Convert.ToBase64String(buffer);
        }

        public string? Unprotect(string stored)
        {
            if (!SecretProtection.LooksProtected(stored)) return null;
            byte[] buffer = Convert.FromBase64String(stored[SecretProtection.Prefix.Length..]);
            return buffer[0] == user ? Encoding.UTF8.GetString(buffer, 5, BitConverter.ToInt32(buffer, 1)) : null;
        }
    }

    private static readonly FakeUser Me = new(1), SomeoneElse = new(2);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "certapi-keeps-" + Guid.NewGuid().ToString("N"));

    public FolderWorkspaceKeepsFilesTests() => FolderWorkspace.Init(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private void Write(string relative, string text)
    {
        string path = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
    }

    private string Read(string relative) => File.ReadAllText(Path.Combine(_root, relative));
    private bool Exists(string relative) => File.Exists(Path.Combine(_root, relative));

    private void LoadAndSave(Action<AppState>? change = null)
    {
        var state = FolderWorkspace.Load(_root, Me);
        change?.Invoke(state);
        FolderWorkspace.Save(state, _root, Me);
    }

    private const string Users = "# People list, used by the on-call page.\n### Users\nGET https://api.corp.example/users?page=1\nAccept: application/json\n\n";
    private const string Dev = "# Ask Sam before changing these\n\nbase=https://dev.corp.example\nregion = eu   \nquoted='a b'\n";

    [Fact]
    public void Files_written_by_hand_are_kept_as_they_are_when_something_else_is_saved()
    {
        Write("collections/My Team/Get Users.http", Users);
        Write("collections/plain.http", "GET https://api.corp.example/plain\n");
        Write("environments/dev.env", Dev);

        LoadAndSave(s => s.Collections.Add(new CollectionNode
        {
            Name = "New one",
            Request = new RequestModel { Method = "GET", BaseUrl = "https://api.corp.example", Path = "/new" }
        }));

        Assert.Equal(Users, Read("collections/My Team/Get Users.http"));
        Assert.Equal("GET https://api.corp.example/plain\n", Read("collections/plain.http"));
        Assert.Equal(Dev, Read("environments/dev.env"));
        Assert.Equal(3, Directory.GetFiles(Path.Combine(_root, "collections"), "*.http", SearchOption.AllDirectories).Length);
        Assert.Contains(FolderWorkspace.Load(_root, Me).Collections, n => n.Name == "New one");
        Assert.DoesNotContain("2147483647", Read("certapi-workspace.json"));
    }

    [Fact]
    public void Changing_one_variable_changes_one_line_of_the_environment_file()
    {
        Write("environments/dev.env", Dev);

        LoadAndSave(s => s.Environments.Single().Variables.Single(v => v.Key == "region").Value = "us");

        string[] before = Dev.Split('\n'), after = Read("environments/dev.env").Split('\n');
        Assert.Equal(before.Length, after.Length);
        Assert.Equal(new[] { 3 }, Enumerable.Range(0, before.Length).Where(i => before[i] != after[i]));
        Assert.Equal("us", FolderWorkspace.Load(_root, Me).Environments.Single().Variables.Single(v => v.Key == "region").Value);
    }

    [Fact]
    public void A_file_the_workspace_does_not_read_is_never_deleted()
    {
        Write("environments/shared/team.env", "x=1\n");
        Write("collections/notes.md", "keep me\n");

        LoadAndSave(s => s.Environments.Add(new ApiEnvironment { Name = "prod" }));

        Assert.True(Exists("environments/shared/team.env"));
        Assert.True(Exists("collections/notes.md"));
    }

    [Fact]
    public void A_removed_request_takes_its_own_file_with_it_and_no_other()
    {
        Write("collections/Get Users.http", Users);
        Write("collections/plain.http", "GET https://api.corp.example/plain\n");

        LoadAndSave(s => s.Collections.RemoveAll(n => n.Request!.Path.StartsWith("/plain", StringComparison.Ordinal) ||
                                                      n.Name == "plain"));

        Assert.False(Exists("collections/plain.http"));
        Assert.Equal(Users, Read("collections/Get Users.http"));
    }

    [Fact]
    public void A_secret_typed_into_a_request_file_still_moves_out_of_it()
    {
        Write("collections/login.http", "GET https://api.corp.example/me\nAuthorization: Bearer TYPED-BY-HAND-123\n");

        LoadAndSave();

        Assert.DoesNotContain("TYPED-BY-HAND-123", Read("collections/login.http"));
        var header = FolderWorkspace.Load(_root, Me).Collections.Single().Request!.Headers.Single();
        Assert.Contains("TYPED-BY-HAND-123", header.Value);
    }

    [Fact]
    public void Two_copies_of_one_file_stay_two_requests()
    {
        Write("collections/a.http", "# @name Same\n# @certapi.id 11111111222222223333333344444444\nGET https://api.corp.example/a\n");
        File.Copy(Path.Combine(_root, "collections/a.http"), Path.Combine(_root, "collections/a - Copy.http"));

        LoadAndSave();
        LoadAndSave();

        Assert.Equal(2, FolderWorkspace.Load(_root, Me).Collections.Count);
    }

    private void SaveSecretAs(FakeUser user)
    {
        var state = new AppState();
        var env = new ApiEnvironment { Name = "dev" };
        env.Variables.Add(new Variable { Key = "apiKey", Value = "S3CRET", Secret = true });
        state.Environments.Add(env);
        FolderWorkspace.Save(state, _root, user);
    }

    [Fact]
    public void Secrets_another_Windows_user_encrypted_survive_a_save_by_this_one()
    {
        SaveSecretAs(SomeoneElse);

        LoadAndSave(s => s.SavedBaseUrls.Add("https://api.corp.example"));

        var theirs = FolderWorkspace.Load(_root, SomeoneElse);
        Assert.Equal("S3CRET", theirs.Environments.Single().Variables.Single(v => v.Key == "apiKey").Value);
        Assert.Contains("https://api.corp.example", theirs.SavedBaseUrls);
    }

    [Fact]
    public void A_damaged_secrets_file_stops_the_save_instead_of_being_replaced()
    {
        SaveSecretAs(Me);
        var state = FolderWorkspace.Load(_root, Me);
        string damaged = Read(".env.local")[..^20];
        Write(".env.local", damaged);

        var refused = Assert.Throws<InvalidOperationException>(() => FolderWorkspace.Save(state, _root, Me));

        Assert.Contains(".env.local", refused.Message);
        Assert.Equal(damaged, Read(".env.local"));
    }

    [Fact]
    public void A_file_with_two_requests_is_refused_by_line_rather_than_read_as_one()
    {
        Write("collections/two.http", "GET https://api.corp.example/a\n\n###\nPOST https://api.corp.example/b\n\n{\"x\":1}\n");

        var refused = Assert.Throws<FormatException>(() => FolderWorkspace.Load(_root, Me));

        Assert.Contains("two.http", refused.Message);
        Assert.Contains("4", refused.Message);
        Assert.Contains("import http", refused.Message);
    }

    [Fact]
    public void A_body_that_looks_like_a_second_request_comes_back_as_the_body()
    {
        const string body = "intro\n\n###\nGET https://not.a.request/at/all\n";
        var state = new AppState();
        state.Collections.Add(new CollectionNode
        {
            Name = "docs",
            Request = new RequestModel { Method = "POST", BaseUrl = "https://api.corp.example", Path = "/docs", Body = body, ContentType = "text/plain" }
        });

        FolderWorkspace.Save(state, _root, Me);

        Assert.Equal(body.TrimEnd('\n'), FolderWorkspace.Load(_root, Me).Collections.Single().Request!.Body!.TrimEnd('\n'));
    }

    [Fact]
    public void A_workspace_file_whose_secrets_cannot_be_read_is_kept_beside_the_saved_one()
    {
        string path = Path.Combine(_root, "state.json");
        var state = new AppState();
        var env = new ApiEnvironment { Name = "dev" };
        env.Variables.Add(new Variable { Key = "apiKey", Value = "S3CRET", Secret = true });
        state.Environments.Add(env);
        state.SaveTo(path, SomeoneElse);
        string before = File.ReadAllText(path);

        var mine = AppState.LoadFrom(path, Me);
        var saved = mine.SaveTo(path, Me);

        Assert.True(saved.DroppedSecrets);
        Assert.Equal(before, File.ReadAllText(saved.BackupPath!));
        Assert.False(mine.SaveTo(path, Me).DroppedSecrets);
    }
}
