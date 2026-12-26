using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The <c>workspace</c> of a configuration profile holds for every command that takes
/// --workspace.</summary>
public sealed class ProfileWorkspaceTests
{
    private static readonly string Pin = new('A', 40);

    private sealed class Profiled : IDisposable
    {
        public CliFolder Folder { get; } = new();
        public string File => Folder.File("profile.json");
        private readonly string _config;

        public Profiled(AppState? state = null)
        {
            (state ?? new AppState()).SaveTo(File);
            _config = Folder.Write("c.json", """{"profiles":{"p":{"workspace":FILE}}}""".Replace("FILE", System.Text.Json.JsonSerializer.Serialize(File)));
        }

        public (int Code, string Out, string Err) Run(params string[] args) => Folder.RunWith("", [.. args, "--config", _config, "--profile", "p"]);
        public void Dispose() => Folder.Dispose();
    }

    [Fact]
    public void A_pin_is_written_to_it()
    {
        using var p = new Profiled();

        Assert.Equal(0, p.Run("trust", "add", "only.test", "--thumbprint", Pin).Code);

        Assert.Contains(AppState.LoadFrom(p.File).TrustedServerCerts, t => t.Host == "only.test");
        Assert.False(File.Exists(p.Folder.Workspace));
        Assert.Contains("only.test", p.Run("trust", "list").Out);
    }

    [Fact]
    public async Task A_token_is_written_to_it_and_send_finds_it()
    {
        await using var server = new RawHttpServer(r => RawHttpServer.Response(200, "OK",
            r.Path == "/token" ? """{"access_token":"synth-token","token_type":"Bearer","expires_in":3600}""" : "{}", "Content-Type: application/json"));
        using var p = new Profiled();

        var saved = p.Run("token", "--token-url", server.BaseUrl + "/token", "--client-id", "c", "--client-secret", "s", "--save", "--for", server.BaseUrl);
        Assert.True(saved.Code == 0, saved.Err);
        Assert.Equal(0, p.Run("send", server.BaseUrl + "/x").Code);

        Assert.Equal("Bearer synth-token", server.Requests.Last().Header("Authorization"));
        Assert.False(File.Exists(p.Folder.Workspace));
    }

    [Fact]
    public void An_import_goes_to_it_and_an_export_comes_from_it()
    {
        using var p = new Profiled();

        var r = p.Run("import", "curl", "curl http://127.0.0.1:9/imported");
        Assert.True(r.Code == 0, r.Err);

        Assert.False(File.Exists(p.Folder.Workspace));
        Assert.Equal(0, p.Run("export", "workspace", "-o", p.Folder.File("out.json")).Code);
        Assert.Contains("imported", p.Folder.Read("out.json"));
    }

    [Fact]
    public async Task A_request_that_is_saved_only_there_is_found()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        var state = new AppState();
        state.Collections.Add(new CollectionNode { Name = "one", IsFolder = false, Request = new RequestModel { Method = "GET", BaseUrl = server.BaseUrl, Path = "/saved" } });
        using var p = new Profiled(state);

        var r = p.Run("bench", "one", "-n", "1");

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal("/saved", Assert.Single(server.Requests).Path);
    }

    /// <summary>One that cannot be read shows which file a command opens.</summary>
    [Theory]
    [InlineData("ws", "ws://127.0.0.1:9/")]
    [InlineData("sse", "http://127.0.0.1:9/")]
    [InlineData("signalr", "ws://127.0.0.1:9/")]
    [InlineData("mqtt", "mqtt://127.0.0.1:9", "--topic", "a")]
    [InlineData("graphql", "query", "http://127.0.0.1:9/", "{a}")]
    [InlineData("fuzz", "http://127.0.0.1:9/")]
    [InlineData("bench", "http://127.0.0.1:9/", "-n", "1")]
    [InlineData("audit", "http://127.0.0.1:9/")]
    [InlineData("map", "http://127.0.0.1:9/")]
    [InlineData("cors", "http://127.0.0.1:9/", "--origin", "https://a.test")]
    [InlineData("export", "markdown", "-o", "out")]
    [InlineData("tui", "http://127.0.0.1:9/", "--once")]
    [InlineData("serve", "saved.test", "--port", "8819", "--check")]
    [InlineData("mcp", "--allow", "127.0.0.1")]
    public void Every_other_command_opens_it(params string[] command)
    {
        using var p = new Profiled();
        File.WriteAllText(p.File, "not a workspace");

        var r = p.Run(command);

        Assert.True(r.Code == 3, $"{r.Code} {r.Out} {r.Err}");
        Assert.Contains("profile.json", r.Err);
    }

    [Fact]
    public void A_typed_one_comes_first()
    {
        using var p = new Profiled();
        string typed = p.Folder.File("typed.json");
        new AppState().SaveTo(typed);

        Assert.Equal(0, p.Run("trust", "add", "only.test", "--thumbprint", Pin, "--workspace", typed).Code);

        Assert.Single(AppState.LoadFrom(typed).TrustedServerCerts);
        Assert.Empty(AppState.LoadFrom(p.File).TrustedServerCerts);
    }

    /// <summary>These two read no workspace and refuse a typed --workspace, which the profile's is not.</summary>
    [Fact]
    public void It_does_not_stop_an_export_that_reads_no_workspace()
    {
        using var p = new Profiled();
        string spec = p.Folder.Write("s.json", """{"openapi":"3.0.0","info":{"title":"T","version":"1"},"paths":{"/a":{"get":{"operationId":"a","responses":{"200":{"description":"ok"}}}}}}""");

        var r = p.Run("export", "sdk", "python", "--from-openapi", spec);

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(2, p.Run("export", "sdk", "python", "--from-openapi", spec, "--workspace", p.File).Code);
    }
}
