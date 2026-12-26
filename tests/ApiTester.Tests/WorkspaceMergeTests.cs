using System.IO;
using System.Text;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>import-dir adds a colleague's folder to a workspace that has its own content, and export-dir
/// writes over a folder that has its own: neither may lose what only one side has.</summary>
public sealed class WorkspaceMergeTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-merge-").FullName;
    private string Mine => Path.Combine(_dir, "mine.json");
    private string Folder => Path.Combine(_dir, "team");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private (int Code, string Out, string Err) Run(params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        int code = CliApp.Run(args.Append("--no-config").ToArray(), so, se, new MemoryStream(),
            new CliServices { LiveStatePath = Path.Combine(_dir, "live.json"), UserConfigPath = null });
        return (code, so.ToString(), se.ToString());
    }

    private static CollectionNode Request(string id, string name, Action<RequestModel>? set = null, string baseUrl = "https://api.example")
    {
        var r = new RequestModel { Method = "GET", BaseUrl = baseUrl, Path = "/" + name };
        set?.Invoke(r);
        return new() { Id = id, Name = name, Request = r };
    }

    private static CollectionNode Dir(string id, string name, params CollectionNode[] children) =>
        new() { Id = id, Name = name, IsFolder = true, Children = children.ToList() };

    private static AppState State(params CollectionNode[] nodes)
    {
        var state = new AppState();
        state.Collections.AddRange(nodes);
        return state;
    }

    private static ApiEnvironment Env(string id, string name, params (string Key, string Value, bool Secret)[] variables)
    {
        var env = new ApiEnvironment { Id = id, Name = name };
        env.Variables.AddRange(variables.Select(v => new Variable { Key = v.Key, Value = v.Value, Secret = v.Secret }));
        return env;
    }

    // ---- requests and folders ----

    [Fact]
    public void Requests_that_only_the_target_has_stay_in_a_folder_both_have()
    {
        var mine = State(Dir("f", "api", Request("a", "login"), Request("b", "my-own")));
        WorkspaceMerge.Into(mine, State(Dir("f", "api", Request("a", "login", r => r.Method = "POST"), Request("c", "new"))));

        var folder = Assert.Single(mine.Collections);
        Assert.Equal(new[] { "login", "my-own", "new" }, folder.Children.Select(n => n.Name));
        Assert.Equal("POST", folder.Children[0].Request!.Method);
    }

    [Fact]
    public void Folders_with_the_same_name_and_other_ids_are_merged_too()
    {
        var mine = State(Dir("f1", "api", Request("a1", "login"), Request("b", "my-own")));
        WorkspaceMerge.Into(mine, State(Dir("f2", "API", Request("a2", "Login", r => r.Method = "POST"))));

        var folder = Assert.Single(mine.Collections);
        Assert.Equal("f1", folder.Id);
        Assert.Equal(new[] { "a1", "b" }, folder.Children.Select(n => n.Id));
        Assert.Equal("POST", folder.Children[0].Request!.Method);
    }

    [Fact]
    public void A_request_and_a_folder_with_one_name_are_two_things()
    {
        var mine = State(Request("a", "api"));
        WorkspaceMerge.Into(mine, State(Dir("f", "api", Request("b", "login"))));
        Assert.Equal(new[] { false, true }, mine.Collections.Select(n => n.IsFolder));
    }

    [Fact]
    public void What_a_request_returned_last_is_kept()
    {
        var node = Request("a", "login");
        node.RecordResult(200, new DateTime(2026, 1, 2, 0, 0, 0, DateTimeKind.Utc), new ResponseSnapshot(200, [], "ok"u8.ToArray(), "text/plain"));
        var mine = State(node);
        WorkspaceMerge.Into(mine, State(Request("a", "login", r => r.Method = "POST")));

        Assert.Equal(200, mine.Collections[0].LastStatusCode);
        Assert.NotNull(mine.Collections[0].KnownGood);
    }

    [Fact]
    public void A_request_that_moved_to_another_folder_moves_here_too()
    {
        var mine = State(Dir("f", "api", Request("a", "login"), Request("b", "my-own")));
        WorkspaceMerge.Into(mine, State(Dir("f", "api"), Dir("g", "auth", Request("a", "sign-in"))));

        Assert.Equal(new[] { "my-own" }, mine.Collections[0].Children.Select(n => n.Name));
        Assert.Equal(new[] { "sign-in" }, mine.Collections[1].Children.Select(n => n.Name));
    }

    [Fact]
    public void Folders_that_changed_places_end_up_as_the_import_has_them()
    {
        var mine = State(Dir("f", "outer", Dir("g", "inner", Request("a", "login"))));
        WorkspaceMerge.Into(mine, State(Dir("g", "inner", Dir("f", "outer", Request("a", "login")))));

        var inner = Assert.Single(mine.Collections);
        var outer = Assert.Single(inner.Children);
        Assert.Equal(("g", "f", "a"), (inner.Id, outer.Id, Assert.Single(outer.Children).Id));
    }

    [Fact]
    public void Two_folders_with_the_same_id_do_not_end_up_inside_each_other()
    {
        var mine = State(Dir("f", "api", Request("a", "login")));
        WorkspaceMerge.Into(mine, State(Dir("f", "api", Dir("f", "copy", Request("c", "new")))));

        var folder = Assert.Single(mine.Collections);
        Assert.Equal(new[] { "login", "copy" }, folder.Children.Select(n => n.Name));
        Assert.NotEqual("f", folder.Children[1].Id);
        Assert.Equal("new", Assert.Single(folder.Children[1].Children).Name);
    }

    // ---- secrets ----

    [Fact]
    public void Secrets_the_import_leaves_out_are_kept()
    {
        var mine = State(Request("a", "login", r =>
        {
            r.Headers.Add(new() { Name = "Authorization", Value = "Bearer MINE" });
            r.QueryParams.Add(new() { Key = "api_key", Value = "KEY" });
            r.FormParts.Add(new() { Name = "password", Value = "PART" });
            r.AuthType = "Bearer"; r.AuthSecret = "AUTH";
            r.Transport.ProxyUser = "me"; r.Transport.ProxyPassword = "PROXY";
            r.ContentType = "application/json"; r.Body = "{\"user\":\"me\",\"password\":\"BODY\"}";
        }, "https://me:HOST@api.example"));
        var team = State(Request("a", "login", r =>
        {
            r.Headers.Add(new() { Name = "X-Team", Value = "1" });
            r.Headers.Add(new() { Name = "authorization", Value = "" });
            r.QueryParams.Add(new() { Key = "api_key", Value = "" });
            r.FormParts.Add(new() { Name = "password", Value = "" });
            r.AuthType = "Bearer";
            r.Transport.ProxyUser = "me";
            r.ContentType = "application/json"; r.Body = "{\"user\":\"team\",\"password\":\"REDACTED\"}";
        }, "https://me:REDACTED@api.example"));

        var result = WorkspaceMerge.Into(mine, team);

        var r = mine.Collections[0].Request!;
        Assert.Equal(new[] { "1", "Bearer MINE" }, r.Headers.Select(h => h.Value));
        Assert.Equal("KEY", r.QueryParams[0].Value);
        Assert.Equal("PART", r.FormParts[0].Value);
        Assert.Equal("AUTH", r.AuthSecret);
        Assert.Equal("PROXY", r.Transport.ProxyPassword);
        Assert.Equal("{\"user\":\"team\",\"password\":\"BODY\"}", r.Body);
        Assert.Equal("https://me:HOST@api.example", r.BaseUrl);
        Assert.Equal(new[] { "login" }, result.Kept);
        Assert.Empty(result.NewHost);
    }

    [Fact]
    public void A_secret_the_import_has_wins()
    {
        var mine = State(Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "OLD"; }));
        var result = WorkspaceMerge.Into(mine, State(Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "NEW"; })));
        Assert.Equal("NEW", mine.Collections[0].Request!.AuthSecret);
        Assert.Empty(result.Kept);
    }

    [Fact]
    public void A_secret_of_another_kind_of_sign_in_is_not_used()
    {
        var mine = State(Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "TOKEN"; }));
        WorkspaceMerge.Into(mine, State(Request("a", "login", r => { r.AuthType = "Basic"; r.AuthUser = "sam"; })));
        Assert.True(string.IsNullOrEmpty(mine.Collections[0].Request!.AuthSecret));
    }

    [Fact]
    public void A_kept_secret_that_goes_to_another_host_is_reported()
    {
        var mine = State(Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "TOKEN"; }), Request("b", "open"));
        var result = WorkspaceMerge.Into(mine, State(
            Request("a", "login", r => r.AuthType = "Bearer", "https://elsewhere.example"), Request("b", "open", null, "https://elsewhere.example")));
        Assert.Equal(new[] { "login (https://api.example -> https://elsewhere.example)" }, result.NewHost);
    }

    // ---- environments and chains ----

    [Fact]
    public void Variables_are_merged_one_by_one_and_keep_a_secret_the_import_leaves_out()
    {
        var mine = new AppState { Environments = { Env("e", "dev", ("token", "MINE", true), ("own", "1", false), ("base", "old", false)) } };
        var team = new AppState { Environments = { Env("e", "dev", ("base", "new", false), ("token", "", true), ("added", "2", false)) } };
        var result = WorkspaceMerge.Into(mine, team);

        Assert.Equal(new[] { "token=MINE", "own=1", "base=new", "added=2" }, mine.Environments.Single().Variables.Select(v => $"{v.Key}={v.Value}"));
        Assert.True(mine.Environments[0].Variables[0].Secret);
        Assert.Equal(new[] { "dev: token" }, result.Kept);
    }

    [Fact]
    public void A_secret_variable_does_not_become_public_by_an_empty_value()
    {
        var mine = new AppState { Environments = { Env("e", "dev", ("token", "MINE", true)) } };
        WorkspaceMerge.Into(mine, new AppState { Environments = { Env("x", "DEV", ("token", "", false)) } });
        var v = mine.Environments.Single().Variables.Single();
        Assert.Equal(("MINE", true), (v.Value, v.Secret));
    }

    [Fact]
    public void Chains_and_the_active_environment_follow_what_they_point_at()
    {
        var mine = State(Request("mine-a", "login"));
        mine.Environments.Add(Env("mine-e", "dev"));
        mine.Chains.Add(new() { Id = "mine-c", Name = "smoke", Steps = { new() { RequestId = "mine-a" } } });
        var team = State(Request("team-a", "login"), Request("team-b", "new"));
        team.Environments.Add(Env("team-e", "dev"));
        team.ActiveEnvironmentId = "team-e";
        team.Chains.Add(new() { Id = "team-c", Name = "Smoke", Steps = { new() { RequestId = "team-a" }, new() { RequestId = "team-b" } } });

        WorkspaceMerge.Into(mine, team);

        var chain = Assert.Single(mine.Chains);
        Assert.Equal("mine-c", chain.Id);
        Assert.Equal(new[] { "mine-a", "team-b" }, chain.Steps.Select(s => s.RequestId));
        Assert.Equal("mine-e", mine.ActiveEnvironmentId);
    }

    // ---- the commands ----

    private void Export(AppState state, params string[] more)
    {
        string file = Path.Combine(_dir, "source-" + Guid.NewGuid().ToString("N") + ".json");
        state.SaveTo(file);
        var r = Run(["workspace", "export-dir", Folder, "--workspace", file, .. more]);
        Assert.True(r.Code == 0, r.Err);
    }

    [Fact]
    public void Import_dir_adds_a_clone_without_secrets_and_keeps_mine()
    {
        Export(State(Dir("f", "api", Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "THEIRS"; }))), "--strip-secrets");
        State(Dir("f", "api", Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "MINE"; }), Request("b", "my-own"))).SaveTo(Mine);

        var r = Run("workspace", "import-dir", Folder, "--workspace", Mine);

        Assert.Equal(0, r.Code);
        Assert.Contains("merged 1 request(s)", r.Out);
        Assert.Contains("kept your own saved secret where the folder leaves it out: login", r.Err);
        var children = AppState.LoadFrom(Mine).Collections.Single().Children;
        Assert.Equal(new[] { "login", "my-own" }, children.Select(n => n.Name));
        Assert.Equal("MINE", children[0].Request!.AuthSecret);
    }

    [Fact]
    public void Import_dir_keeps_my_password_in_the_address_of_a_schema()
    {
        static CollectionNode Named(string name, string password) => Request("a", "create", r =>
            (r.Method, r.ContentType, r.Body) = ("POST", "application/json", $$$"""{"name":"{{{name}}}","profile":{"$ref":"https://svc:{{{password}}}@x.test/s"}}"""));
        Export(State(Named("new", "THEIRS")), "--strip-secrets");
        State(Named("old", "MINE")).SaveTo(Mine);

        var r = Run("workspace", "import-dir", Folder, "--workspace", Mine);

        Assert.Contains("kept your own saved secret where the folder leaves it out: create", r.Err);
        string body = AppState.LoadFrom(Mine).Collections.Single().Request!.Body!;
        Assert.Contains("https://svc:MINE@x.test/s", body);
        Assert.Contains("new", body);

        string empty = Path.Combine(_dir, "empty.json");
        State().SaveTo(empty);
        Assert.Contains("has no value for", Run("workspace", "import-dir", Folder, "--workspace", empty).Err);
    }

    [Fact]
    public void Import_dir_does_not_give_the_password_of_one_schema_to_another()
    {
        static CollectionNode With(params string[] places) => Request("a", "create", r =>
            (r.Method, r.ContentType, r.Body) = ("POST", "application/json", "{\"allOf\":[" + string.Join(",", places.Select(p => $$"""{"$ref":"https://svc:{{p}}/s.json"}""")) + "]}"));
        Export(State(With("X@b.test", "X@new.test", "X@a.test")), "--strip-secrets");
        State(With("FIRST@a.test", "SECOND@b.test")).SaveTo(Mine);

        var r = Run("workspace", "import-dir", Folder, "--workspace", Mine);

        Assert.Contains("collections/create.http (body)", r.Err);
        Assert.Equal(With("SECOND@b.test", "REDACTED@new.test", "FIRST@a.test").Request!.Body,
            System.Text.Json.Nodes.JsonNode.Parse(AppState.LoadFrom(Mine).Collections.Single().Request!.Body!)!.ToJsonString());
    }

    [Fact]
    public void Import_dir_warns_when_my_secret_goes_to_another_host()
    {
        Export(State(Request("a", "login", r => r.AuthType = "Bearer", "https://elsewhere.example")));
        State(Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "MINE"; })).SaveTo(Mine);
        Assert.Contains("[!] the folder sends these to another host than before, with your saved secret, certificate or environment variable: login (https://api.example -> https://elsewhere.example)",
            Run("workspace", "import-dir", Folder, "--workspace", Mine).Err);
    }

    [Fact]
    public void Export_dir_does_not_delete_files_added_by_hand()
    {
        var state = State(Request("a", "login"));
        Export(state);
        string request = Path.Combine(Folder, "collections", "added.http"), environment = Path.Combine(Folder, "environments", "qa.env");
        File.WriteAllText(request, "GET https://api.example/added\n");
        Directory.CreateDirectory(Path.GetDirectoryName(environment)!);
        File.WriteAllText(environment, "base=https://qa.example\n");
        state.SaveTo(Mine);

        var refused = Run("workspace", "export-dir", Folder, "--workspace", Mine);
        Assert.Equal(ExitCodes.Data, refused.Code);
        Assert.Contains("request 'added', environment 'qa'", refused.Err);
        Assert.Contains("--force", refused.Err);
        Assert.True(File.Exists(request) && File.Exists(environment));

        var forced = Run("workspace", "export-dir", Folder, "--workspace", Mine, "--force");
        Assert.Equal(0, forced.Code);
        Assert.Contains("[i] deleted from the folder, because the source does not have them: request 'added', environment 'qa'", forced.Err);
        Assert.False(File.Exists(request) || File.Exists(environment));
    }

    [Fact]
    public void Export_dir_does_not_write_over_another_workspace()
    {
        Export(State(Request("x", "theirs")));
        State(Request("a", "login")).SaveTo(Mine);

        var refused = Run("workspace", "export-dir", Folder, "--workspace", Mine);
        Assert.Equal(ExitCodes.Data, refused.Code);
        Assert.Contains("already holds another workspace", refused.Err);
        Assert.Contains("request 'theirs'", refused.Err);
        Assert.True(File.Exists(Path.Combine(Folder, "collections", "theirs.http")));
    }

    [Fact]
    public void A_request_deleted_in_the_source_leaves_the_folder_and_is_named()
    {
        Export(State(Request("a", "login"), Request("b", "old")));
        State(Request("a", "login")).SaveTo(Mine);

        var r = Run("workspace", "export-dir", Folder, "--workspace", Mine);
        Assert.Equal(0, r.Code);
        Assert.Contains("[i] deleted from the folder, because the source does not have them: request 'old'", r.Err);
        Assert.False(File.Exists(Path.Combine(Folder, "collections", "old.http")));
    }

    [Fact]
    public void Export_dir_again_from_the_same_source_needs_no_force()
    {
        var state = State(Request("a", "login"));
        Export(state);
        state.Collections.Add(Request("b", "new"));
        Export(state);
        Assert.True(File.Exists(Path.Combine(Folder, "collections", "new.http")));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void Strip_secrets_does_not_delete_the_only_copy_of_the_secrets()
    {
        Export(State(Request("a", "login", r => { r.AuthType = "Bearer"; r.AuthSecret = "ONLY"; })));

        var refused = Run("workspace", "export-dir", Folder, "--workspace", Folder, "--strip-secrets");

        Assert.Equal(ExitCodes.Data, refused.Code);
        Assert.Contains("the only copy of this workspace's secrets", refused.Err);
        Assert.Equal("ONLY", FolderWorkspace.Load(Folder, SecretProtection.Default).Collections[0].Request!.AuthSecret);
    }

    // ---- credentials in bodies ----

    [Theory]
    [InlineData("{\"user\":\"me\",\"password\":\"PW\"}", "application/x-www-form-urlencoded", "{\n  \"user\": \"me\",\n  \"password\": \"REDACTED\"\n}")]
    [InlineData("[{\"token\":\"PW\"}]", "application/x-www-form-urlencoded", "[\n  {\n    \"token\": \"REDACTED\"\n  }\n]")]
    [InlineData("{a}=1&password=PW", "application/x-www-form-urlencoded", "{a}=1&password=REDACTED")]
    [InlineData("<e:Envelope><wsse:Password Type=\"text\"> PW\n</wsse:Password><user>me</user></e:Envelope>", "text/xml",
        "<e:Envelope><wsse:Password Type=\"text\"> REDACTED\n</wsse:Password><user>me</user></e:Envelope>")]
    [InlineData("<login user='me' password='PW'/>", "application/xml", "<login user='me' password='REDACTED'/>")]
    [InlineData("<a><password><![CDATA[P<W]]></password></a>", "application/soap+xml", "<a><password><![CDATA[REDACTED]]></password></a>")]
    [InlineData("<a><!-- <password>x</password> --><password>{{pw}}</password><password/><secret><b>1</b></secret></a>", "text/xml",
        "<a><!-- <password>x</password> --><password>{{pw}}</password><password/><secret><b>1</b></secret></a>")]
    [InlineData("<p a=\"1>0\" password = \"PW\">x</p", "text/xml", "<p a=\"1>0\" password = \"REDACTED\">x</p")]
    [InlineData("<", "text/xml", "<")]
    [InlineData("<password>PW", "text/xml", "<password>PW")]
    public void Credentials_are_found_in_a_body_whatever_it_is_sent_as(string body, string contentType, string expected) =>
        Assert.Equal(expected, MarkdownSecrets.RedactBody(body, contentType).Replace("\r\n", "\n"));

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void Json_sent_by_curl_d_leaves_no_password_in_an_export()
    {
        Assert.Equal(0, Run("import", "curl", "curl https://api.example/login -d '{\"user\":\"me\",\"password\":\"PLAINPW\"}'", "--workspace", Mine).Code);

        Assert.Equal(0, Run("workspace", "export-dir", Folder, "--workspace", Mine).Code);
        Assert.Equal(0, Run("export", "workspace", "-o", Path.Combine(_dir, "shared.json"), "--workspace", Mine).Code);

        foreach (string f in Directory.GetFiles(Folder, "*", SearchOption.AllDirectories).Append(Path.Combine(_dir, "shared.json")))
            Assert.DoesNotContain("PLAINPW", File.ReadAllText(f));
        Assert.Contains("PLAINPW", FolderWorkspace.Load(Folder, SecretProtection.Default).Collections[0].Request!.Body);
    }

    [Fact]
    public void Export_with_secrets_says_which_ones_are_plain_text()
    {
        State(Request("a", "login", r => r.Headers.Add(new() { Name = "Authorization", Value = "Bearer PLAIN" }))).SaveTo(Mine);
        string file = Path.Combine(_dir, "shared.json");

        var r = Run("export", "workspace", "-o", file, "--workspace", Mine, "--include-secrets");
        Assert.Contains("1 credential(s) typed into headers, addresses, parameters or bodies are in it as PLAIN TEXT", r.Err);
        Assert.Contains("Bearer PLAIN", File.ReadAllText(file));
    }
}
