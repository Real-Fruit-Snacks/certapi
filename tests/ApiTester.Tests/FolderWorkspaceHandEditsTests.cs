using System.IO;
using System.Text.Json.Nodes;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>In a folder workspace the tracked files say what a request is, and .env.local only holds
/// what they leave out. A hand edit, a pull or another branch must never make certapi send something
/// the files do not say, put a secret into a tracked file, or lose one.</summary>
public sealed class FolderWorkspaceHandEditsTests : IDisposable
{
    private static readonly FakeUser Me = new(1), SomeoneElse = new(2);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "certapi-edits-" + Guid.NewGuid().ToString("N"));

    public FolderWorkspaceHandEditsTests() => FolderWorkspace.Init(_root);

    public void Dispose()
    {
        try
        {
            foreach (string f in Directory.GetFiles(_root, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(_root, recursive: true);
        }
        catch { }
    }

    private string At(string relative) => Path.Combine(_root, relative);
    private string Read(string relative) => File.ReadAllText(At(relative));
    private void Write(string relative, string text) => File.WriteAllText(At(relative), text);

    private void Edit(string relative, string from, string to)
    {
        string text = Read(relative);
        Assert.Contains(from, text);
        Write(relative, text.Replace(from, to));
    }

    private AppState Load() => FolderWorkspace.Load(_root, Me);
    private RequestModel Request(string name) => Load().Collections.Single(n => n.Name == name).Request!;

    private void SaveSomethingElse()
    {
        var state = Load();
        state.SavedBaseUrls.Add("https://other.example/" + state.SavedBaseUrls.Count);
        FolderWorkspace.Save(state, _root, Me);
    }

    private string TrackedText() => string.Join("\n", Directory.GetFiles(_root, "*", SearchOption.AllDirectories)
        .Where(f => Path.GetFileName(f) != ".env.local").Select(File.ReadAllText));

    private Dictionary<string, string> Stored() => !File.Exists(At(".env.local")) ? new()
        : ((JsonObject)JsonNode.Parse(Read(".env.local"))!["secrets"]!).ToDictionary(p => p.Key, p => Me.Unprotect((string)p.Value!)!);

    private static CollectionNode Node(string name, RequestModel request) => new() { Id = "id-" + name, Name = name, Request = request };

    private static RequestModel TwoKeys() => new()
    {
        Method = "GET", BaseUrl = "https://api.example", Path = "/two",
        Headers = { new() { Name = "Authorization", Value = "Bearer AUTH" }, new() { Name = "X-Api-Key", Value = "KEY" } }
    };

    private void Save(params CollectionNode[] nodes)
    {
        var state = new AppState();
        state.Collections.AddRange(nodes);
        var env = new ApiEnvironment { Id = "e1", Name = "dev" };
        env.Variables.Add(new Variable { Key = "token", Value = "REAL-TOKEN", Secret = true });
        env.Variables.Add(new Variable { Key = "db", Value = "postgres://app:REAL-DB@db.example/x" });
        state.Environments.Add(env);
        FolderWorkspace.Save(state, _root, Me);
    }

    private string? Header(string request, string name) => Request(request).Headers.SingleOrDefault(h => h.Name == name)?.Value;

    // ---- environments ----

    [Fact]
    public void A_plain_value_typed_over_the_placeholder_is_the_value_and_the_stored_secret_stays_out_of_the_file()
    {
        Save();
        Edit("environments/dev.env", "token={{secret}}", "token=dev-test-token");

        Assert.Equal("dev-test-token", Load().Environments.Single().Variables.Single(v => v.Key == "token").Value);
        SaveSomethingElse();
        Assert.DoesNotContain("REAL-TOKEN", TrackedText());

        Edit("environments/dev.env", "token=dev-test-token", "token={{secret}}");
        Assert.Equal("REAL-TOKEN", Load().Environments.Single().Variables.Single(v => v.Key == "token").Value);
    }

    [Fact]
    public void An_address_with_a_password_keeps_the_password_when_its_host_is_edited()
    {
        Save();
        Assert.Contains("db=postgres://app:REDACTED@db.example/x", Read("environments/dev.env"));
        Edit("environments/dev.env", "db.example", "staging.example");

        Assert.Equal("postgres://app:REAL-DB@staging.example/x", Load().Environments.Single().Variables.Single(v => v.Key == "db").Value);
        SaveSomethingElse();
        Assert.DoesNotContain("REAL-DB", TrackedText());
        Assert.Equal("postgres://app:REAL-DB@staging.example/x", Load().Environments.Single().Variables.Single(v => v.Key == "db").Value);
    }

    // ---- addresses and bodies ----

    [Fact]
    public void An_edited_address_is_used_with_the_stored_password()
    {
        Save(Node("base", new RequestModel { Method = "GET", BaseUrl = "https://user:UPW@api.example", Path = "/b" }));
        Edit("collections/base.http", "api.example", "staging.example");

        Assert.Equal("https://user:UPW@staging.example", Request("base").BaseUrl);
        SaveSomethingElse();
        Assert.Equal("https://user:UPW@staging.example", Request("base").BaseUrl);
        Assert.DoesNotContain("UPW", TrackedText());
    }

    [Fact]
    public void An_address_without_the_password_is_used_without_it()
    {
        Save(Node("base", new RequestModel { Method = "GET", BaseUrl = "https://user:UPW@api.example", Path = "/b" }));
        Edit("collections/base.http", "https://user:REDACTED@api.example", "https://public.example");

        Assert.Equal("https://public.example", Request("base").BaseUrl);
    }

    [Fact]
    public void An_edited_request_line_counts_when_only_it_was_edited()
    {
        Save(Node("q", new RequestModel { Method = "GET", BaseUrl = "https://api.example", Path = "/q?api_key=QKEY&page=1" }));
        string text = Read("collections/q.http");
        string line = text.Split('\n').Single(l => l.StartsWith("GET ", StringComparison.Ordinal));
        Write("collections/q.http", text.Replace(line, "GET https://api.example/v2/q?page=2&api_key=REDACTED"));

        var request = Request("q");
        Assert.Equal("https://api.example/v2/q?page=2&api_key=QKEY",
            RequestUrl.Effective(request.BaseUrl, request.Path, request.QueryParams.Select(p => new KeyValuePair<string, string>(p.Key, p.Value))));
        SaveSomethingElse();
        Assert.DoesNotContain("QKEY", TrackedText());
        Assert.Equal("QKEY", Request("q").QueryParams.Single(p => p.Key == "api_key").Value);
    }

    [Fact]
    public void An_address_that_only_begins_like_the_saved_one_is_not_cut_up()
    {
        Save(Node("a", new RequestModel { Method = "GET", BaseUrl = "https://api.example", Path = "/x" }));
        Edit("collections/a.http", "GET https://api.example/x", "GET https://api.example.org/x");

        var request = Request("a");
        Assert.Equal("https://api.example.org/x", RequestUrl.Effective(request.BaseUrl, request.Path, []));
    }

    [Theory]
    [InlineData("{\"user\":\"alice\",\"password\":\"PW\",\"pin\":1}", "application/json", "alice", "BOB")]
    [InlineData("user=alice&password=PW", "application/x-www-form-urlencoded", "alice", "BOB")]
    public void An_edited_body_is_sent_with_the_stored_password(string body, string contentType, string from, string to)
    {
        Save(Node("login", new RequestModel { Method = "POST", BaseUrl = "https://api.example", Path = "/login", Body = body, ContentType = contentType }));
        Edit("collections/login.http", from, to);

        string sent = Request("login").Body!;
        Assert.Contains("BOB", sent);
        Assert.Contains("PW", sent);
        Assert.DoesNotContain("alice", sent);
        Assert.DoesNotContain("REDACTED", sent);
        SaveSomethingElse();
        Assert.DoesNotContain("PW", TrackedText().Replace("REDACTED", ""));
        Assert.Contains("PW", Request("login").Body!);
    }

    [Fact]
    public void Passwords_with_the_same_name_go_back_to_their_own_place_in_an_edited_body()
    {
        const string body = "{\"db\":{\"password\":\"DBPW\"},\"admin\":{\"password\":4711},\"users\":[{\"secret\":\"S1\"},{\"secret\":\"S2\"}],\"note\":\"old\"}";
        Save(Node("b", new RequestModel { Method = "POST", BaseUrl = "https://api.example", Path = "/b", Body = body }));
        Edit("collections/b.http", "\"old\"", "\"new\"");

        var sent = JsonNode.Parse(Request("b").Body!)!;
        Assert.Equal("new", (string)sent["note"]!);
        Assert.Equal("DBPW", (string)sent["db"]!["password"]!);
        Assert.Equal(4711, (int)sent["admin"]!["password"]!);
        Assert.Equal(new[] { "S1", "S2" }, sent["users"]!.AsArray().Select(u => (string)u!["secret"]!));
    }

    [Fact]
    public void When_it_cannot_be_told_which_password_is_left_none_is_guessed()
    {
        Save(Node("b", new RequestModel { Method = "POST", BaseUrl = "https://api.example", Path = "/b", Body = "{\"users\":[{\"n\":1,\"password\":\"P1\"},{\"n\":2,\"password\":\"P2\"}]}" }));
        Write("collections/b.http", "# @certapi.id id-b\nPOST https://api.example/b\n\n{\"users\":[{\"n\":2,\"password\":\"REDACTED\"}]}\n");

        var state = Load();
        Assert.DoesNotContain("P1", state.Collections.Single().Request!.Body!);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/b.http (body)"));
    }

    // ---- headers, parameters, form parts ----

    [Fact]
    public void A_header_added_by_hand_does_not_move_the_secrets_of_the_others()
    {
        Save(Node("two", TwoKeys()));
        Edit("collections/two.http", "Authorization: {{secret}}", "Accept: application/json\nAuthorization: {{secret}}");

        for (int pass = 0; pass < 2; pass++)
        {
            Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
            Assert.Equal("KEY", Header("two", "X-Api-Key"));
            SaveSomethingElse();
        }
    }

    [Fact]
    public void Headers_put_in_another_order_or_switched_off_keep_their_own_secret()
    {
        Save(Node("two", TwoKeys()));
        Edit("collections/two.http", "Authorization: {{secret}}\nX-Api-Key: {{secret}}", "X-Api-Key: {{secret}}\nAuthorization: {{secret}}");
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
        Assert.Equal("KEY", Header("two", "X-Api-Key"));

        Edit("collections/two.http", "\nX-Api-Key: {{secret}}", "");
        Edit("collections/two.http", "GET https", "# @certapi.disabledHeader {\"enabled\":false,\"name\":\"X-Api-Key\",\"value\":\"{{secret}}\"}\nGET https");
        var off = Request("two").Headers.Single(h => h.Name == "X-Api-Key");
        Assert.False(off.Enabled);
        Assert.Equal("KEY", off.Value);
    }

    [Fact]
    public void A_line_taken_out_and_put_back_finds_its_secret_again()
    {
        Save(Node("two", TwoKeys()));
        string before = Read("collections/two.http");
        Edit("collections/two.http", "\nX-Api-Key: {{secret}}", "");
        SaveSomethingElse();
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));

        Write("collections/two.http", before);
        Assert.Equal("KEY", Header("two", "X-Api-Key"));
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
    }

    [Fact]
    public void Secrets_stored_by_place_by_an_earlier_release_are_read_while_they_fit()
    {
        Save(Node("two", TwoKeys()));
        Write(".env.local", new JsonObject
        {
            ["schemaVersion"] = 1,
            ["secrets"] = new JsonObject
            {
                ["req/id-two/header/enabled/0"] = Me.Protect("Bearer AUTH"),
                ["req/id-two/header/enabled/1"] = Me.Protect("KEY")
            }
        }.ToJsonString());
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
        Assert.Equal("KEY", Header("two", "X-Api-Key"));

        Edit("collections/two.http", "Authorization: {{secret}}", "Accept: application/json\nAuthorization: {{secret}}");
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
        Assert.Equal("KEY", Header("two", "X-Api-Key"));

        // One of them is gone, and nothing says which: a wrong header would be worse than none.
        string both = Read("collections/two.http"), stored = Read(".env.local");
        Edit("collections/two.http", "\nAuthorization: {{secret}}", "");
        Assert.Equal("", Header("two", "X-Api-Key"));
        Assert.Contains(Load().SecretWarnings, w => w.Contains("two.http (X-Api-Key)"));
        SaveSomethingElse();
        Assert.Equal(2, Stored().Count(s => s.Key.StartsWith("req/", StringComparison.Ordinal)));

        Write("collections/two.http", both);
        Write(".env.local", stored);
        SaveSomethingElse();
        Assert.Equal(both, Read("collections/two.http"));
        Assert.DoesNotContain(Stored().Keys, k => k.Contains("/enabled/0") && !k.Contains("/named/"));
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
        Assert.Equal("KEY", Header("two", "X-Api-Key"));
    }

    [Fact]
    public void Parameters_and_form_parts_keep_their_secrets_by_name()
    {
        Save(Node("p", new RequestModel
        {
            Method = "POST", BaseUrl = "https://api.example", Path = "/p", IsMultipart = true,
            QueryParams = { new() { Key = "api_key", Value = "QK" }, new() { Key = "token", Value = "QT" } },
            FormParts = { new() { Name = "client_secret", Value = "FS" }, new() { Name = "password", Value = "FP" } }
        }));
        Edit("collections/p.http", "/p?api_key={{secret}}&token={{secret}}", "/p?page=1&token={{secret}}&api_key={{secret}}");
        string text = Read("collections/p.http");
        string[] parts = text.Split('\n').Where(l => l.StartsWith("# @certapi.formPart", StringComparison.Ordinal)).ToArray();
        Write("collections/p.http", text.Replace(parts[0] + "\n" + parts[1], parts[1] + "\n" + parts[0]));

        var request = Request("p");
        Assert.Equal("QK", request.QueryParams.Single(p => p.Key == "api_key").Value);
        Assert.Equal("QT", request.QueryParams.Single(p => p.Key == "token").Value);
        Assert.Equal("FS", request.FormParts.Single(p => p.Name == "client_secret").Value);
        Assert.Equal("FP", request.FormParts.Single(p => p.Name == "password").Value);
    }

    [Fact]
    public void A_variable_named_in_the_file_wins_over_the_stored_token()
    {
        Save(Node("t", new RequestModel { Method = "GET", BaseUrl = "https://api.example", Path = "/t", AuthType = "Bearer", AuthSecret = "OLD" }));
        Edit("collections/t.http", "# @certapi.auth.type Bearer", "# @certapi.auth.type Bearer\n# @certapi.auth.secretRef {{token}}");

        Assert.Equal("{{token}}", Request("t").AuthSecret);
    }

    // ---- what a save keeps, and in which order it writes ----

    [Fact]
    public void Secrets_of_a_request_that_is_on_another_branch_survive_a_save()
    {
        Save(Node("two", TwoKeys()));
        string file = Read("collections/two.http");
        File.Delete(At("collections/two.http"));
        SaveSomethingElse();

        Write("collections/two.http", file);
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
    }

    [Fact]
    public void Secrets_of_a_request_certapi_removes_go_with_it()
    {
        Save(Node("two", TwoKeys()));
        var state = Load();
        state.Collections.Clear();
        FolderWorkspace.Save(state, _root, Me);

        Assert.DoesNotContain(Stored().Keys, k => k.StartsWith("req/", StringComparison.Ordinal));
        Assert.Contains(Stored().Keys, k => k.StartsWith("env/", StringComparison.Ordinal));
    }

    [Fact]
    public void A_file_copied_by_hand_keeps_its_own_secret_and_its_text()
    {
        Save(Node("two", TwoKeys()));
        Write("collections/two-prod.http", "# for production\n" + Read("collections/two.http").Replace("X-Api-Key: {{secret}}", "X-Api-Key: PRODKEY"));
        SaveSomethingElse();
        SaveSomethingElse();

        var all = Load().Collections;
        Assert.Equal(new[] { "KEY", "PRODKEY" }, all.Select(n => n.Request!.Headers.Single(h => h.Name == "X-Api-Key").Value).Order());
        Assert.Equal(2, all.Select(n => n.Id).Distinct().Count());
        Assert.DoesNotContain("PRODKEY", TrackedText());
    }

    [Fact]
    public void An_environment_copied_by_hand_keeps_its_own_captured_token()
    {
        Save();
        Write("environments/prod.env", "# production\n" + Read("environments/dev.env").Replace("# @certapi.name dev", "# @certapi.name prod"));
        var state = Load();
        state.Environments.Single(e => e.Name == "prod").Variables.Single(v => v.Key == "token").Value = "PROD-TOKEN";
        FolderWorkspace.Save(state, _root, Me);

        var after = Load().Environments;
        Assert.Equal("REAL-TOKEN", after.Single(e => e.Name == "dev").Variables.Single(v => v.Key == "token").Value);
        Assert.Equal("PROD-TOKEN", after.Single(e => e.Name == "prod").Variables.Single(v => v.Key == "token").Value);
        Assert.StartsWith("# production\n", Read("environments/prod.env"));
    }

    [Fact]
    public void A_file_that_only_moves_among_its_siblings_keeps_its_comments()
    {
        Save(Node("two", TwoKeys()), Node("last", new RequestModel { Method = "GET", BaseUrl = "https://api.example", Path = "/1" }));
        string before = Read("collections/two.http");
        Write("collections/two.http", "# Ask Sam first\n" + before);
        var state = Load();
        state.Collections.Reverse();
        FolderWorkspace.Save(state, _root, Me);

        string after = Read("collections/two.http");
        Assert.StartsWith("# Ask Sam first\n", after);
        Assert.NotEqual("# Ask Sam first\n" + before, after);
        Assert.Contains("X-Api-Key: {{secret}}", after);
        Assert.Equal(new[] { "last", "two" }, Load().Collections.Select(n => n.Name));
    }

    [Fact]
    public async Task A_save_waits_while_another_program_reads_the_secrets_file()
    {
        Save(Node("two", TwoKeys()));
        Edit("collections/two.http", "X-Api-Key: {{secret}}", "X-Api-Key: TYPED");
        var held = File.OpenRead(At(".env.local"));
        var release = Task.Run(async () => { await Task.Delay(500); held.Dispose(); });

        SaveSomethingElse();
        await release;

        Assert.DoesNotContain("TYPED", TrackedText());
        Assert.Equal("TYPED", Header("two", "X-Api-Key"));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_save_that_cannot_store_the_secrets_leaves_them_in_the_files()
    {
        Save(Node("two", TwoKeys()));
        Edit("collections/two.http", "X-Api-Key: {{secret}}", "X-Api-Key: TYPED");
        File.SetAttributes(At(".env.local"), FileAttributes.ReadOnly);

        Assert.ThrowsAny<Exception>(SaveSomethingElse);

        Assert.Contains("X-Api-Key: TYPED", Read("collections/two.http"));
        Assert.Equal("TYPED", Header("two", "X-Api-Key"));
        Assert.Equal("Bearer AUTH", Header("two", "Authorization"));
    }

    [Fact]
    public void A_clone_without_the_secrets_file_says_which_secrets_it_lacks()
    {
        Save(Node("two", TwoKeys()), Node("login", new RequestModel { Method = "POST", BaseUrl = "https://api.example", Path = "/login", Body = "{\"password\":\"PW\"}" }));
        string before = TrackedText();
        File.Delete(At(".env.local"));

        string warning = Assert.Single(Load().SecretWarnings);
        Assert.Contains("collections/login.http (body)", warning);
        Assert.Contains("collections/two.http (Authorization)", warning);
        Assert.Contains(FolderWorkspace.InspectStatus(_root, Me).Warnings, w => w.Contains("environments/dev.env (token)"));

        SaveSomethingElse();
        Assert.Equal(before.Length, TrackedText().Length - "\n    \"https://other.example/0\"\n  ".Length);
        Assert.Contains("X-Api-Key: {{secret}}", Read("collections/two.http"));
        Assert.Empty(Stored());
    }

    // ---- the address of a schema ----

    /// <summary>What leaves a password out of the file has to know the same places as what puts it back.</summary>
    [Theory]
    [InlineData("""{"name":"old","profile":{"$ref":"https://svc:MINE@x.test/s.json"}}""")]
    [InlineData("""{"name":"old","profile":[{"$ref":"//svc:MINE@x.test/s.json"},{"$ref":"#/a"}]}""")]
    [InlineData("""{"name":"old","profile":{"$ref":"s.json?token=MINE"}}""")]
    [InlineData("""{"name":"old","profile":{"$ref":"https:\/\/svc:MINE@x.test\/s"}}""")]
    [InlineData("""{"name":"old","password":"OTHER","profile":{"$ref":"https://svc:MINE@x.test/s"},}""")]
    public void A_password_in_the_address_of_a_schema_follows_the_file(string body)
    {
        const string file = "collections/r.http";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = body }));
        Assert.DoesNotContain("MINE", TrackedText());
        Assert.Equal(body, Request("r").Body);

        Edit(file, "\"old\"", "\"new\"");
        var state = Load();
        string sent = state.Collections.Single(n => n.Name == "r").Request!.Body!;
        Assert.Contains("new", sent);
        Assert.Contains("MINE", sent);
        Assert.DoesNotContain("REDACTED", sent);
        Assert.Empty(state.SecretWarnings);

        string saved = Read(file);
        Write(file, saved.Replace("svc:REDACTED", "svc:TYPED").Replace("token=REDACTED", "token=TYPED"));
        sent = Request("r").Body!;
        Assert.Contains("TYPED", sent);
        Assert.DoesNotContain("MINE", sent);
        Assert.DoesNotContain("REDACTED", sent);

        Write(file, saved);
        File.Delete(At(".env.local"));
        Assert.Contains("(body)", Assert.Single(Load().SecretWarnings, w => w.Contains("has no value for")));
    }

    /// <summary>In a list the place says nothing: a password belongs to its address.</summary>
    [Fact]
    public void The_passwords_of_a_list_of_schemas_stay_with_their_sites()
    {
        const string file = "collections/r.http";
        const string a = """{"$ref":"https://svc:FIRST@a.test/s.json"}""", b = """{"$ref":"https://svc:SECOND@b.test/s.json"}""";
        const string c = """{"$ref":"https://c.test/1.json?sig=ONE"}""", d = """{"$ref":"https://c.test/2.json?sig=TWO"}""";
        static string List(params string[] items) => "{\"allOf\":[" + string.Join(",", items) + "]}";
        static string Bare(string text) => new[] { "FIRST", "SECOND", "ONE", "TWO" }.Aggregate(text, (t, s) => t.Replace(s, "REDACTED"));
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = List(a, b, c, d) }));
        string head = Read(file);
        Assert.Equal(4, head.Split("REDACTED").Length - 1);
        head = head[..head.LastIndexOf('{', head.IndexOf("\"allOf\"", StringComparison.Ordinal))];

        void Turns(string into, bool warns = false, string? text = null)
        {
            Write(file, head + (text ?? Bare(into)));
            var state = Load();
            Assert.Equal(into, state.Collections.Single(n => n.Name == "r").Request!.Body);
            Assert.Equal(warns, state.SecretWarnings.Any(w => w.Contains("collections/r.http (body)")));
        }

        Turns(List(d, b, c, a));
        Turns(List(b));
        Turns(List(a, c));
        Turns(List(a, """{"$ref":"https://svc:REDACTED@new.test/s.json"}"""), true);
        Turns(List(a, """{"$ref":"https://other:REDACTED@a.test/s.json"}"""), true);
        Turns(List(a, """{"$ref":"https://svc:REDACTED@a.test/2.json"}"""), true);
        Turns(List("""{"$ref":"https://c.test/3.json?sig=REDACTED"}"""), true);
        Turns(List(b, """{"$ref":"https://svc:TYPED@a.test/s.json"}"""), text: Bare(List(b)).Replace("]", """,{"$ref":"https://svc:TYPED@a.test/s.json"}]"""));
    }

    /// <summary>No part of an address says for sure which site it is: a variable stands for something else, and one
    /// address can hold another.</summary>
    [Theory]
    [InlineData("{{prod}}/s.json?sig=MINE", "{{dev}}/s.json?sig=REDACTED")]
    [InlineData("https://svc:MINE@{{prod}}/s.json", "https://svc:REDACTED@{{dev}}/s.json")]
    [InlineData("https://svc:MINE@{{hosts/prod}}/s.json", "https://svc:REDACTED@{{hosts/dev}}/s.json")]
    [InlineData("{{prod}}/s.json?next=https://x.test/old&sig=MINE", "{{prod}}/s.json?next=https://x.test/new&sig=REDACTED")]
    [InlineData("https://svc:MINE@x.test/s.json", "//svc:REDACTED@x.test/s.json")]
    [InlineData("a/s.json?sig=MINE", "b/s.json?sig=REDACTED")]
    [InlineData("https:\\/\\/svc:MINE@x.test\\/\\ud83d", null)]
    public void The_password_of_a_schema_goes_back_to_the_same_address_only(string was, string? other)
    {
        const string file = "collections/r.http";
        static string Body(string name, string place) => $$$"""{"name":"{{{name}}}","a":{"$ref":"{{{place}}}"}}""";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = Body("old", was) }));
        Assert.DoesNotContain("MINE", TrackedText());
        Assert.Equal(Body("old", was), Request("r").Body);

        Edit(file, "\"old\"", "\"new\"");
        var state = Load();
        Assert.Contains(was, state.Collections.Single(n => n.Name == "r").Request!.Body);
        Assert.Empty(state.SecretWarnings);
        if (other is null) return;

        Edit(file, was.Replace("MINE", "REDACTED"), other);
        state = Load();
        Assert.Contains(other, state.Collections.Single(n => n.Name == "r").Request!.Body);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/r.http (body)"));
    }

    /// <summary>A name can hold what stands between two names.</summary>
    [Theory]
    [InlineData("""{"A.items":{"$ref":"s.json?sig=MINE"}}""", """{"A":{"items":{"$ref":"s.json?sig=REDACTED"}}}""")]
    [InlineData("""{"A[]":{"$ref":"s.json?sig=MINE"}}""", """{"A":[{"$ref":"s.json?sig=REDACTED"}]}""")]
    [InlineData("""{"1:A":{"$ref":"s.json?sig=MINE"}}""", """{"A":{"$ref":"s.json?sig=REDACTED"}}""")]
    [InlineData("""{"A.items":{"password":"MINE"}}""", """{"A":{"items":{"password":"REDACTED"}}}""")]
    [InlineData("""{"A":{"b.password":"MINE"}}""", """{"A.b":{"password":"REDACTED"}}""")]
    public void A_password_does_not_move_to_a_field_whose_path_only_reads_the_same(string was, string now)
    {
        const string file = "collections/r.http";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = was }));
        Assert.Equal(was, Request("r").Body);

        string saved = Read(file);
        Assert.Contains("REDACTED", saved);
        Write(file, saved[..(saved.LastIndexOf("\n{", StringComparison.Ordinal) + 1)] + now);
        var state = Load();
        Assert.Equal(now, state.Collections.Single(n => n.Name == "r").Request!.Body);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/r.http (body)"));
    }

    /// <summary>Another part of a multipart body is another place, as another field is.</summary>
    [Theory]
    [InlineData("; name=\"internal\"", "; name=\"public\"")]
    [InlineData("; name=\"a\"; filename=\"a.json\"", "; name=\"b\"; filename=\"b.json\"")]
    [InlineData("; filename=\"a.json\"", "; filename=\"b.json\"")]
    public void The_password_of_a_schema_stays_in_its_part(string first, string second)
    {
        const string file = "collections/r.http";
        static string Part(string of, string name, string token) =>
            $$"""
            --B
            Content-Disposition: form-data{{of}}
            Content-Type: application/json

            {"name":"{{name}}","$ref":"s.json?sig={{token}}"}

            """.Replace("\r\n", "\n");
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "multipart/form-data; boundary=B", Body = Part(first, "old", "MINE") + "--B--\n" }));
        Assert.DoesNotContain("MINE", TrackedText());

        Edit(file, "\"old\"", "\"new\"");
        Assert.Contains("sig=MINE", Request("r").Body);
        Assert.Empty(Load().SecretWarnings);

        Edit(file, "--B--", Part(second, "other", "REDACTED") + "--B--");
        var state = Load();
        string sent = string.Concat(state.Collections.Single(n => n.Name == "r").Request!.Body!.Where(c => !char.IsWhiteSpace(c)));
        Assert.Contains("""{"name":"new","$ref":"s.json?sig=MINE"}""", sent);
        Assert.Contains("""{"name":"other","$ref":"s.json?sig=REDACTED"}""", sent);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/r.http (body)"));
    }

    /// <summary>A part goes by all its headers but the type: its place says nothing, and one more of the same is new.</summary>
    [Theory]
    [InlineData("a:MINE b:OTHER", "b:REDACTED a:REDACTED", "b:OTHER a:MINE")]
    [InlineData("a:MINE", "b:REDACTED", "b:REDACTED")]
    [InlineData("a:MINE", "b:REDACTED a:REDACTED", "b:REDACTED a:MINE")]
    [InlineData("a:MINE", "a:REDACTED a:REDACTED", "a:REDACTED a:REDACTED")]
    [InlineData("a:MINE a:MINE", "a:REDACTED", "a:MINE")]
    [InlineData("a:MINE a:OTHER", "a:REDACTED", "a:REDACTED")]
    public void The_password_of_a_schema_moves_with_its_part(string was, string now, string sent)
    {
        const string file = "collections/r.http";
        foreach (string header in new[] { "Content-Disposition: form-data; filename=\"{0}.json\"", "Content-Disposition: form-data; name=\"{0}\"", "Content-ID: <{0}>" })
        {
            string Body(string parts) => string.Concat(parts.Split(' ').Select(p => p.Split(':')).Select(p =>
                "--B\n" + string.Format(header, p[0]) + "\nContent-Type: application/json\n\n{\"$ref\":\"s.json?sig=" + p[1] + "\"}\n")) + "--B--\n";
            Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "multipart/form-data; boundary=B", Body = Body(was) }));
            string saved = Read(file);
            Write(file, saved[..saved.IndexOf("--B\n", StringComparison.Ordinal)] + Body(now));
            var state = Load();
            Assert.Equal(Body(sent), state.Collections.Single(n => n.Name == "r").Request!.Body!.TrimEnd() + "\n");
            Assert.Equal(sent.Contains("REDACTED"), state.SecretWarnings.Any(w => w.Contains("collections/r.http (body)")));
        }
    }

    /// <summary>A schema in a field that is a credential itself is hidden with its whole address, and keeps its place all the same.</summary>
    [Theory]
    [InlineData("a:MINE", "b:REDACTED", "b:REDACTED")]
    [InlineData("a:MINE", "a:REDACTED a:REDACTED", "a:REDACTED a:REDACTED")]
    [InlineData("a:MINE b:OTHER", "b:REDACTED a:REDACTED", "b:OTHER a:MINE")]
    public void The_address_in_a_credential_moves_with_its_part(string was, string now, string sent)
    {
        const string file = "collections/r.http";
        static string Body(string parts) => string.Concat(parts.Split(' ').Select(p => p.Split(':')).Select(p =>
            $"--B\nContent-Disposition: form-data; filename=\"{p[0]}.json\"\nContent-Type: application/json\n\n"
            + "{\"properties\":{\"password\":{\"$ref\":\"" + (p[1] == "REDACTED" ? p[1] : "s.json?sig=" + p[1]) + "\"}}}\n")) + "--B--\n";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "multipart/form-data; boundary=B", Body = Body(was) }));
        Assert.DoesNotContain("MINE", TrackedText());
        string saved = Read(file);
        Write(file, saved[..saved.IndexOf("--B\n", StringComparison.Ordinal)] + Body(now));
        var state = Load();
        Assert.Equal(Body(sent), state.Collections.Single(n => n.Name == "r").Request!.Body!.TrimEnd() + "\n");
        Assert.Equal(sent.Contains("REDACTED"), state.SecretWarnings.Any(w => w.Contains("collections/r.http (body)")));
    }

    [Theory]
    [InlineData("""[{"password":{"$ref":"s.json?sig=MINE"}}]""", """[{"password":{"$ref":"REDACTED"}},{"password":{"$ref":"REDACTED"}}]""")]
    [InlineData("""{"a":{"password":{"$ref":"s.json?sig=MINE"}}}""", """{"b":{"password":{"$ref":"REDACTED"}}}""")]
    [InlineData("""{"a":{"password":{"$ref":"s.json?sig=MINE"}}}""", """{"a":{"password":{"$ref":"REDACTED"},"token":{"$ref":"REDACTED"}}}""", 1)]
    public void The_address_in_a_credential_does_not_go_to_a_new_place(string was, string now, int back = 0)
    {
        const string file = "collections/r.http";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = was }));
        Assert.DoesNotContain("MINE", TrackedText());
        Assert.Equal(was, Request("r").Body);
        string saved = Read(file);
        Write(file, saved[..(saved.LastIndexOf("\n" + was[0], StringComparison.Ordinal) + 1)] + now);
        var state = Load();
        string sent = state.Collections.Single(n => n.Name == "r").Request!.Body!;
        Assert.Equal(back, sent.Split("MINE").Length - 1);
        Assert.Contains("REDACTED", sent);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/r.http (body)"));
    }

    /// <summary>Two fields of a form with two names: what one of them holds is not for the other.</summary>
    [Fact]
    public void A_password_does_not_move_to_another_field_of_a_form()
    {
        const string file = "collections/r.http";
        static string Body(string field, string value) =>
            $"--B\nContent-Disposition: form-data; name=\"{field}\"\n\n{value}\n--B--\n";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "multipart/form-data; boundary=B", Body = Body("password", "MINE") }));
        Assert.DoesNotContain("MINE", TrackedText());
        Edit(file, "name=\"password\"", "name=\"token\"");
        var state = Load();
        Assert.Contains("REDACTED", state.Collections.Single(n => n.Name == "r").Request!.Body);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/r.http (body)"));
    }

    [Theory]
    [InlineData("application/json", """[{"name":"old","a\u0000":{"password":"FIRST"}},{"a\u0000":{"password":"SECOND"}}]""")]
    [InlineData("application/x-www-form-urlencoded", "name=\"old\"&%00password=FIRST&%00password=SECOND")]
    public void Two_fields_of_one_name_keep_their_order_whatever_the_name_holds(string type, string body)
    {
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = type, Body = body }));
        Edit("collections/r.http", "\"old\"", "\"new\"");
        string sent = Request("r").Body!;
        Assert.True(sent.IndexOf("FIRST", StringComparison.Ordinal) is >= 0 and int first && first < sent.IndexOf("SECOND", StringComparison.Ordinal), sent);
    }

    [Fact]
    public void Two_passwords_for_one_address_of_a_schema_are_not_guessed_after_an_edit()
    {
        const string file = "collections/r.http";
        const string body = """{"name":"old","allOf":[{"$ref":"https://svc:FIRST@a.test/s"},{"$ref":"https://svc:SECOND@a.test/s"}]}""";
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = body }));
        Assert.Equal(body, Request("r").Body);

        Edit(file, "\"old\"", "\"new\"");
        var state = Load();
        string sent = state.Collections.Single(n => n.Name == "r").Request!.Body!;
        Assert.Contains("new", sent);
        Assert.Equal(2, sent.Split("https://svc:REDACTED@a.test/s").Length - 1);
        Assert.Contains(state.SecretWarnings, w => w.Contains("collections/r.http (body)"));
    }

    [Fact]
    public void A_variable_in_the_address_of_a_schema_stays_in_the_file()
    {
        Save(Node("r", new() { Method = "POST", BaseUrl = "https://api.example", ContentType = "application/json", Body = """{"a":{"$ref":"https://svc:{{pw}}@x.test/s"}}""" }));
        Assert.Contains("https://svc:{{pw}}@x.test/s", TrackedText());
    }
}
