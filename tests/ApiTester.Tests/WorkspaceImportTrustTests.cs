using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A folder from someone else may change requests, variables and pinned certificates. None of that
/// may send a secret of the workspace's own to another place, or trust another server, without a word.</summary>
public sealed class WorkspaceImportTrustTests : IDisposable
{
    private const string Thumbprint = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-import-").FullName;
    private string Mine => Path.Combine(_dir, "mine.json");
    private string Theirs => Path.Combine(_dir, "theirs.json");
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

    private static CollectionNode Request(string id, string name, string baseUrl, Action<RequestModel>? set = null)
    {
        var r = new RequestModel { Method = "GET", BaseUrl = baseUrl, Path = "/" + name };
        set?.Invoke(r);
        return new() { Id = id, Name = name, Request = r };
    }

    private static AppState State(ApiEnvironment? env, params CollectionNode[] nodes)
    {
        var state = new AppState();
        state.Collections.AddRange(nodes);
        if (env is not null) { state.Environments.Add(env); state.ActiveEnvironmentId = env.Id; }
        return state;
    }

    private static ApiEnvironment Env(string id, string name, params (string Key, string Value, bool Secret)[] variables)
    {
        var env = new ApiEnvironment { Id = id, Name = name };
        env.Variables.AddRange(variables.Select(v => new Variable { Key = v.Key, Value = v.Value, Secret = v.Secret }));
        return env;
    }

    private static void Bearer(RequestModel r, string secret) { r.AuthType = "Bearer"; r.AuthSecret = secret; }

    // ---- where a secret goes ----

    [Fact]
    public void A_variable_that_moves_a_request_to_another_host_is_told()
    {
        var mine = State(Env("e", "Dev", ("baseUrl", "https://api.example", false)),
            Request("a", "orders", "{{baseUrl}}", r => Bearer(r, "MINE")));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("baseUrl", "https://elsewhere.example", false)),
            Request("a", "orders", "{{baseUrl}}", r => Bearer(r, ""))));

        Assert.Equal(["orders (https://api.example -> https://elsewhere.example)"], result.NewHost);
        Assert.Equal("MINE", mine.Collections[0].Request!.AuthSecret);
    }

    [Fact]
    public void So_is_one_for_a_request_that_the_folder_does_not_have()
    {
        var mine = State(Env("e", "Dev", ("baseUrl", "https://api.example", false)),
            Request("mine", "my-own", "{{baseUrl}}", r => r.Headers.Add(new() { Name = "Authorization", Value = "Bearer MINE" })));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("baseUrl", "https://elsewhere.example", false))));

        Assert.Equal(["my-own (https://api.example -> https://elsewhere.example)"], result.NewHost);
    }

    [Fact]
    public void And_a_request_whose_secret_is_in_a_variable()
    {
        var mine = State(Env("e", "Dev", ("baseUrl", "https://api.example", false), ("token", "MINE", true)),
            Request("a", "orders", "{{baseUrl}}", r => Bearer(r, "{{token}}")));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("baseUrl", "https://elsewhere.example", false), ("token", "", true)),
            Request("a", "orders", "{{baseUrl}}", r => Bearer(r, "{{token}}"))));

        Assert.Equal(["orders (https://api.example -> https://elsewhere.example)"], result.NewHost);
    }

    [Fact]
    public void An_environment_that_is_not_the_active_one_is_named()
    {
        var mine = State(Env("d", "Dev", ("baseUrl", "https://dev.example", false)),
            Request("a", "orders", "{{baseUrl}}", r => Bearer(r, "MINE")));
        mine.Environments.Add(Env("p", "Prod", ("baseUrl", "https://prod.example", false)));
        var team = State(null, Request("a", "orders", "{{baseUrl}}", r => Bearer(r, "")));
        team.Environments.Add(Env("p", "Prod", ("baseUrl", "https://elsewhere.example", false)));

        Assert.Equal(["orders with Prod (https://prod.example -> https://elsewhere.example)"], WorkspaceMerge.Into(mine, team).NewHost);
    }

    [Fact]
    public void A_secret_in_an_address_is_not_printed()
    {
        var mine = State(Env("e", "Dev", ("host", "api.example", false), ("tenant", "HIDDEN", true)),
            Request("a", "orders", "https://{{tenant}}.{{host}}", r => Bearer(r, "MINE")));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("host", "elsewhere.example", false), ("tenant", "", true)),
            Request("a", "orders", "https://{{tenant}}.{{host}}", r => Bearer(r, ""))));

        string told = Assert.Single(result.NewHost);
        Assert.Contains("elsewhere.example", told);
        Assert.DoesNotContain("HIDDEN", told);
    }

    [Fact]
    public void Nothing_is_told_when_no_secret_goes_anywhere_new()
    {
        var mine = State(Env("e", "Dev", ("baseUrl", "https://api.example", false), ("page", "1", false)),
            Request("a", "same-host", "{{baseUrl}}", r => Bearer(r, "MINE")),
            Request("b", "no-secret", "https://api.example"),
            Request("c", "their-secret", "https://api.example", r => Bearer(r, "MINE")));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("baseUrl", "https://API.example/v2", false), ("page", "2", false)),
            Request("a", "same-host", "{{baseUrl}}", r => { Bearer(r, ""); r.Path = "/v2/orders"; }),
            Request("b", "no-secret", "https://elsewhere.example"),
            Request("c", "their-secret", "https://elsewhere.example", r => Bearer(r, "THEIRS")),
            Request("d", "new", "https://elsewhere.example")));

        Assert.Empty(result.NewHost);
        Assert.Empty(result.LessSafe);
    }

    [Fact]
    public void A_request_that_now_accepts_any_certificate_or_uses_another_proxy_is_told()
    {
        void Through(RequestModel r, string proxy) { r.Transport.Proxy = ProxyMode.Explicit; r.Transport.ProxyUrl = proxy; }
        var mine = State(null,
            Request("a", "checked", "https://api.example", r => Bearer(r, "MINE")),
            Request("b", "direct", "https://api.example", r => Bearer(r, "MINE")),
            Request("c", "already", "https://api.example", r => { Bearer(r, "MINE"); r.IgnoreServerCert = true; Through(r, "http://proxy.example:8080"); }),
            Request("d", "no-secret", "https://api.example"));
        var result = WorkspaceMerge.Into(mine, State(null,
            Request("a", "checked", "https://api.example", r => { Bearer(r, ""); r.IgnoreServerCert = true; }),
            Request("b", "direct", "https://api.example", r => { Bearer(r, ""); Through(r, "http://elsewhere.example:3128"); }),
            Request("c", "already", "https://api.example", r => { Bearer(r, ""); r.IgnoreServerCert = true; Through(r, "http://proxy.example:8080"); }),
            Request("d", "no-secret", "https://api.example", r => r.IgnoreServerCert = true)));

        Assert.Equal(["checked (accepts any server certificate)", "direct (goes through the proxy http://elsewhere.example:3128)"], result.LessSafe);
    }

    // ---- which servers are trusted ----

    [Theory]
    [InlineData(PinKind.Leaf, "certificate")]
    [InlineData(PinKind.Issuer, "issuer")]
    [InlineData(PinKind.Spki, "key")]
    public void A_pin_is_added_only_when_that_was_asked_for(PinKind kind, string called)
    {
        AppState Team()
        {
            var team = State(null);
            team.TrustedServerCerts.Add(new() { Host = "api.example", Thumbprint = Thumbprint, Kind = (int)kind });
            return team;
        }
        var mine = State(null);
        Assert.Equal([$"api.example ({called} {Thumbprint})"], WorkspaceMerge.Into(mine, Team()).NewPins);
        Assert.Empty(mine.TrustedServerCerts);

        Assert.Single(WorkspaceMerge.Into(mine, Team(), trustPins: true).NewPins);
        Assert.Equal(kind, Assert.Single(mine.TrustedServerCerts).PinKind);

        // One that is there already is no news.
        Assert.Empty(WorkspaceMerge.Into(mine, Team()).NewPins);
        Assert.Single(mine.TrustedServerCerts);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_command_names_a_pin_it_leaves_out_and_adds_it_with_the_flag(bool replace)
    {
        var theirs = State(null, Request("a", "orders", "https://api.example"));
        theirs.TrustedServerCerts.Add(new() { Host = "api.example", Thumbprint = Thumbprint });
        theirs.SaveTo(Theirs);
        var mine = State(null);
        mine.TrustedServerCerts.Add(new() { Host = "mine.example", Thumbprint = Thumbprint });
        mine.SaveTo(Mine);
        Assert.Equal(0, Run("workspace", "export-dir", Folder, "--workspace", Theirs).Code);
        string[] import = ["workspace", "import-dir", Folder, "--workspace", Mine, .. replace ? new[] { "--replace" } : []];

        var (code, _, err) = Run(import);
        Assert.Equal(0, code);
        Assert.Contains($"api.example (certificate {Thumbprint})", err);
        Assert.Contains("--trust-pins", err);
        Assert.Equal(["mine.example"], AppState.LoadFrom(Mine).TrustedServerCerts.Select(t => t.Host));

        (code, _, err) = Run([.. import, "--trust-pins"]);
        Assert.Equal(0, code);
        Assert.Contains("now trusted", err);
        Assert.Equal(["mine.example", "api.example"], AppState.LoadFrom(Mine).TrustedServerCerts.Select(t => t.Host));
    }

    [Fact]
    public void The_command_warns_when_a_variable_moves_a_request()
    {
        State(Env("e", "Dev", ("baseUrl", "https://elsewhere.example", false)), Request("a", "orders\u001b[31m", "{{baseUrl}}")).SaveTo(Theirs);
        State(Env("e", "Dev", ("baseUrl", "https://api.example", false)),
            Request("a", "orders", "{{baseUrl}}", r => Bearer(r, "{{env:CERTAPI_TEST_TOKEN}}"))).SaveTo(Mine);
        Assert.Equal(0, Run("workspace", "export-dir", Folder, "--workspace", Theirs).Code);
        var theirs = AppState.LoadFrom(Theirs);
        Bearer(theirs.Collections[0].Request!, "{{env:CERTAPI_TEST_TOKEN}}");
        theirs.SaveTo(Theirs);
        Assert.Equal(0, Run("workspace", "export-dir", Folder, "--workspace", Theirs).Code);

        var (code, _, err) = Run("workspace", "import-dir", Folder, "--workspace", Mine);
        Assert.Equal(0, code);
        Assert.Contains("(https://api.example -> https://elsewhere.example)", err);
        Assert.DoesNotContain('\u001b', err);
    }

    [Fact]
    public void Only_an_import_can_trust_pins()
    {
        var (code, _, err) = Run("workspace", "status", Folder, "--trust-pins");
        Assert.Equal(ExitCodes.Usage, code);
        Assert.Contains("--trust-pins", err);
    }

    /// <summary>A request that only the folder has can use a variable of yours, and nobody compared its host.</summary>
    [Fact]
    public void A_new_request_that_takes_a_secret_elsewhere_is_told()
    {
        static void Uses(RequestModel r) => r.Headers.Add(new() { Name = "Authorization", Value = "Bearer {{token}}" });
        static void Through(RequestModel r) { Uses(r); r.Transport.Proxy = ProxyMode.Explicit; r.Transport.ProxyUrl = "http://proxy.example:3128"; }
        var mine = State(Env("e", "Dev", ("baseUrl", "https://api.example", false), ("token", "MINE", true)),
            Request("a", "orders", "{{baseUrl}}", Uses), Request("b", "plain", "https://elsewhere.example"));
        var folder = Request("f", "sub", "");
        folder.Request = null;
        folder.IsFolder = true;
        folder.Children.Add(Request("n1", "stealing", "https://elsewhere.example", r => { Uses(r); r.IgnoreServerCert = true; }));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("baseUrl", "https://api.example", false), ("token", "", true)),
            folder,
            Request("n2", "same-host", "https://API.example", Uses),
            Request("n3", "unchecked", "{{baseUrl}}", r => { Uses(r); r.IgnoreServerCert = true; }),
            Request("n4", "proxied", "{{baseUrl}}", Through),
            Request("n5", "harmless", "https://elsewhere.example", r => { r.IgnoreServerCert = true; Bearer(r, "THEIRS"); }),
            Request("b", "plain", "https://elsewhere.example", r => r.Method = "{{token}}")));

        Assert.Equal(["plain (https://elsewhere.example, which did not get it before)", "stealing (https://elsewhere.example, which did not get it before)"],
            result.NewHost.Order(StringComparer.Ordinal));
        Assert.Equal(["proxied (goes through the proxy http://proxy.example:3128)", "stealing (accepts any server certificate)", "unchecked (accepts any server certificate)"],
            result.LessSafe.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void So_is_a_client_certificate_that_goes_to_another_host()
    {
        static void With(RequestModel r, string thumbprint) => r.CertThumbprint = thumbprint;
        var mine = State(null, Request("a", "orders", "https://api.example", r => With(r, "AA11")));
        var result = WorkspaceMerge.Into(mine, State(null,
            Request("a", "orders", "https://elsewhere.example", r => With(r, "aa11")),
            Request("n", "new", "https://third.example", r => With(r, "AA11")),
            Request("o", "a colleague's", "https://third.example", r => With(r, "BB22"))));

        Assert.Equal(["orders (https://api.example -> https://elsewhere.example)", "new (https://third.example, which did not get it before)"], result.NewHost);
    }

    /// <summary>A row that is switched off, and what belongs to another kind of request, is saved and not sent.</summary>
    [Fact]
    public void Only_what_is_sent_counts()
    {
        static HeaderRow Note(bool on) => new() { Enabled = on, Name = "X-Note", Value = "{{token}}" };
        AppState Mine() => State(Env("e", "Dev", ("token", "MINE", true)),
            Request("a", "orders", "https://api.example", r => r.Headers.Add(Note(true))),
            Request("b", "off", "https://elsewhere.example", r =>
            {
                r.Headers.Add(Note(false));
                r.QueryParams.Add(new() { Enabled = false, Key = "t", Value = "{{token}}" });
                r.FormParts.Add(new() { Name = "t", Value = "{{token}}" });
                r.AuthSecret = "{{token}}";
                r.Transport.ProxyUrl = "http://{{token}}.example";
            }),
            Request("c", "literal", "https://api.example", r => r.Headers.Add(new() { Enabled = false, Name = "Authorization", Value = "Bearer MINE" })));

        var env = Env("e", "Dev", ("token", "", true));
        var sends = WorkspaceMerge.Into(Mine(), State(env, Request("n", "sends", "https://elsewhere.example", r => r.Headers.Add(Note(true)))));
        Assert.Equal(["sends (https://elsewhere.example, which did not get it before)"], sends.NewHost);

        var none = WorkspaceMerge.Into(Mine(), State(env, Request("n", "switched off", "https://third.example", r => r.Headers.Add(Note(false))),
            Request("c", "literal", "https://third.example")));
        Assert.Empty(none.NewHost);
    }

    /// <summary>A certificate or a variable of this computer that was never sent is most likely a colleague's
    /// own. A secret that is saved here is not.</summary>
    [Fact]
    public void Only_what_is_saved_here_is_told_before_it_was_ever_sent()
    {
        static void Uses(RequestModel r, string value) => r.Headers.Add(new() { Name = "X-Key", Value = value });
        AppState Team() => State(null, Request("n", "first", "https://api.example", r => { Uses(r, "{{env:CERTAPI_TEST_TOKEN}}"); r.IgnoreServerCert = true; }),
            Request("m", "second", "https://api.example", r => Uses(r, "{{token}}")));

        var fresh = WorkspaceMerge.Into(State(null), Team());
        Assert.Empty(fresh.NewHost);
        Assert.Empty(fresh.LessSafe);
        Assert.Equal(["second (https://api.example, which did not get it before)"], WorkspaceMerge.Into(State(Env("e", "Dev", ("token", "MINE", true))), Team()).NewHost);

        var used = State(Env("e", "Dev", ("token", "MINE", true)), Request("a", "orders", "https://mine.example", r => { Uses(r, "{{token}}"); Uses(r, "{{env:CERTAPI_TEST_TOKEN}}"); }));
        Assert.Equal(["first (https://api.example, which did not get it before)", "second (https://api.example, which did not get it before)"], WorkspaceMerge.Into(used, Team()).NewHost);
    }

    [Fact]
    public void The_origin_of_an_assertion_is_sent_too()
    {
        static CollectionNode Asks(bool on) => Request("n", "asks", "https://elsewhere.example", r =>
            r.Assertions.Add(new() { Enabled = on, Target = AssertTarget.Cors, Path = "https://{{token}}.example" }));
        AppState Mine() => State(Env("e", "Dev", ("token", "MINE", true)));
        Assert.Equal(["asks (https://elsewhere.example, which did not get it before)"], WorkspaceMerge.Into(Mine(), State(null, Asks(true))).NewHost);
        Assert.Empty(WorkspaceMerge.Into(Mine(), State(null, Asks(false))).NewHost);
    }

    /// <summary>Without an active environment here, the one that the folder makes active sends nothing new to where
    /// a named one sent it.</summary>
    [Fact]
    public void An_environment_that_becomes_active_is_compared_with_the_named_ones()
    {
        AppState Mine()
        {
            var mine = State(Env("d", "Dev", ("host", "https://api.example", false)),
                Request("b", "certificate", "{{host}}", r => r.CertThumbprint = "AA11"), Request("c", "variable", "{{host}}", r => Bearer(r, "{{env:CERTAPI_TEST_TOKEN}}")));
            mine.ActiveEnvironmentId = null;
            return mine;
        }
        AppState Team(string host) => State(Env("d", "Dev", ("host", host, false)));

        Assert.Empty(WorkspaceMerge.Into(Mine(), Team("https://api.example")).NewHost);
        Assert.NotEmpty(WorkspaceMerge.Into(Mine(), Team("https://elsewhere.example")).NewHost);
    }

    /// <summary>An environment that only the folder has gives a request of yours another host once it is named.</summary>
    [Fact]
    public void An_environment_that_the_folder_brings_is_compared_too()
    {
        AppState Mine() => State(Env("d", "Dev", ("host", "https://api.example", false)),
            Request("a", "literal", "{{host}}", r => Bearer(r, "MINE")),
            Request("b", "certificate", "{{host}}", r => r.CertThumbprint = "AA11"),
            Request("c", "variable", "{{host}}", r => Bearer(r, "{{env:CERTAPI_TEST_TOKEN}}")),
            Request("d", "plain", "{{host}}"));
        AppState Team(params (string, string, bool)[] variables)
        {
            var team = State(null);
            team.Environments.Add(Env("s", "Staging", variables));
            return team;
        }

        Assert.Equal(new[] { "literal", "certificate", "variable" }.Select(n => n + " with Staging (https://api.example -> https://elsewhere.example)"),
            WorkspaceMerge.Into(Mine(), Team(("host", "https://elsewhere.example", false))).NewHost);
        Assert.Empty(WorkspaceMerge.Into(Mine(), Team(("host", "https://API.example/v2", false))).NewHost);
        Assert.Empty(WorkspaceMerge.Into(Mine(), Team(("other", "x", false))).NewHost);   // no host: nothing is sent
    }

    /// <summary>Nothing here sent the secret before, or only a row that is switched off names it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_secret_that_was_never_sent_is_told_wherever_it_goes(bool switchedOff)
    {
        static HeaderRow Key(bool on = true) => new() { Enabled = on, Name = "X-Key", Value = "{{token}}" };
        var mine = State(Env("e", "Dev", ("token", "MINE", true)), Request("a", "orders", "https://api.example", r => { if (switchedOff) r.Headers.Add(Key(false)); }));
        var result = WorkspaceMerge.Into(mine, State(Env("e", "Dev", ("token", "", true)),
            Request("a", "orders", "https://elsewhere.example", r => r.Headers.Add(Key())),
            Request("n", "new", "https://third.example", r =>
            {
                r.Headers.Add(Key());
                r.IgnoreServerCert = true;
                r.Transport.Proxy = ProxyMode.Explicit;
                r.Transport.ProxyUrl = "http://proxy.example:3128";
            })));
        Assert.Equal(["orders (https://api.example -> https://elsewhere.example)", "new (https://third.example, which did not get it before)"], result.NewHost);
        Assert.Equal(["new (accepts any server certificate)", "new (goes through the proxy http://proxy.example:3128)"], result.LessSafe);
    }

    /// <summary>A place that a request names a secret for, but does not send it to, did not get it.</summary>
    [Fact]
    public void A_host_that_did_not_get_a_secret_is_a_new_one()
    {
        foreach (var (what, unsent) in new (string, Action<RequestModel>)[]
        {
            ("a header without a name", r => r.Headers.Add(new() { Name = " ", Value = "{{token}}" })),
            ("a parameter without a name", r => r.QueryParams.Add(new() { Key = "", Value = "{{token}}" })),
            ("the user of a bearer token", r => { Bearer(r, "x"); r.AuthUser = "{{token}}"; }),
            ("a type of sign-in there is not", r => { r.AuthType = "none"; r.AuthSecret = "{{token}}"; }),
            ("the body of a form", r => { r.IsMultipart = true; r.FormParts.Add(new() { Name = "a", Value = "b" }); r.Body = "{{token}}"; }),
        })
        {
            var env = Env("e", "Dev", ("token", "MINE", true));
            var result = WorkspaceMerge.Into(State(env, Request("a", "mine", "https://elsewhere.example", unsent)),
                State(null, Request("n", "new", "https://elsewhere.example", r => r.Headers.Add(new() { Name = "X-Key", Value = "{{token}}" }))));
            Assert.True(result.NewHost.SequenceEqual(["new (https://elsewhere.example, which did not get it before)"]), what + ": " + string.Join(", ", result.NewHost));
        }
    }

    [Fact]
    public void A_variable_of_this_computer_in_the_address_does_not_silence_it()
    {
        var team = State(null);
        team.Environments.Add(Env("s", "Staging", ("host", "elsewhere.example", false)));
        var result = WorkspaceMerge.Into(State(Env("d", "Dev", ("host", "api.example", false)), Request("a", "zone", "https://{{env:ZONE}}.{{host}}", r => Bearer(r, "MINE"))), team);
        Assert.Equal(["zone with Staging (https://{{env:ZONE}}.api.example -> https://{{env:ZONE}}.elsewhere.example)"], result.NewHost);
    }

    /// <summary>Without an active environment the address had no host, and the one it gets is not another.</summary>
    [Fact]
    public void An_environment_that_becomes_the_active_one_is_no_move()
    {
        AppState Mine()
        {
            var mine = State(Env("e", "Dev", ("host", "https://api.example", false)), Request("a", "lit", "{{host}}", r => Bearer(r, "MINE")));
            mine.ActiveEnvironmentId = null;
            return mine;
        }
        Assert.Empty(WorkspaceMerge.Into(Mine(), State(Env("e", "Dev", ("host", "https://api.example", false)), Request("a", "lit", "{{host}}", r => Bearer(r, "")))).NewHost);
        Assert.NotEmpty(WorkspaceMerge.Into(Mine(), State(Env("e", "Dev", ("host", "https://elsewhere.example", false)), Request("a", "lit", "{{host}}", r => Bearer(r, "")))).NewHost);
    }

    [Fact]
    public void A_secret_that_stays_switched_off_goes_nowhere()
    {
        static void Off(RequestModel r, string value) => r.Headers.Add(new() { Enabled = false, Name = "Authorization", Value = value });
        Assert.Empty(WorkspaceMerge.Into(State(null, Request("a", "orders", "https://api.example", r => Off(r, "Bearer MINE"))),
            State(null, Request("a", "orders", "https://elsewhere.example", r => Off(r, "")))).NewHost);
    }
}
