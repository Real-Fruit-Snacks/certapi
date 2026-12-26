using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Cli.Tui;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A saved request may have a variable as its method, as in every other field. It is filled in
/// everywhere, what is no method then is refused in words, and safe mode and <c>--read-only</c> judge what
/// goes out.</summary>
public sealed class SavedMethodVariableTests : IAsyncLifetime
{
    private readonly CliFolder _dir = new();
    private readonly RawHttpServer _site = new(_ => RawHttpServer.Response(200, "OK", """{"ok":true}""", "Content-Type: application/json"));

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await _site.DisposeAsync();
        _dir.Dispose();
    }

    private IEnumerable<string> Methods => _site.Requests.Select(r => r.RequestLine.Split(' ')[0]);

    private void Save(string method, params HeaderRow[] headers)
    {
        var get = new CollectionNode
        {
            Name = "One",
            KnownGood = new ResponseSnapshot(200, [], "{\"ok\":true}"u8.ToArray(), "application/json"),
            Request = new RequestModel { Method = method, BaseUrl = _site.BaseUrl + "/a", Headers = [.. headers] }
        };
        new AppState
        {
            Collections = [new CollectionNode { Name = "api", IsFolder = true, Children = [get] }],
            Environments = [Env("Read", "GET"), Env("Write", "DELETE"), Env("Bad", "SYNTH SECRET"), Env("Word", "SYNTHSECRET1"), Env("None", null)],
            Chains = [new RequestChain { Name = "flow", Steps = [new() { RequestId = get.Id }] }]
        }.SaveTo(_dir.Workspace);

        static ApiEnvironment Env(string name, string? value) => new()
        {
            Name = name,
            Variables = value is null ? [] : [new Variable { Key = "verb", Value = value }, new Variable { Key = "override", Value = "X-HTTP-Method-Override" }]
        };
    }

    [Fact]
    public void Run_sends_and_reports_the_filled_in_method()
    {
        Save("{{verb}}");
        var (code, text, err) = _dir.Run("run", "api/One", "--env", "Write", "--workspace", _dir.Workspace, "--json");
        Assert.True(code == 0, err + text);
        Assert.Equal(["DELETE"], Methods);
        using var json = JsonDocument.Parse(text);
        Assert.Equal("DELETE", json.RootElement.GetProperty("results")[0].GetProperty("method").GetString());
    }

    [Theory]
    [InlineData("{{verb}}", "Bad", "'{{verb}}' is not an HTTP method")]
    [InlineData("{{verb}}", "Word", "'{{verb}}' is not an HTTP method certapi knows")]   // which a server could be asked for
    [InlineData("{{verb}}", "None", "'{{verb}}' is not an HTTP method")]
    [InlineData("GE T", "Read", "'GE T' is not an HTTP method")]
    public void What_is_no_method_is_refused_in_words(string method, string env, string message)
    {
        Save(method);
        foreach (string[] command in new string[][] { ["run", "api/One"], ["run", "--chain", "flow"], ["bench", "api/One", "-n", "1"] })
        {
            var (code, text, err) = _dir.Run([.. command, "--env", env, "--workspace", _dir.Workspace]);
            Assert.NotEqual(0, code);
            Assert.Contains(message, text + err);
            Assert.DoesNotContain("SYNTH", text + err);
        }
        foreach (bool safe in new[] { false, true })
        {
            var called = Call("run_saved", $$"""{"path":"api/One","env":"{{env}}"}""", safe, readOnly: !safe);
            Assert.DoesNotContain("SYNTH", called.Json);
        }
        var drift = _dir.Run("diff-env", "--left", env, "--right", env, "--workspace", _dir.Workspace);
        Assert.Equal(1, drift.Code);
        Assert.Contains(message, drift.Out + drift.Err);
        Assert.Empty(_site.Requests);
    }

    /// <summary>The methods in the registry of IANA, but for PRI, which nobody may send.</summary>
    [Fact]
    public void Every_registered_method_is_known()
    {
        const string registered = "ACL BASELINE-CONTROL BIND CHECKIN CHECKOUT CONNECT COPY DELETE GET HEAD LABEL LINK LOCK MERGE MKACTIVITY MKCALENDAR MKCOL MKREDIRECTREF " +
            "MKWORKSPACE MOVE OPTIONS ORDERPATCH PATCH POST PROPFIND PROPPATCH PUT QUERY REBIND REPORT SEARCH TRACE UNBIND UNCHECKOUT UNLINK UNLOCK UPDATE UPDATEREDIRECTREF VERSION-CONTROL";
        Assert.Empty(registered.Split(' ').Where(m => !SafeModePolicy.IsKnownMethod(m)));
    }

    [Fact]
    public void Bench_and_export_fill_it_in_too()
    {
        Save("{{verb}}");
        var bench = _dir.Run("bench", "api/One", "-n", "1", "--env", "Write", "--workspace", _dir.Workspace);
        Assert.True(bench.Code == 0, bench.Err);
        Assert.Contains("DELETE", Methods);
        Assert.DoesNotContain(Methods, m => m != "DELETE");
        Assert.Contains("curl -X DELETE", _dir.Run("export", "code", "curl", "api/One", "--env", "Write", "--workspace", _dir.Workspace).Out);
    }

    [Theory]
    [InlineData("Read", "Read", 0, 2, "GET")]
    [InlineData("Write", "Write", 0, 0, "mutating method skipped")]
    [InlineData("Read", "Write", 1, 0, "is not the same on both sides")]
    public void Diff_env_judges_the_filled_in_method(string left, string right, int expected, int sent, string says)
    {
        Save("{{verb}}");
        var (code, text, err) = _dir.Run("diff-env", "--left", left, "--right", right, "--workspace", _dir.Workspace);
        Assert.True(code == expected, err + text);
        Assert.Contains(says, text + err);
        Assert.Equal(Enumerable.Repeat("GET", sent), Methods);
    }

    [Theory]
    [InlineData("run", "api/One")]
    [InlineData("run", "--chain", "flow")]
    [InlineData("bench", "api/One", "-n", "1")]
    public void Safe_mode_lets_a_read_pass_and_no_write(params string[] command)
    {
        Save("{{verb}}");
        var write = _dir.Run(["--safe-mode", .. command, "--env", "Write", "--workspace", _dir.Workspace]);
        Assert.NotEqual(0, write.Code);
        Assert.Contains("HTTP DELETE is blocked", write.Out + write.Err);
        Assert.Empty(_site.Requests);

        var read = _dir.Run(["--safe-mode", .. command, "--env", "Read", "--workspace", _dir.Workspace]);
        Assert.True(read.Code == 0, read.Out + read.Err);
        Assert.NotEmpty(Methods);
        Assert.All(Methods, m => Assert.Equal("GET", m));
    }

    /// <summary>The name of a header can be a variable as well, and is known only once that has a value.</summary>
    [Theory]
    [InlineData("run", "api/One", "--env", "Read")]
    [InlineData("diff-env", "--left", "Read", "--right", "Read")]   // which fills in the name of an API key
    public void Nor_does_a_header_that_a_variable_names_ask_for_one(params string[] command)
    {
        Save("GET", new HeaderRow { Name = "{{override}}", Value = "DELETE" });
        if (command[0] == "diff-env")
        {
            var state = AppState.LoadFrom(_dir.Workspace);
            var request = state.Collections[0].Children[0].Request!;
            (request.Headers, request.AuthType, request.AuthUser, request.AuthSecret) = ([], "ApiKey", "{{override}}", "DELETE");
            state.SaveTo(_dir.Workspace);
        }
        var (code, text, err) = _dir.Run(["--safe-mode", .. command, "--workspace", _dir.Workspace]);
        Assert.NotEqual(0, code);
        Assert.Contains("header asks for HTTP DELETE", text + err);
        Assert.Empty(_site.Requests);
    }

    private ToolResult Call(string tool, string arguments, bool safe = false, bool readOnly = false, bool dryRun = false)
    {
        var tools = McpCommand.BuildFull(null, new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10, includeLocalMachine: false,
            _dir.Workspace, noAutoToken: true, new CliServices { WorkingDirectory = _dir.File(""), LiveStatePath = _dir.File("live.json"), UserConfigPath = null, SafeMode = safe, ListCertificates = _ => [] },
            TextWriter.Null, new TransportOverrides(), notifier: null, dlpPolicy: McpDlpPolicy.Create(new() { ReadOnly = readOnly }),
            budgetOptions: new McpBudgetOptions { DryRun = dryRun }).Tools;
        using var args = JsonDocument.Parse(arguments);
        return tools.Single(t => t.Name == tool).Handler(args.RootElement);
    }

    public static TheoryData<string, string> Tools => new()
    {
        { "run_saved", """{"path":"api/One","env":"@"}""" },
        { "run_chain", """{"name":"flow","env":"@"}""" },
        { "diff_known_good", """{"path":"api/One","env":"@"}""" }
    };

    [Theory]
    [MemberData(nameof(Tools))]
    public void So_do_the_tools_of_an_agent(string tool, string arguments)
    {
        Save("{{verb}}");
        foreach (bool dryRun in new[] { false, true })
            foreach (bool safe in new[] { false, true })
            {
                var write = Call(tool, arguments.Replace("@", "Write"), safe, readOnly: !safe, dryRun);
                Assert.True(write.IsError || write.Json.Contains("\"passed\":false"), write.Json);
                Assert.Contains("DELETE", write.Json);
                Assert.Contains(safe ? "is blocked" : "is not permitted", write.Json);
            }
        Assert.Empty(_site.Requests);

        var planned = Call(tool, arguments.Replace("@", "Read"), readOnly: true, dryRun: true);
        Assert.False(planned.IsError, planned.Json);
        Assert.Contains("\"method\":\"GET\"", planned.Json);
        Assert.Empty(_site.Requests);
        var read = Call(tool, arguments.Replace("@", "Read"), readOnly: true);
        Assert.False(read.IsError, read.Json);
        Assert.Equal(["GET"], Methods);
    }

    [Fact]
    public void A_dry_run_of_diff_env_names_the_filled_in_method()
    {
        Save("{{verb}}");
        var read = Call("diff_env", """{"leftEnv":"Read","rightEnv":"Read"}""", dryRun: true);
        Assert.False(read.IsError, read.Json);
        Assert.Contains("\"method\":\"GET\",\"leftUrl\"", read.Json);
        Assert.DoesNotContain("leftUrl", Call("diff_env", """{"leftEnv":"Write","rightEnv":"Write"}""", dryRun: true).Json);
    }

    [Fact]
    public void So_does_the_workbench()
    {
        var request = new RequestModel { Method = "{{verb}}", BaseUrl = _site.BaseUrl + "/a" };
        var wb = new TuiWorkbench { Url = "http://127.0.0.1:9/first" };
        wb.PickerItems.Add(("req", "one", request.EffectiveUrl()));
        wb.SavedRequests["one"] = request;
        wb.HandleKey(new ConsoleKeyInfo('\0', ConsoleKey.K, false, false, true), out _);
        wb.HandleKey(new ConsoleKeyInfo('\0', ConsoleKey.Enter, false, false, false), out _);
        Assert.Equal("{{verb}}", wb.Method);

        TuiCommand.Sender With(string value)
        {
            var state = new AppState { Environments = [new ApiEnvironment { Name = "E", Variables = [new Variable { Key = "verb", Value = value }] }] };
            state.ActiveEnvironmentId = state.Environments[0].Id;
            return new TuiCommand.Sender(new CliServices
            {
                LiveStatePath = _dir.Workspace, UserConfigPath = null, Environment = _ => null, SafeMode = true, ListCertificates = _ => [], FindCertificate = _ => null
            }, state, insecure: false, null);
        }

        Assert.Null(With("DELETE").Refusal(wb));
        Assert.Contains("HTTP DELETE is blocked", With("DELETE").Send(wb).Error?.Message);
        Assert.Empty(_site.Requests);
        Assert.Equal(200, With("GET").Send(wb).StatusCode);
        Assert.Equal(["GET"], Methods);
    }

    [Fact]
    public void What_a_header_asks_for_is_not_repeated_when_it_is_no_method()
    {
        Save("GET", new HeaderRow { Name = "X-HTTP-Method-Override", Value = "{{verb}}" });
        var (code, text, err) = _dir.Run("--safe-mode", "run", "api/One", "--env", "Word", "--workspace", _dir.Workspace);
        Assert.NotEqual(0, code);
        Assert.Contains("header asks for something other than GET, HEAD or OPTIONS", text + err);
        var called = Call("run_saved", """{"path":"api/One","env":"Word"}""", readOnly: true);
        Assert.Contains("header asks for something other than GET, HEAD or OPTIONS", called.Json);
        Assert.DoesNotContain("SYNTH", text + err + called.Json);
        Assert.Empty(_site.Requests);
    }

    [Fact]
    public void An_import_leaves_out_a_method_that_reads_the_environment()
    {
        string har = _dir.Write("in.har", """
            {"log":{"version":"1.2","entries":[
              {"request":{"method":"{{env:CERTAPI_TEST_SEAT}}","url":"https://h.test/bad","headers":[]},"response":{"status":200}},
              {"request":{"method":"GET","url":"https://h.test/good","headers":[]},"response":{"status":200}}]}}
            """);
        var (code, text, err) = _dir.Run("import", "har", har, "--workspace", _dir.Workspace);
        Assert.True(code == 0, err + text);
        Assert.Contains("was not imported: it holds {{env:CERTAPI_TEST_SEAT}}", err);
        Assert.DoesNotContain("SEAT", _dir.Read("workspace.json"));
    }

    public static TheoryData<HmacSettings> AskingForMore => new()
    {
        new HmacSettings { StringToSign = "{method}", AlsoSend = ["X-HTTP-Method-Override: DELETE"] },
        new HmacSettings { StringToSign = "{method}", Header = "X-HTTP-Method-Override: DELETE" }
    };

    /// <summary>A signature brings headers of its own, and they are sent like the others.</summary>
    [Theory]
    [MemberData(nameof(AskingForMore))]
    public void Nor_does_a_header_that_a_signature_adds(HmacSettings signing)
    {
        Save("GET");
        var state = AppState.LoadFrom(_dir.Workspace);
        var request = state.Collections[0].Children[0].Request!;
        (request.AuthType, request.AuthSecret, request.AuthScope) = ("Hmac", "SYNTHKEY", signing.ToScope());
        state.SaveTo(_dir.Workspace);

        foreach (string[] command in new string[][] { ["run", "api/One"], ["run", "--chain", "flow"], ["bench", "api/One", "-n", "1"], ["diff-env", "--left", "Read", "--right", "Read"] })
        {
            var (code, text, err) = _dir.Run(["--safe-mode", .. command, "--workspace", _dir.Workspace]);
            Assert.NotEqual(0, code);
            Assert.Contains("header asks for HTTP DELETE", text + err);
        }
        List<string> typed = ["--hmac", "SYNTHKEY", "--hmac-sign", "{method}", "--hmac-header", signing.Header];
        foreach (string also in signing.AlsoSend) typed.AddRange(["--hmac-set", also]);
        var sent = _dir.Run(["--safe-mode", "send", _site.BaseUrl + "/a", .. typed, "--no-config"]);
        Assert.Equal(2, sent.Code);
        Assert.Contains("header asks for HTTP DELETE", sent.Err);
        foreach (bool safe in new[] { false, true })
            foreach (string tool in new[] { "run_saved", "diff_known_good" })
                Assert.Contains("header asks for HTTP DELETE", Call(tool, """{"path":"api/One"}""", safe, readOnly: !safe).Json);
        Assert.Empty(_site.Requests);
    }
}
