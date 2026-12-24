using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests.Cli;

/// <summary>Commands that said nothing, or the wrong thing, about what happened.</summary>
public sealed class CommandResultCliTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-results-").FullName;
    private string Workspace => Path.Combine(_dir, "ws.json");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private (int Code, string Out, string Err, string Body) Run(params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        var body = new MemoryStream();
        int code = CliApp.Run(args.Append("--no-config").ToArray(), so, se, body,
            new CliServices { LiveStatePath = Path.Combine(_dir, "live.json"), UserConfigPath = null });
        return (code, so.ToString(), se.ToString(), Encoding.UTF8.GetString(body.ToArray()));
    }

    private static string DeadUrl()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return $"http://127.0.0.1:{port}/";
    }

    // ---- the reason of a failure is printed even when the rest is not ----

    [Theory]
    [InlineData("-q")]
    [InlineData("-s")]
    public void A_quiet_send_still_says_why_it_failed(string quiet)
    {
        var r = Run("send", DeadUrl(), quiet);
        Assert.Equal(1, r.Code);
        Assert.Contains("ConnectionRefused", r.Err);
    }

    [Fact]
    public void Curl_silent_with_show_error_still_says_why_it_failed()
    {
        var r = Run("curl", "-sS", DeadUrl());
        Assert.Equal(1, r.Code);
        Assert.Contains("ConnectionRefused", r.Err);
    }

    [Fact]
    public void An_error_reads_as_a_sentence_not_as_a_record() =>
        Assert.Equal("Timeout: The request timed out.", new ApiError(ApiErrorKind.Timeout, "The request timed out.").ToString());

    [Fact]
    public void An_audit_gate_fails_when_nothing_could_be_audited()
    {
        Assert.Equal(1, Run("audit", DeadUrl(), "--fail-on", "critical", "--no-legacy-tls-probe").Code);
    }

    // ---- imports refuse what they cannot read ----

    [Theory]
    [InlineData("wget something")]
    [InlineData("curl")]
    [InlineData("just some text")]
    [InlineData("./login.txt")]
    [InlineData("C:\\requests\\login.txt")]
    [InlineData("\\\\server\\share\\login.txt")]
    public void Import_curl_refuses_what_is_not_a_curl_command(string text)
    {
        var r = Run("import", "curl", text, "--workspace", Workspace);
        Assert.NotEqual(0, r.Code);
        Assert.Contains("curl", r.Err);
        Assert.False(File.Exists(Workspace));
    }

    [Fact]
    public void Import_curl_of_a_file_says_that_it_takes_the_command()
    {
        string file = Path.GetFullPath("login.example.txt", Path.GetDirectoryName(Workspace)!);
        File.WriteAllText(file, "curl https://api.example.com/items");
        try
        {
            var r = Run("import", "curl", file, "--workspace", Workspace);
            Assert.NotEqual(0, r.Code);
            Assert.Contains("is a file. import curl takes the command itself", r.Err);
            Assert.False(File.Exists(Workspace));
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void Import_dir_refuses_a_folder_that_is_not_a_workspace_and_keeps_the_target()
    {
        var state = new AppState();
        state.Environments.Add(new ApiEnvironment { Name = "keep" });
        state.SaveTo(Workspace);
        string empty = Directory.CreateDirectory(Path.Combine(_dir, "elsewhere")).FullName;

        var r = Run("workspace", "import-dir", empty, "--workspace", Workspace);

        Assert.NotEqual(0, r.Code);
        Assert.Contains("not a folder workspace", r.Err);
        Assert.Single(AppState.LoadFrom(Workspace).Environments);
    }

    // ---- names and environments ----

    [Fact]
    public async Task A_saved_request_whose_name_holds_slashes_can_be_run_by_it()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        Assert.Equal(0, Run("import", "curl", $"curl {srv.BaseUrl}echo", "--workspace", Workspace).Code);
        string name = AppState.LoadFrom(Workspace).Collections.Single().Name;
        Assert.Contains("/", name);

        var r = Run("run", name, "--workspace", Workspace);

        Assert.Equal(0, r.Code);
    }

    [Fact]
    public async Task A_capture_goes_to_the_environment_the_send_named()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        var state = new AppState();
        var active = new ApiEnvironment { Name = "prod" };
        state.Environments.Add(active);
        state.Environments.Add(new ApiEnvironment { Name = "dev" });
        state.ActiveEnvironmentId = active.Id;
        state.SaveTo(Workspace);

        var r = Run("send", srv.BaseUrl + "echo", "--env", "dev", "--capture", "verb=method", "--workspace", Workspace);

        Assert.Equal(0, r.Code);
        var after = AppState.LoadFrom(Workspace);
        Assert.Equal("GET", after.Environments.Single(e => e.Name == "dev").Variables.Single(v => v.Key == "verb").Value);
        Assert.Empty(after.Environments.Single(e => e.Name == "prod").Variables);
        Assert.Contains("(environment dev)", r.Err + r.Out);
    }

    [Theory]
    [InlineData("GET", 0)]
    [InlineData("POST", 1)]
    public async Task Variables_in_an_assertion_are_filled_in(string expected, int code)
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        var r = Run("send", srv.BaseUrl + "echo", "--var", "verb=" + expected, "--assert", "body method == {{verb}}");
        Assert.True(code == r.Code, r.Err + r.Out);
    }

    // ---- curl habits ----

    [Fact]
    public async Task Curl_dev_null_discards_the_body_on_Windows_too()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        var r = Run("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", srv.BaseUrl + "echo");
        Assert.Equal(0, r.Code);
        Assert.Contains("200", r.Out + r.Body);
        Assert.DoesNotContain("\"method\"", r.Out + r.Body);
    }

    // ---- --wire over plain http ----

    [Fact]
    public async Task Wire_shows_the_bytes_of_an_http_exchange()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        string file = Path.Combine(_dir, "wire.txt");

        Assert.Equal(0, Run("send", srv.BaseUrl + "echo", "-d", "ping", "--wire-file", file).Code);

        string wire = File.ReadAllText(file);
        Assert.Contains(">> sent", wire);
        Assert.Contains("POST /echo HTTP/1.1", wire);
        Assert.Contains("ping", wire);
        Assert.Contains("HTTP/1.1 200", wire);
    }

    [Fact]
    public void Wire_without_a_connection_says_there_is_no_transcript()
    {
        string file = Path.Combine(_dir, "wire.txt");
        var r = Run("send", DeadUrl(), "--wire-file", file);
        Assert.Contains("no wire transcript", r.Err);
        Assert.DoesNotContain("wrote the wire transcript", r.Err);
        Assert.False(File.Exists(file));
    }

    // ---- MCP ----

    [Fact]
    public void Two_saved_requests_of_one_name_are_one_resource()
    {
        var state = new AppState();
        for (int i = 0; i < 2; i++)
            state.Collections.Add(new CollectionNode { Name = "same", Request = new RequestModel { Method = "GET", Path = "/x" + i } });
        var uris = McpCommand.BuildResources(state).Select(x => x.Uri).ToList();
        Assert.Equal(uris.Distinct().Count(), uris.Count);
    }

    // ---- bench ----

    [Fact]
    public async Task Bench_says_when_its_own_client_is_much_of_the_latency()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        BenchResult Fast(double p50) => new(10, 10, 0, TimeSpan.FromSeconds(1), 10, p50, p50, p50, p50, p50,
            new Dictionary<int, int> { [200] = 10 }, new Dictionary<string, int>());
        Assert.Contains("--raw-engine", BenchCommand.EngineNote(Fast(0.2), rawPossible: true));
        Assert.Null(BenchCommand.EngineNote(Fast(0.2), rawPossible: false));
        Assert.Null(BenchCommand.EngineNote(Fast(5), rawPossible: true));
        Assert.DoesNotContain("this client's own work", Run("bench", srv.BaseUrl, "-n", "20", "--raw-engine").Out);
    }
}
