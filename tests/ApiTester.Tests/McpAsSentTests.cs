using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What <c>certapi mcp</c> records and previews is what goes out, and its progress is told
/// while it happens.</summary>
public sealed class McpAsSentTests : IDisposable
{
    private readonly CliFolder _dir = new();
    public void Dispose() => _dir.Dispose();

    private static RawHttpServer Api() => new(r => r.RequestLine.Contains("/login")
        ? RawHttpServer.Response(200, "OK", """{"ticket":"T-1"}""", "Content-Type: application/json")
        : r.RequestLine.Contains("/events")
            ? RawHttpServer.Response(200, "OK", "id: 7\nevent: tick\ndata: one\ndata: two\n\n", "Content-Type: text/event-stream")
            : RawHttpServer.Response(200, "OK", """{"ok":true}""", "Content-Type: application/json"));

    private ToolDef Tool(string name, string site, bool dryRun = false, string? cassette = null, TransportOverrides? overrides = null, Action<RequestModel>? change = null)
    {
        var login = new CollectionNode { Name = "Login", Request = new RequestModel { BaseUrl = site + "/login", Captures = [new CaptureRule { Variable = "ticket", Path = "ticket" }] } };
        var item = new CollectionNode
        {
            Name = "Item",
            KnownGood = new ResponseSnapshot(200, [], Encoding.UTF8.GetBytes("{}"), "application/json"),
            Request = new RequestModel
            {
                Method = "POST", BaseUrl = site + "/t/{{id}}", ContentType = "application/json", Body = """{"id":"{{id}}"}""",
                QueryParams = [new() { Key = "who", Value = "{{id}}" }],
                Headers = [new() { Name = "X-Env", Value = "{{place}}" }, new() { Name = "X-Note", Value = "{{pass}}" }]
            }
        };
        change?.Invoke(item.Request);
        var use = new CollectionNode { Name = "Use", Request = new RequestModel { BaseUrl = site + "/use/{{ticket}}" } };
        new AppState
        {
            Collections = [new CollectionNode { Name = "api", IsFolder = true, Children = [login, item, use] }],
            Environments = [new ApiEnvironment { Name = "Dev", Variables =
                [new Variable { Key = "id", Value = "42" }, new Variable { Key = "place", Value = "dev" }, new Variable { Key = "pass", Value = "CANARY", Secret = true }] }],
            Chains = [new RequestChain { Name = "flow", EnvironmentName = "Dev", Steps = [new() { RequestId = login.Id }, new() { RequestId = use.Id }] },
                      new RequestChain { Name = "broken", EnvironmentName = "Dev", Steps = [new() { RequestId = use.Id }] }]
        }.SaveTo(_dir.Workspace);
        return McpCommand.BuildFull(null, new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10, includeLocalMachine: false,
            _dir.Workspace, noAutoToken: true, new CliServices { WorkingDirectory = _dir.File(""), LiveStatePath = _dir.File("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
            TextWriter.Null, overrides ?? new TransportOverrides(), notifier: null, recordCassettePath: cassette,
            budgetOptions: new McpBudgetOptions { DryRun = dryRun }).Tools.Single(t => t.Name == name);
    }

    private static (JsonNode Json, bool IsError) Call(ToolDef tool, string arguments)
    {
        using var args = JsonDocument.Parse(arguments);
        var result = tool.Handler(args.RootElement);
        return (JsonNode.Parse(result.Json)!, result.IsError);
    }

    [Theory]
    [InlineData("run_saved", """{"path":"api/Item","env":"Dev"}""", 1)]
    [InlineData("diff_known_good", """{"path":"api/Item","env":"Dev"}""", 1)]
    [InlineData("run_chain", """{"name":"flow"}""", 2)]
    [InlineData("diff_env", """{"leftUrl":"@","rightUrl":"@","paths":["/a"],"samples":3}""", 2)]
    [InlineData("sse_read", """{"url":"@/events"}""", 1)]
    [InlineData("cors_check", """{"url":"@/a","origin":"https://page.test","headers":{"X-One":"1"}}""", 1)]
    [InlineData("send_request", """{"url":"@/a"}""", 1)]
    public async Task Every_request_is_recorded_as_it_was_sent(string tool, string arguments, int entries)
    {
        await using var site = Api();
        string cassette = _dir.File("session.certsnap");
        var (json, isError) = Call(Tool(tool, site.BaseUrl, cassette: cassette), arguments.Replace("@", site.BaseUrl));
        Assert.False(isError, json.ToJsonString());

        var recorded = CassetteArchive.Load(cassette).Entries;
        Assert.Equal(entries, recorded.Count);
        var sent = site.Requests.Select(r => r.RequestLine).ToList();
        Assert.All(recorded, e => Assert.Contains($"{e.Method} {new Uri(e.Url).PathAndQuery} HTTP/1.1", sent));
        string all = CassetteArchive.SerializeJson(CassetteArchive.Load(cassette));
        Assert.DoesNotContain("{{", all);
        Assert.DoesNotContain("%7B%7B", all);
        if (tool == "run_saved") Assert.Equal("""{"id":"42"}""", recorded[0].RequestBody);
        if (tool == "sse_read") Assert.Equal("id: 7\nevent: tick\ndata: one\ndata: two\n\n", recorded[0].ResponseBody);
    }

    [Theory]
    [InlineData("run_saved")]
    [InlineData("diff_known_good")]
    public async Task A_dry_run_shows_the_request_as_it_would_go_out(string tool)
    {
        await using var site = Api();
        var (json, isError) = Call(Tool(tool, site.BaseUrl, dryRun: true), """{"path":"api/Item","env":"Dev"}""");
        Assert.False(isError, json.ToJsonString());
        var would = json["wouldSend"]!;
        Assert.Equal(site.BaseUrl + "/t/42?who=42", would["url"]!.GetValue<string>());
        Assert.Equal("dev", would["headers"]!["X-Env"]!.GetValue<string>());
        Assert.Equal("REDACTED", would["headers"]!["X-Note"]!.GetValue<string>());
        Assert.Equal("""{"id":"42"}""".Length, would["bodyBytes"]!.GetValue<int>());
        Assert.DoesNotContain("CANARY", json.ToJsonString());
        Assert.Empty(site.Requests);
    }

    [Theory]
    [InlineData("run_saved", """{"path":"api/Item"}""", "unresolved variables: ")]
    [InlineData("diff_known_good", """{"path":"api/Item"}""", "unresolved variables: ")]
    [InlineData("run_saved", """{"path":"api/Item","env":"Dev","vars":{"id":"42","place":"a"}}""", null)]
    [InlineData("send_request", """{"url":"@/a","headers":{"Bad\nName":"x"}}""", "is not a valid header name")]
    [InlineData("run_chain", """{"name":"broken"}""", "unresolved variables: {{ticket}}")]
    public async Task A_dry_run_refuses_what_the_real_run_refuses(string tool, string arguments, string? problem)
    {
        await using var site = Api();
        arguments = arguments.Replace("@", site.BaseUrl);
        foreach (bool dryRun in new[] { true, false })
        {
            var (json, isError) = Call(Tool(tool, site.BaseUrl, dryRun), arguments);
            string text = json.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
            if (problem is null) Assert.False(isError, text);
            else Assert.Contains(problem, text);
        }
        Assert.Equal(problem is null ? 1 : 0, site.Requests.Count);
    }

    [Fact]
    public async Task A_dry_run_of_a_chain_names_what_comes_from_an_earlier_step()
    {
        await using var site = Api();
        var (json, isError) = Call(Tool("run_chain", site.BaseUrl, dryRun: true), """{"name":"flow"}""");
        Assert.False(isError, json.ToJsonString());
        Assert.Null(json["steps"]![0]!["fromEarlierSteps"]);
        Assert.Equal("ticket", json["steps"]![1]!["fromEarlierSteps"]![0]!.GetValue<string>());
        Assert.Empty(site.Requests);
    }

    // ---------------------------------------------------------------- progress

    private static (McpServer Server, ManualResetEventSlim Go) Reporting()
    {
        var go = new ManualResetEventSlim();
        var notifier = new McpNotifier();
        var tool = new ToolDef("work", "work", JsonNode.Parse("""{"type":"object"}""")!, _ =>
        {
            notifier.Progress(1, 2, "half");
            Assert.True(go.Wait(TimeSpan.FromSeconds(20)));
            notifier.Progress(2, 2, "done");
            return new ToolResult("""{"work":"done"}""", false);
        });
        return (new McpServer([tool], "test", notifier: notifier), go);
    }

    private const string Work = """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","_meta":{"progressToken":"p"}}}""";

    [Fact]
    public async Task Progress_is_written_while_the_tool_runs()
    {
        var (server, go) = Reporting();
        using var inPipe = new AnonymousPipeServerStream(PipeDirection.Out);
        using var outPipe = new AnonymousPipeServerStream(PipeDirection.In);
        using var serverIn = new StreamReader(new AnonymousPipeClientStream(PipeDirection.In, inPipe.ClientSafePipeHandle));
        using var serverOut = new StreamWriter(new AnonymousPipeClientStream(PipeDirection.Out, outPipe.ClientSafePipeHandle));
        var run = Task.Run(() => server.Run(serverIn, serverOut, TextWriter.Null, default));
        using var input = new StreamWriter(inPipe) { AutoFlush = true };
        using var output = new StreamReader(outPipe);
        input.WriteLine(Work);
        Assert.Contains("\"message\":\"half\"", await output.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)));
        go.Set();
        Assert.Contains("\"message\":\"done\"", await output.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Contains("\"id\":1", await output.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)));
        input.Dispose();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Over_http_each_note_is_an_event_of_its_own(bool events)
    {
        var (server, go) = Reporting();
        await using var http = new McpHttpServer(server, 0, "token");
        http.Start();
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(20) };
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{http.Port}/mcp") { Content = new StringContent(Work, Encoding.UTF8, "application/json") };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "token");
        if (events) request.Headers.Accept.ParseAdd("text/event-stream");
        if (!events) go.Set();
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        Assert.True(response.Headers.Contains("Mcp-Session-Id"));
        using var body = new StreamReader(await response.Content.ReadAsStreamAsync());
        if (events)
        {
            Assert.Equal("event: message", await body.ReadLineAsync());
            Assert.Contains("\"message\":\"half\"", await body.ReadLineAsync());
            Assert.False(go.IsSet);
            go.Set();
        }
        string rest = await body.ReadToEndAsync();
        Assert.Equal(events, rest.Contains("\"message\":\"done\""));
        Assert.Contains("\"id\":1", rest);
    }

    // ---------------------------------------------------------------- the summary

    [Fact]
    public void A_summary_stays_small_when_the_first_item_holds_the_whole_answer()
    {
        var children = new JsonArray(Enumerable.Range(0, 2000).Select(i => (JsonNode)new JsonObject { ["id"] = i, ["text"] = new string('x', 300) }).ToArray());
        string body = new JsonObject { ["data"] = new JsonArray(new JsonObject { ["children"] = children }) }.ToJsonString();
        string summary = new McpResponseCache().TrySummarizeEnvelope(new JsonObject { ["status"] = 200, ["body"] = body }.ToJsonString(), 16_384)!;
        Assert.True(summary.Length < 4000, $"{summary.Length} characters");
        var sample = JsonNode.Parse(summary)!["sampleItems"]![0]!["children"]!.AsArray();
        Assert.Equal(4, sample.Count);
        Assert.Equal("+1997 more items", sample[3]!.GetValue<string>());
        Assert.EndsWith("... (+100 characters)", sample[0]!["text"]!.GetValue<string>());
    }

    [Fact]
    public void An_answer_whose_summary_would_be_no_smaller_is_returned_whole()
    {
        var names = new JsonObject();
        for (int i = 0; i < 30; i++) names["a rather long name of a property " + i] = i;
        Assert.Null(new McpResponseCache().TrySummarizeEnvelope(new JsonObject { ["body"] = names.ToJsonString() }.ToJsonString(), 100));
    }

    [Fact]
    public void A_summary_does_not_cut_a_character_in_half()
    {
        var items = new JsonArray(new JsonObject { ["text"] = new string('a', 199) + "\U0001F600" + new string('b', 5000) });
        string summary = new McpResponseCache().TrySummarizeEnvelope(new JsonObject { ["body"] = items.ToJsonString() }.ToJsonString(), 100)!;
        string text = JsonNode.Parse(summary)!["sampleItems"]![0]!["text"]!.GetValue<string>();
        Assert.StartsWith(new string('a', 199) + "... (+", text);
    }

    [Fact]
    public async Task Cert_health_goes_through_the_proxy_and_holds_the_pins()
    {
        using var issuer = SelfSignedCertificateFactory.CreateCertificateAuthority("Health test CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("127.0.0.1", issuer, true, false, ipAddresses: [System.Net.IPAddress.Loopback]);
        string ca = _dir.Write("ca.pem", issuer.ExportCertificatePem());
        using var site = StreamsKit.Peer.Http("text/plain", "ok", tls: certificate);
        await using var proxy = await LoopbackConnectProxy.StartAsync();
        JsonNode Endpoint(params string[] options)
        {
            var tool = Tool("cert_health", "http://127.0.0.1:9", overrides: TransportFlags.Parse(new Args(["--ca-file", ca, .. options]), out _));
            var (json, isError) = Call(tool, $$"""{"targets":["https://127.0.0.1:{{site.Port}}/"]}""");
            Assert.False(isError, json.ToJsonString());
            return json["items"]!.AsArray().Single(i => (string?)i!["source"] == "endpoint")!;
        }

        var through = Endpoint("--proxy", proxy.Url);
        Assert.True((bool)through["trusted"]!, through.ToJsonString());
        Assert.Equal($"127.0.0.1:{site.Port}", Assert.Single(proxy.Targets));

        var wrong = Endpoint("--no-proxy", "--pinnedpubkey", "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        Assert.False((bool)wrong["trusted"]!);
        Assert.Contains("the key is not one of the --pinnedpubkey pins", (string?)wrong["detail"]);
        Assert.Single(proxy.Targets);
    }

    /// <summary>The headers that signing adds go out with the others.</summary>
    [Fact]
    public async Task A_dry_run_shows_what_a_signature_adds()
    {
        await using var site = Api();
        JsonNode Headers(string type, string? scope)
        {
            var tool = Tool("run_saved", site.BaseUrl, dryRun: true,
                change: r => (r.AuthType, r.AuthUser, r.AuthSecret, r.AuthScope) = (type, "SYNTHID", "SYNTHKEY", scope));
            var (json, isError) = Call(tool, """{"path":"api/Item","env":"Dev"}""");
            Assert.False(isError, json.ToJsonString());
            Assert.DoesNotContain("SYNTHKEY", json.ToJsonString());
            return json["wouldSend"]!["headers"]!;
        }

        var hmac = Headers("Hmac", new HmacSettings { StringToSign = "{method}", AlsoSend = ["X-Sent-At: {timestamp}"], Header = "X-My-Mac: {signature}" }.ToScope());
        Assert.Equal("{timestamp}", hmac["X-Sent-At"]!.GetValue<string>());
        Assert.NotNull(hmac["X-My-Mac"]);
        var aws = Headers("AwsSigV4", "eu-west-1/execute-api");
        Assert.NotNull(aws["Authorization"]);
        Assert.NotNull(aws["X-Amz-Date"]);
        Assert.Empty(site.Requests);
    }
}
