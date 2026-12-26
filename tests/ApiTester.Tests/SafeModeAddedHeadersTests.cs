using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>--safe-mode looks at the request as it is sent: with the headers that were typed for a
/// replay and the ones the configuration profile adds to every request.</summary>
public sealed class SafeModeAddedHeadersTests
{
    private const string Header = "X-HTTP-Method-Override: DELETE";

    private static RawHttpServer Site() => new(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));

    private static void Refused((int Code, string Out, string Err) r)
    {
        Assert.True(r.Code == 2, r.Code + r.Out + r.Err);
        Assert.Contains("header asks for HTTP", r.Err);
    }

    [Fact]
    public async Task A_header_typed_for_a_replay()
    {
        await using var server = Site();
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("cassette", "record", folder.File("c.certsnap"), "--url", server.BaseUrl + "/x", "--no-config").Code);
        server.Requests.Clear();

        Refused(folder.Run("cassette", "replay", folder.File("c.certsnap"), "-H", Header, "--safe-mode", "--no-config"));

        Assert.Empty(server.Requests);
        Assert.Equal(0, folder.Run("cassette", "replay", folder.File("c.certsnap"), "--safe-mode", "--no-config").Code);
    }

    [Fact]
    public async Task A_header_typed_for_map()
    {
        await using var server = Site();
        using var folder = new CliFolder();

        Refused(folder.Run("map", server.BaseUrl + "/", "-H", Header, "--safe-mode", "--no-config"));

        Assert.Empty(server.Requests);
        Assert.Equal(0, folder.Run("map", server.BaseUrl + "/", "--safe-mode", "--no-config").Code);
    }

    [Theory]
    [InlineData("ws", "ws")]
    [InlineData("signalr", "ws")]
    [InlineData("cors", "ws")]
    public async Task A_header_typed_for_an_upgrade(string command, string scheme)
    {
        await using var server = Site();
        using var folder = new CliFolder();

        Refused(folder.RunWith("", [command, $"{scheme}://127.0.0.1:{server.Port}/x", "-H", Header, "--safe-mode", "--no-config",
            .. command == "cors" ? new[] { "--origin", "https://page.test" } : []]));

        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task A_header_the_profile_adds()
    {
        await using var server = Site();
        using var folder = new CliFolder();
        folder.Save(("one", new ApiTester.Core.RequestModel { Method = "GET", BaseUrl = server.BaseUrl, Path = "/x" }));
        string config = folder.Write("c.json", """{"profiles":{"p":{"headers":{"X-HTTP-Method-Override":"DELETE"}}}}""");
        string har = folder.Write("r.har", $$$"""{"log":{"entries":[{"request":{"method":"GET","url":"{{{server.BaseUrl}}}/x","headers":[]},"response":{"status":200}}]}}""");

        foreach (string[] command in new string[][]
        {
            ["run", har], ["run", "--all"], ["run", "one"], ["map", server.BaseUrl + "/"], ["audit", server.BaseUrl + "/"], ["send", server.BaseUrl + "/"]
        })
            Refused(folder.Run([.. command, "--safe-mode", "--config", config, "--profile", "p"]));

        Assert.Empty(server.Requests);
    }

    /// <summary>A signature sends headers of its own, which come from the settings of the request.</summary>
    [Theory]
    [InlineData("send")]
    [InlineData("run")]
    [InlineData("mcp")]
    public async Task A_header_sent_with_a_signature(string command)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        string Shown(string alsoSend)
        {
            folder.Save(("one", new ApiTester.Core.RequestModel
            {
                Method = "GET", BaseUrl = server.BaseUrl, Path = "/x", AuthType = "Hmac", AuthSecret = "SYNTHKEY",
                AuthScope = new ApiTester.Core.HmacSettings { StringToSign = "{method}", AlsoSend = [alsoSend], Header = "X-Mac: {signature}" }.ToScope()
            }));
            var r = command switch
            {
                "send" => folder.Run("send", server.BaseUrl + "/x", "--hmac", "SYNTHKEY", "--hmac-sign", "{method}", "--hmac-set", alsoSend, "--safe-mode", "--no-config"),
                "run" => folder.Run("run", "one", "--safe-mode", "--no-config"),
                _ => folder.RunWith("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_saved","arguments":{"path":"one"}}}""",
                    "mcp", "--allow", "127.0.0.1", "--workspace", folder.Workspace, "--safe-mode", "--no-config")
            };
            return r.Out + r.Err;
        }

        Assert.Contains("header asks for HTTP DELETE", Shown(Header));
        Assert.Empty(server.Requests);
        if (command == "run") Refused(folder.Run("run", "one", "--safe-mode", "--no-config"));   // before anything is sent

        Assert.DoesNotContain("asks for HTTP", Shown("X-Sent-At: {timestamp}"));
        Assert.Contains(Assert.Single(server.Requests).Headers, h => h.ToString()!.Contains("X-Sent-At"));
    }

    /// <summary>Checked before the first request goes out, not when its turn comes.</summary>
    [Theory]
    [InlineData("chain")]
    [InlineData("chain, --read-only")]
    [InlineData("diff-env")]
    [InlineData("plan, --read-only")]
    public async Task Nothing_goes_out_before_such_a_header_is_found(string how)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        var harmless = new CollectionNode { Name = "first", Request = new() { Method = "GET", BaseUrl = server.BaseUrl, Path = "/first" } };
        var signed = new CollectionNode
        {
            Name = "second",
            Request = new()
            {
                Method = "GET", BaseUrl = server.BaseUrl, Path = "/second", AuthType = "Hmac", AuthSecret = "SYNTHKEY",
                AuthScope = new HmacSettings { StringToSign = "{method}", AlsoSend = [Header], Header = "X-Mac: {signature}" }.ToScope()
            }
        };
        new AppState
        {
            Collections = [harmless, signed],
            Environments = [new() { Name = "A" }, new() { Name = "B" }],
            Chains = [new() { Name = "both", Steps = [new() { RequestId = harmless.Id }, new() { RequestId = signed.Id }] }]
        }.SaveTo(folder.Workspace);
        string Mcp(string tool, string arguments, params string[] options) => folder.RunWith(
            $$$"""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"{{{tool}}}","arguments":{{{arguments}}}}}""",
            ["mcp", "--allow", "127.0.0.1", "--workspace", folder.Workspace, "--no-config", .. options]).Out;

        string shown = how switch
        {
            "chain" => Mcp("run_chain", """{"name":"both"}""", "--safe-mode"),
            "chain, --read-only" => Mcp("run_chain", """{"name":"both"}""", "--read-only"),
            "diff-env" => folder.Run("diff-env", "--left", "A", "--right", "B", "--workspace", folder.Workspace, "--safe-mode", "--no-config").Err,
            _ => Mcp("diff_env", """{"leftEnv":"A","rightEnv":"B"}""", "--read-only", "--dry-run"),
        };

        Assert.Contains("header asks for", shown);
        Assert.Empty(server.Requests);
    }

    /// <summary>The headers that a signature of a standard needs are made when it is.</summary>
    [Theory]
    [InlineData(HmacScheme.Rfc9421, false, "Signature-Input Signature")]
    [InlineData(HmacScheme.Rfc9421, true, "Content-Digest Signature-Input Signature")]
    [InlineData(HmacScheme.Cavage, false, "Date Signature")]
    [InlineData(HmacScheme.Cavage, true, "Date Digest Signature")]
    public async Task A_dry_run_names_every_header_of_a_signature(HmacScheme scheme, bool body, string names)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        folder.Save(("one", new RequestModel
        {
            Method = "POST", BaseUrl = server.BaseUrl, Path = "/x", Body = body ? "{}" : null, AuthType = "Hmac", AuthUser = "SYNTHID", AuthSecret = "SYNTHKEY",
            AuthScope = new HmacSettings { Scheme = scheme }.ToScope()
        }));
        string Mcp(params string[] options) => folder.RunWith("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_saved","arguments":{"path":"one"}}}""",
            ["mcp", "--allow", "127.0.0.1", "--workspace", folder.Workspace, "--no-config", .. options]).Out;

        using var answer = System.Text.Json.JsonDocument.Parse(Mcp("--dry-run"));
        var shown = answer.RootElement.GetProperty("result").GetProperty("structuredContent").GetProperty("wouldSend").GetProperty("headers");
        Assert.Equal(names.Split(' '), shown.EnumerateObject().Select(h => h.Name));
        Assert.Empty(server.Requests);

        Mcp();
        var sent = Assert.Single(server.Requests);
        Assert.All(names.Split(' '), name => Assert.NotNull(sent.Header(name)));
    }

    [Theory]
    [InlineData("us-east-1/execute-api", false, "X-Amz-Date Authorization")]
    [InlineData("us-east-1/s3", false, "X-Amz-Date X-Amz-Content-Sha256 Authorization")]
    [InlineData("us-east-1/s3", true, "X-Amz-Security-Token X-Amz-Date X-Amz-Content-Sha256 Authorization")]
    public void So_it_does_for_aws(string scope, bool token, string names)
    {
        using var folder = new CliFolder();
        var request = new RequestModel { Method = "GET", BaseUrl = "http://127.0.0.1:9", Path = "/x", AuthType = "AwsSigV4", AuthUser = "SYNTHID", AuthSecret = "SYNTHKEY", AuthScope = scope };
        if (token) request.Headers.Add(new() { Name = "X-Amz-Security-Token", Value = "SYNTHTOKEN" });
        folder.Save(("one", request));

        using var answer = System.Text.Json.JsonDocument.Parse(folder.RunWith("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_saved","arguments":{"path":"one"}}}""",
            "mcp", "--allow", "127.0.0.1", "--workspace", folder.Workspace, "--no-config", "--dry-run").Out);
        var shown = answer.RootElement.GetProperty("result").GetProperty("structuredContent").GetProperty("wouldSend").GetProperty("headers");
        Assert.Equal(names.Split(' '), shown.EnumerateObject().Select(h => h.Name));
        Assert.DoesNotContain("SYNTHTOKEN", shown.GetRawText());
    }
}
