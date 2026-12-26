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
}
