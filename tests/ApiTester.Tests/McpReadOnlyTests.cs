using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi mcp --read-only` and `--deny-path` judge what a server makes of a request, not only
/// how it is written: a header can turn a GET into a DELETE, and a path can carry parameters.</summary>
public sealed class McpReadOnlyTests : IAsyncLifetime
{
    private readonly Folder _dir = new();
    private readonly RawHttpServer _site = new(_ => RawHttpServer.Response(200, "OK", """{"ok":true}""", "Content-Type: application/json"));

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await _site.DisposeAsync();
        _dir.Dispose();
    }

    private ToolResult Call(McpDlpOptions policy, string tool, string arguments)
    {
        var (tools, _) = McpCommand.Build(cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
            includeLocalMachine: false, workspace: null, noAutoToken: true,
            services: new CliServices { WorkingDirectory = _dir.At(""), LiveStatePath = _dir.At("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
            stderr: TextWriter.Null, overrides: new TransportOverrides(), notifier: null, dlpPolicy: McpDlpPolicy.Create(policy));
        using var args = JsonDocument.Parse(arguments);
        return tools.Single(t => t.Name == tool).Handler(args.RootElement);
    }

    private string Url(string path = "/orders/1") => _site.BaseUrl + path;

    private void AssertBlocked(ToolResult result)
    {
        Assert.True(result.IsError, result.Json);
        Assert.Contains("--read-only", result.Json);
        Assert.Contains("header asks for HTTP DELETE, which is not permitted", result.Json);
        Assert.Empty(_site.Requests);
    }

    [Theory]
    [InlineData("X-HTTP-Method-Override", "DELETE")]
    [InlineData("x-http-method", " delete ")]
    [InlineData("X-Method-Override", "DELETE")]
    [InlineData("X_HTTP_Method_Override", "DELETE")]
    public void Read_only_refuses_a_header_that_makes_a_GET_a_writing_request(string name, string value) =>
        AssertBlocked(Call(new() { ReadOnly = true }, "send_request", $$$"""{"url":"{{{Url()}}}","headers":{"{{{name}}}":"{{{value}}}"}}"""));

    [Theory]
    [InlineData("sse_read", "")]
    [InlineData("cors_check", ""","origin":"https://app.test" """)]
    [InlineData("security_audit", ""","skipLegacyTlsProbe":true""")]
    [InlineData("graphql_query", ""","query":"{ me }" """)]
    [InlineData("graphql_introspect", "")]
    public void Every_tool_that_takes_headers_refuses_it(string tool, string more) =>
        AssertBlocked(Call(new() { ReadOnly = true }, tool, $$$"""{"url":"{{{Url()}}}","headers":{"X-HTTP-Method-Override":"DELETE"}{{{more}}}}"""));

    [Fact]
    public void So_does_a_websocket_handshake() =>
        AssertBlocked(Call(new() { ReadOnly = true }, "ws_exchange", $$$"""{"url":"{{{Url().Replace("http:", "ws:")}}}","headers":{"X-HTTP-Method-Override":"DELETE"}}"""));

    [Theory]
    [InlineData("run_saved", """{"path":"api/Remove"}""")]
    [InlineData("run_chain", """{"name":"flow"}""")]
    [InlineData("diff_known_good", """{"path":"api/Remove"}""")]
    [InlineData("diff_env", """{"leftUrl":"SITE","rightUrl":"SITE"}""")]
    public void A_saved_request_with_such_a_header_is_not_run(string tool, string arguments)
    {
        var saved = new CollectionNode
        {
            Name = "Remove", KnownGood = new ResponseSnapshot(200, [], [], "application/json"),
            Request = new RequestModel { Path = Url(), Headers = [new HeaderRow { Name = "X-HTTP-Method-Override", Value = "DELETE" }] }
        };
        var state = new AppState { Collections = [new CollectionNode { Name = "api", IsFolder = true, Children = [saved] }] };
        state.Chains.Add(new RequestChain { Name = "flow", Steps = [new ChainStep { RequestId = saved.Id }] });
        state.SaveTo(_dir.At("live.json"));

        AssertBlocked(Call(new() { ReadOnly = true }, tool, arguments.Replace("SITE", _site.BaseUrl)));

        saved.Request.Headers[0].Enabled = false;   // not sent, so it asks for nothing
        state.SaveTo(_dir.At("live.json"));
        Assert.False(Call(new() { ReadOnly = true }, tool, arguments.Replace("SITE", _site.BaseUrl)).IsError);
        Assert.NotEmpty(_site.Requests);
    }

    [Theory]
    [InlineData(true, "X-HTTP-Method-Override", "GET")]
    [InlineData(true, "X-Request-Id", "DELETE")]
    [InlineData(false, "X-HTTP-Method-Override", "DELETE")]
    public void Other_headers_and_other_policies_are_as_before(bool readOnly, string name, string value)
    {
        Assert.False(Call(new() { ReadOnly = readOnly }, "send_request", $$$"""{"url":"{{{Url()}}}","headers":{"{{{name}}}":"{{{value}}}"}}""").IsError);
        Assert.Equal(value, _site.Requests.Single().Header(name));
    }

    [Theory]
    [InlineData("/admin;a=1/x")]
    [InlineData("/admin;/x")]
    [InlineData("/admin;a=1")]
    [InlineData("/admin%3Ba=1/x")]
    [InlineData("/;a/admin/x")]
    [InlineData("/v1/..;/admin/x")]
    public void A_denied_path_stays_denied_with_parameters_in_a_segment(string path)
    {
        var result = Call(new() { DenyPaths = ["/admin/**"] }, "send_request", $$$"""{"url":"{{{Url(path)}}}"}""");
        Assert.True(result.IsError, result.Json);
        Assert.Empty(_site.Requests);
    }

    [Fact]
    public void Parameters_open_no_path_that_is_not_allowed_and_close_none_that_is()
    {
        Assert.True(Call(new() { AllowPaths = ["/public/**"] }, "send_request", $$$"""{"url":"{{{Url("/public;a=1/x")}}}"}""").IsError);
        Assert.Empty(_site.Requests);
        Assert.False(Call(new() { AllowPaths = ["/public/**"], DenyPaths = ["/admin/**"] }, "send_request", $$$"""{"url":"{{{Url("/public/x;v=2")}}}"}""").IsError);
        Assert.Equal("/public/x;v=2", _site.Requests.Single().Path);
    }
}
