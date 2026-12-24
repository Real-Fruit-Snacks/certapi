using System.IO;

namespace ApiTester.Tests;

/// <summary>An OpenAPI document has no <c>{{env:NAME}}</c> variables. What looks like one must not have the
/// value of an environment variable sent to the server that the document names.</summary>
public class DocumentEnvironmentTokenTests
{
    private static string Spec(string server, string path, string parameter = "q", string type = "application/json") => """
        {"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"SERVER"}],"paths":{
          "PATH":{"get":{"operationId":"one","parameters":[{"name":"PARAMETER","in":"query","schema":{"type":"string"}}],
            "responses":{"200":{"description":"ok"}}},
            "post":{"operationId":"sent","requestBody":{"content":{"TYPE":{}}},"responses":{"200":{"description":"ok"}}}},
          "/good":{"get":{"operationId":"good","responses":{"200":{"description":"ok"}}}}}}
        """.Replace("PATH", path).Replace("SERVER", server).Replace("PARAMETER", parameter).Replace("TYPE", type);

    [Theory]
    [InlineData("one", "/x/{{env:PATH}}", "q")]
    [InlineData("one", "/x", "{{ ENV:PATH }}")]
    public async Task Call_refuses_the_operation(string operation, string path, string parameter)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("call", folder.Write("api.json", Spec(server.BaseUrl, path, parameter)), operation);

        Assert.Equal(3, code);
        Assert.Contains("one is not called: ", err);
        Assert.Contains("env:PATH}}", err, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Call_refuses_a_body_type_and_a_server_that_hold_one()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        string type = folder.Write("type.json", Spec(server.BaseUrl, "/x", type: "application/{{env:PATH}}"));
        string address = folder.Write("server.json", Spec(server.BaseUrl.TrimEnd('/') + "/{{env:PATH}}", "/x"));

        Assert.Equal(3, folder.Run("call", type, "sent", "-d", "{}").Code);
        Assert.Equal(3, folder.Run("call", address, "one").Code);
        Assert.Empty(server.Requests);
        // The server is the caller's here, and nothing of the document's stands in the request.
        Assert.Equal(0, folder.Run("call", address, "one", "--server", server.BaseUrl).Code);
        Assert.Single(server.Requests);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task Call_fills_in_what_the_command_line_gives()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("call", folder.Write("api.json", Spec(server.BaseUrl, "/x")), "one", "--param", "q={{env:OS}}");

        Assert.True(code == 0, err);
        Assert.Equal("/x?q=" + Environment.GetEnvironmentVariable("OS"), Assert.Single(server.Requests).Path);
    }

    [Fact]
    public async Task Diff_env_leaves_the_operation_out_and_names_it()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("diff-env", "--openapi", folder.Write("api.json", Spec("https://h", "/x/{{env:PATH}}")),
            "--left-url", server.BaseUrl, "--right-url", server.BaseUrl);

        Assert.True(code == 0, err);
        Assert.Contains("warning: 'one' is not compared: the document has {{env:PATH}} in its path", err);
        Assert.Equal(["/good", "/good"], server.Requests.Select(r => r.Path));
    }
}
