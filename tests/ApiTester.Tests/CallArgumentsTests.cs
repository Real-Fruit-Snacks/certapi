namespace ApiTester.Tests;

/// <summary>`certapi call`: options may stand before the document, and a document that is not JSON is
/// named as such.</summary>
public sealed class CallArgumentsTests
{
    private const string Spec = """
        {"openapi":"3.0.0","info":{"title":"T","version":"1"},"paths":{"/pets/{id}":{"get":{"operationId":"getPet",
         "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}
        """;

    [Theory]
    [InlineData("--server URL SPEC getPet --param id=7")]
    [InlineData("--param id=7 SPEC --server URL getPet")]
    [InlineData("-H X-Tenant:blue --param id=7 --server URL SPEC getPet")]
    [InlineData("-sH X-Tenant:blue SPEC getPet --server URL --param id=7")]
    [InlineData("--param=id=7 --server=URL SPEC getPet")]
    [InlineData("SPEC getPet --server URL --param id=7 -q")]
    [InlineData("--PARAM id=7 --Server URL SPEC getPet")]
    [InlineData("-HX-Tenant:blue SPEC getPet --SERVER=URL --Param=id=7")]
    [InlineData("-XGET -A-H SPEC getPet --server URL --param id=7")]   // a value that starts as an option does
    public async Task Options_may_come_first(string line)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var folder = new CliFolder();
        string spec = folder.Write("api.json", Spec);

        var r = folder.Run(["call", .. line.Split(' ').Select(w => w.Replace("SPEC", spec).Replace("URL", server.BaseUrl)), "--no-config"]);

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal("/pets/7", Assert.Single(server.Requests).Path);
    }

    [Fact]
    public void The_list_with_an_option_first()
    {
        using var folder = new CliFolder();
        var r = folder.Run("call", "--server", "http://127.0.0.1:9", folder.Write("api.json", Spec), "--list", "--no-config");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("getPet", r.Out);
    }

    [Theory]
    [InlineData("--list")]
    [InlineData("getPet")]
    public void A_document_that_is_yaml(string last)
    {
        using var folder = new CliFolder();
        var r = folder.Run("call", folder.Write("api.yaml", "openapi: 3.0.0\n"), last, "--no-config");
        Assert.Equal(3, r.Code);
        Assert.Contains("YAML", r.Err);
    }
}
