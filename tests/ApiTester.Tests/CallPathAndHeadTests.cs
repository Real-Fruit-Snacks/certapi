using ApiTester.Cli;

namespace ApiTester.Tests;

/// <summary>call: a path parameter without a value does not turn into a request for another path, and an
/// answer that cannot have a body is not checked for one.</summary>
public sealed class CallPathAndHeadTests
{
    private const string Api = """
        {"openapi":"3.0.0","paths":{"/pets/{petId}":{
          "parameters":[{"name":"petId","in":"path","required":true,"schema":{"type":"string"}}],
          "head":{"operationId":"headPet","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object"}}}}}},
          "delete":{"operationId":"delPet","responses":{"204":{"description":"gone","content":{"application/json":{"schema":{"type":"object"}}}}}},
          "get":{"operationId":"getPet","responses":{"2XX":{"description":"ok","content":{"application/json":{"schema":{"type":"object"}}}}}}}}}
        """;

    private static (int Code, string Out, string Err) Call(CliFolder folder, RawHttpServer server, params string[] args) =>
        folder.Run(["call", folder.Write("api.json", Api), .. args, "--server", server.BaseUrl + "/v1"]);

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    public async Task A_path_parameter_that_leaves_the_path_is_refused(string value)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        var r = Call(folder, server, "delPet", "--param", "petId=" + value, "--no-validate");
        Assert.Equal(ExitCodes.Usage, r.Code);
        Assert.Contains("petId", r.Err);
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("a.b", "a.b")]
    [InlineData("...", "...")]
    [InlineData("../x", "..%2Fx")]
    [InlineData("a=", "a%3D")]
    public async Task Any_other_value_goes_into_its_place(string value, string sent)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        Assert.Equal(0, Call(folder, server, "getPet", "--param", "petId=" + value).Code);
        Assert.Equal("/v1/pets/" + sent, Assert.Single(server.Requests).Path);
    }

    [Theory]
    [InlineData(200, "headPet")]
    [InlineData(200, "getPet", "--head")]
    [InlineData(200, "getPet", "-X", "head")]
    [InlineData(204, "delPet")]
    public async Task An_answer_without_a_body_passes(int status, params string[] args)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(status, "OK"));
        using var folder = new CliFolder();
        var r = Call(folder, server, [args[0], "--param", "petId=7", .. args[1..]]);
        Assert.True(r.Code == 0, r.Err);
    }

    [Theory]
    [InlineData(200, "getPet", "Body $ matches schema")]
    [InlineData(500, "headPet", "Status matches")]
    public async Task What_the_document_does_not_say_still_fails(int status, string operation, string says)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(status, "OK"));
        using var folder = new CliFolder();
        var r = Call(folder, server, operation, "--param", "petId=7");
        Assert.Equal(ExitCodes.Failure, r.Code);
        Assert.Contains(says, r.Err);
    }
}
