using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary><c>diff-env</c> on a collection that <c>import openapi</c> made. A path parameter nobody gave a value
/// must not go out as <c>{{petId}}</c>: both sides answer that with the same error, which looks like parity.</summary>
public class DiffEnvPathParameterTests
{
    private const string Spec = """
        {"openapi":"3.0.0","info":{"title":"Pets","version":"1"},"servers":[{"url":"http://placeholder.example/v1"}],
         "paths":{"/pets/{petId}/photos/{no}.png":{"get":{"operationId":"getPhoto","responses":{"200":{"description":"ok"}},
           "parameters":[{"name":"petId","in":"path","required":true,"schema":{"type":"string"}},{"name":"no","in":"path","required":true,"schema":{"type":"string"}}]},
          "delete":{"operationId":"deletePhoto","responses":{"204":{"description":"gone"}}}}}}
        """;

    [Fact]
    public async Task A_path_parameter_gets_the_value_of_its_side_or_1()
    {
        await using var left = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        await using var right = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var dir = new CliFolder();
        Assert.Equal(0, dir.Run("import", "openapi", dir.Write("pets.json", Spec), "--workspace", dir.Workspace).Code);
        var state = WorkspaceStore.LoadFrom(dir.Workspace);
        state.Environments.Add(new ApiEnvironment { Name = "L", Variables = [new Variable { Key = "petId", Value = "7" }] });
        state.Environments.Add(new ApiEnvironment { Name = "R" });
        state.SaveTo(dir.Workspace);

        var (code, text, err) = dir.Run("diff-env", "Pets", "--left", "L", "--right", "R", "--workspace", dir.Workspace,
            "--left-url", left.BaseUrl, "--right-url", right.BaseUrl, "--include-mutations");

        Assert.True(code is 0 or 1, err + text);
        string Asked(RawHttpServer server, string method) => server.Requests.Single(r => r.RequestLine.StartsWith(method + " ", StringComparison.Ordinal)).Path;
        Assert.EndsWith("/pets/7/photos/1.png", Asked(left, "GET"));
        Assert.EndsWith("/pets/1/photos/1.png", Asked(right, "GET"));
        // Nothing is deleted under a made-up name.
        Assert.DoesNotContain("/photos/1.png", Asked(right, "DELETE"));
    }

    [Theory]
    [InlineData("{{baseUrl}}/pets/{{id}}?q={{q}}", null, "{{baseUrl}}/pets/1?q={{q}}")]
    [InlineData("http://{{host}}/pets/{{id}}", null, "http://{{host}}/pets/1")]
    [InlineData("/pets/{{id}}/{{env:NOBODY_HAS_THIS}}", "http://h", "http://h/pets/1/{{env:NOBODY_HAS_THIS}}")]
    [InlineData("pets/{{id}}", "http://h/", "http://h/pets/1")]
    public void Only_the_path_is_filled_in(string address, string? baseUrl, string expected)
    {
        var op = new DriftOperation { Name = "x", Method = "GET", UrlTemplate = address, BaseUrlTemplate = baseUrl };
        Assert.Equal(expected, EnvironmentDriftRunner.ResolveOperationUrl(op, new DriftSideConfig { Name = "L" }, _ => null));
    }
}
