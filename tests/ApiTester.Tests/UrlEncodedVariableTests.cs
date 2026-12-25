using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>{{urlencode:name}} fills in a variable percent-encoded, and the importers write it into the form
/// bodies they build: a secret such as ab+cd/ef== would arrive as another one, or bring a field along.</summary>
public class UrlEncodedVariableTests
{
    private const string Secret = "ab+cd/ef==&x=1 é", Encoded = "ab%2Bcd%2Fef%3D%3D%26x%3D1%20%C3%A9";

    [Theory]
    [InlineData("a={{urlencode:s}}", "a=" + Encoded)]
    [InlineData("a={{ URLENCODE: s }}&b={{s}}", "a=" + Encoded + "&b=" + Secret)]
    [InlineData("{{urlencode:env:FROM_ENV}}", "x%26y")]
    [InlineData("{{urlencode:own}}", "the variable of that name")]
    public void The_value_is_encoded(string template, string expected)
    {
        var vars = new Dictionary<string, string> { ["s"] = Secret, ["urlencode:own"] = "the variable of that name" };
        var (result, unresolved) = VariableResolver.Resolve(template, vars, name => name == "FROM_ENV" ? "x&y" : null);
        Assert.Equal(expected, result);
        Assert.Empty(unresolved);
    }

    [Theory]
    [InlineData("{{urlencode:gone}}", "gone")]
    [InlineData("{{urlencode:}}", "urlencode:")]
    [InlineData("{{urlencode:env:GONE}}", "env:GONE")]
    public void One_without_a_value_stays_and_is_named_as_the_user_knows_it(string template, string name)
    {
        var (result, unresolved) = VariableResolver.Resolve(template, new Dictionary<string, string>(), _ => null);
        Assert.Equal(template, result);
        Assert.Equal(name, Assert.Single(unresolved));
    }

    [Fact]
    public void An_environment_variable_behind_it_is_found_in_a_file_somebody_else_wrote() =>
        Assert.Equal("{{env:SECRET}}", Assert.Single(VariableResolver.EnvironmentTokens(["a={{urlencode:env:SECRET}}"])));

    [Theory]
    [InlineData("postman", """
        {"info":{"name":"c","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"item":[{"name":"login","request":{"method":"POST","url":"@/token",
         "body":{"mode":"urlencoded","urlencoded":[{"key":"grant type","value":"client_credentials"},{"key":"client_secret","value":"{{s}}"}]}}}]}
        """)]
    [InlineData("insomnia", """
        {"_type":"export","__export_format":4,"resources":[{"_id":"wrk_1","_type":"workspace","name":"c"},{"_id":"req_1","_type":"request","parentId":"wrk_1","name":"login","method":"POST","url":"@/token",
         "body":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"grant type","value":"client_credentials"},{"name":"client_secret","value":"{{ _.s }}"}]}}]}
        """)]
    [InlineData("curl", "curl @/token -d 'grant%20type=client_credentials' --data-urlencode 'client_secret={{s}}'")]
    public async Task An_imported_form_sends_the_secret_it_was_given(string kind, string source)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var folder = new CliFolder();
        source = source.Replace("@", server.BaseUrl);
        var imported = folder.Run("import", kind, kind == "curl" ? source : folder.Write("source.json", source), "--workspace", folder.Workspace);
        Assert.True(imported.Code == 0, imported.Err);

        var r = folder.Run("run", "--all", "--workspace", folder.Workspace, "--var", "s=" + Secret);
        Assert.True(r.Code == 0, r.Err + r.Out);
        Assert.Equal("grant%20type=client_credentials&client_secret=" + Encoded, Encoding.UTF8.GetString(Assert.Single(server.Requests).Body));
    }

    [Fact]
    public async Task A_bruno_form_does_too()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        using var folder = new CliFolder();
        Directory.CreateDirectory(folder.File("c"));
        folder.Write(Path.Combine("c", "bruno.json"), """{"version":"1","name":"c","type":"collection"}""");
        folder.Write(Path.Combine("c", "login.bru"), $$$"""
            meta {
              name: login
              type: http
            }

            post {
              url: {{{server.BaseUrl}}}/token
              body: formUrlEncoded
              auth: none
            }

            body:form-urlencoded {
              client_secret: {{s}}
            }
            """);
        Assert.Equal(0, folder.Run("import", "bruno", folder.File("c"), "--workspace", folder.Workspace).Code);
        var r = folder.Run("run", "--all", "--workspace", folder.Workspace, "--var", "s=a+b&c");
        Assert.True(r.Code == 0, r.Err + r.Out);
        Assert.Equal("client_secret=a%2Bb%26c", Encoding.UTF8.GetString(Assert.Single(server.Requests).Body));
    }

    [Theory]
    [InlineData("a/b", "/pets/a%2Fb")]
    [InlineData("1", "/pets/1")]
    public async Task Call_encodes_a_variable_in_a_path_parameter(string value, string path)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        string document = folder.Write("api.json", Pets);
        var r = folder.Run("call", document, "removePet", "--server", server.BaseUrl, "--param", "petId={{id}}", "--var", "id=" + value);
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(path, Assert.Single(server.Requests).Path);
    }

    [Theory]
    [InlineData("")]
    [InlineData("..")]
    public async Task Call_refuses_one_that_would_leave_the_path_without_its_value(string value)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        string document = folder.Write("api.json", Pets);
        var r = folder.Run("call", document, "removePet", "--server", server.BaseUrl, "--param", "petId={{id}}", "--var", "id=" + value);
        Assert.Equal(2, r.Code);
        Assert.Contains("--param petId is " + (value.Length == 0 ? "empty" : "'..'"), r.Err);
        Assert.Empty(server.Requests);
    }

    private const string Pets = """
        {"openapi":"3.0.0","paths":{"/pets/{petId}":{"delete":{"operationId":"removePet","parameters":[{"name":"petId","in":"path","required":true,"schema":{"type":"string"}}],
         "responses":{"200":{"description":"ok"}}}}}}
        """;
}
