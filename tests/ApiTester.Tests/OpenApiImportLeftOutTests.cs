using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What <c>import openapi</c> makes of path parameters, and what it says about the parts of an
/// operation that a saved request does not get.</summary>
public class OpenApiImportLeftOutTests
{
    private const string Swagger2 = """
        {"swagger":"2.0","info":{"title":"Petstore","version":"1"},"host":"h","basePath":"/v2","schemes":["http"],
         "securityDefinitions":{"api_key":{"type":"apiKey","name":"api_key","in":"header"}},
         "parameters":{"trace":{"name":"X-Trace","in":"header","type":"string"}},
         "paths":{
          "/pet":{"post":{"parameters":[{"in":"body","name":"body","required":true,"schema":{}}],"responses":{"200":{"description":""}}}},
          "/pet/findByStatus":{"parameters":[{"$ref":"#/parameters/trace"}],"get":{"parameters":[{"in":"query","name":"status","required":true,"type":"string"}],"responses":{"200":{"description":""}}}},
          "/pet/{petId}":{"get":{"security":[{"api_key":[]}],"parameters":[{"in":"path","name":"petId","required":true,"type":"string"}],"responses":{"200":{"description":""}}}}}}
        """;

    private const string OpenApi3 = """
        {"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"https://h"}],"security":[{"oauth":[]}],"paths":{
          "/a/{id}/b.{ext}":{"put":{"requestBody":{"content":{"application/json":{}}},"parameters":[{"in":"cookie","name":"sid"}],"responses":{"200":{"description":""}}}},
          "/open":{"get":{"security":[],"responses":{"200":{"description":""}}}}}}
        """;

    private static List<CollectionNode> Import(CliFolder folder, string document, out string err)
    {
        var r = folder.Run("import", "openapi", folder.Write("in.json", document));
        Assert.True(r.Code == 0, r.Err);
        err = r.Err;
        static IEnumerable<CollectionNode> All(CollectionNode n) => n.IsFolder ? n.Children.SelectMany(All) : [n];
        return AppState.LoadFrom(folder.Workspace).Collections.SelectMany(All).ToList();
    }

    [Fact]
    public void What_a_swagger_operation_needs_and_the_request_does_not_have_is_named()
    {
        using var folder = new CliFolder();
        var requests = Import(folder, Swagger2, out string err);
        Assert.Equal("http://h/v2/pet/{{petId}}", requests.Single(r => r.Name.Contains("petId")).Request!.EffectiveUrl());
        Assert.Contains("warning: the query, header and cookie parameters were not imported: X-Trace (GET /pet/findByStatus) and status (GET /pet/findByStatus)", err);
        Assert.Contains("warning: the request bodies were not imported: POST /pet", err);
        Assert.Contains("the document asks for api_key", err);
    }

    [Fact]
    public void The_same_for_an_openapi_3_document()
    {
        using var folder = new CliFolder();
        var requests = Import(folder, OpenApi3, out string err);
        Assert.Contains(requests, r => r.Request!.EffectiveUrl() == "https://h/a/{{id}}/b.{{ext}}");
        Assert.Contains("not imported: sid (PUT /a/{id}/b.{ext})", err);
        Assert.Contains("the request bodies were not imported: PUT /a/{id}/b.{ext}", err);
        Assert.Contains("the document asks for oauth", err);
    }

    [Fact]
    public void A_document_that_is_carried_over_whole_gives_no_warning()
    {
        using var folder = new CliFolder();
        Import(folder, """{"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"https://h"}],"paths":{"/a/{id}":{"get":{"parameters":[{"in":"path","name":"id"}],"responses":{"200":{"description":""}}}}}}""", out string err);
        Assert.DoesNotContain("warning", err);
    }

    [Theory]
    [InlineData("/a/{id}", "/a/{{id}}")]
    [InlineData("/a('{id}')/{b-c}", "/a('{{id}}')/{{b-c}}")]
    [InlineData("/a/{{id}}/{b}", "/a/{{id}}/{b}")]
    [InlineData("/a/{env:PATH}", "/a/{env:PATH}")]
    [InlineData("/a/{$guid}/{}/{x", "/a/{$guid}/{}/{x")]
    [InlineData("/a", "/a")]
    public void Only_a_plain_name_becomes_a_variable(string path, string expected)
    {
        var collection = new ParsedCollection { Name = "c" };
        collection.Requests.Add(new ParsedRequest { Method = "GET", Url = path });
        OpenApiImporter.NameThePathParameters(collection);
        Assert.Equal(expected, collection.Requests[0].Url);
    }

    [Fact]
    public async Task A_path_parameter_is_filled_in_from_the_command_line()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var folder = new CliFolder();
        Import(folder, Swagger2.Replace("\"h\"", $"\"127.0.0.1:{site.Port}\""), out _);
        folder.Run("run", "Petstore", "--var", "petId=7", "--no-proxy");
        Assert.Contains(site.Requests, r => r.Path == "/v2/pet/7");
    }
}
