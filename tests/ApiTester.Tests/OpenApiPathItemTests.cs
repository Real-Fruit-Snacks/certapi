using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Every operation of an OpenAPI document is imported or named in a warning: those of a path that
/// stands elsewhere in the document (<c>$ref</c>), and those with a method that is not one of the usual.</summary>
public class OpenApiPathItemTests
{
    private const string Document = """
        {
          "openapi": "3.1.0",
          "info": { "title": "t", "version": "1" },
          "servers": [ { "url": "https://a.example" } ],
          "paths": {
            "/plain": { "get": { "responses": { "200": { "description": "ok" } } } },
            "/items/{id}": { "$ref": "#/components/pathItems/item" },
            "/twice": { "$ref": "#/components/pathItems/alias" },
            "/own": { "$ref": "#/components/pathItems/item", "summary": "its own", "get": { "operationId": "ownGet", "responses": { "200": { "description": "ok" } } } },
            "/escaped": { "$ref": "#/paths/~1plain" },
            "/traced": { "trace": { "operationId": "traced", "responses": { "200": { "description": "ok" } } } },
            "/found": { "query": { "responses": { "200": { "description": "ok" } } }, "additionalOperations": { "COPY": { "responses": { "200": { "description": "ok" } } } }, "x-own": { "a": 1 } },
            "/file": { "$ref": "./items.yaml#/item" },
            "/gone": { "$ref": "#/components/pathItems/gone" },
            "/round": { "$ref": "#/components/pathItems/round" }
          },
          "components": { "pathItems": {
            "item": {
              "parameters": [ { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } } ],
              "get": { "operationId": "getItem", "responses": { "200": { "description": "ok" } } },
              "delete": { "operationId": "deleteItem", "responses": { "204": { "description": "gone" } } }
            },
            "alias": { "$ref": "#/components/pathItems/item" },
            "round": { "$ref": "#/components/pathItems/round" }
          } }
        }
        """;

    private static IEnumerable<ParsedRequest> All(ParsedCollection c) => c.Requests.Concat(c.Folders.SelectMany(All));

    [Fact]
    public void An_import_follows_a_path_to_where_it_stands()
    {
        var imported = OpenApiImporter.Parse(Document);

        Assert.Equal(["DELETE /items/{id}", "DELETE /own", "DELETE /twice", "GET /escaped", "GET /items/{id}", "GET /own", "GET /plain", "GET /twice", "TRACE /traced"],
            All(imported).Select(r => $"{r.Method} {new Uri(r.Url.StartsWith("http") ? r.Url : "https://a.example" + r.Url).AbsolutePath.Replace("%7B", "{").Replace("%7D", "}").Replace("{{", "{").Replace("}}", "}")}").Order(StringComparer.Ordinal));
        // What stands beside the $ref is the path's own.
        Assert.Contains(All(imported), r => r.Method == "GET" && r.Name == "ownGet");

        string elsewhere = Assert.Single(imported.Warnings, w => w.Contains("$ref"));
        Assert.Contains("/file (./items.yaml#/item)", elsewhere);
        Assert.Contains("/gone (#/components/pathItems/gone)", elsewhere);
        Assert.Contains("/round", elsewhere);
        string unknown = Assert.Single(imported.Warnings, w => w.Contains("does not know their method"));
        Assert.Contains("QUERY /found", unknown);
        Assert.Contains("COPY /found", unknown);
        Assert.DoesNotContain("X-OWN", unknown);
    }

    [Fact]
    public void Call_finds_and_lists_them_too()
    {
        Assert.Equal("/items/{id}", OpenApiImporter.FindOperation(Document, "deleteItem")!.PathTemplate);
        Assert.Equal("TRACE", OpenApiImporter.FindOperation(Document, "traced")!.Method);
        Assert.Contains(OpenApiImporter.ListOperations(Document), o => o.Contains("/twice"));
    }

    [Theory]
    [InlineData("csharp")]
    [InlineData("typescript")]
    [InlineData("python")]
    public void So_does_a_generated_client(string language)
    {
        var schema = SdkSchemaModel.FromOpenApi(Document);
        Assert.Contains(schema.Operations, o => o.HttpMethod == "DELETE" && o.PathTemplate == "/items/{id}");
        Assert.Contains(language == "python" ? "delete_item" : "deleteItem", SdkGenerator.Generate(language, schema), StringComparison.OrdinalIgnoreCase);
        foreach (string left in new[] { "/file", "/gone", "QUERY /found", "COPY /found", "TRACE /traced" })
            Assert.Contains(schema.Warnings, w => w.StartsWith(left + " is not in the client", StringComparison.Ordinal));
    }

    [Fact]
    public void A_document_without_any_of_that_warns_of_nothing()
    {
        var imported = OpenApiImporter.Parse("""{"swagger":"2.0","info":{"title":"t","version":"1"},"host":"a.example","paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}""");
        Assert.Single(All(imported));
        Assert.Empty(imported.Warnings);
    }

    /// <summary>An address of another document can hold the key it is read with.</summary>
    [Fact]
    public void A_token_in_a_reference_is_not_shown()
    {
        const string elsewhere = "https://specs.example/shared.json?token=SYNTHTOKEN1#/x";
        string document = """
            {"openapi":"3.1.0","info":{"title":"t","version":"1"},"servers":[{"url":"/v1?token=SYNTHTOKEN1"}],"paths":{
              "/away":{"$ref":"ELSEWHERE"},
              "/here":{"get":{"operationId":"here","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"ELSEWHERE"}}}}}}}}}
            """.Replace("ELSEWHERE", elsewhere);
        var warnings = new List<string>();
        warnings.AddRange(OpenApiImporter.Parse(document).Warnings);
        warnings.AddRange(SdkSchemaModel.FromOpenApi(document).Warnings);
        EnvironmentDriftRunner.FromOpenApi(document, null, warnings);
        Assert.Contains(warnings, w => w.Contains("https://specs.example/shared.json"));
        Assert.DoesNotContain(warnings, w => w.Contains("SYNTH"));

        using var folder = new CliFolder();
        var imported = folder.Run("import", "openapi", folder.Write("api.json", document), "--workspace", folder.Workspace);
        Assert.True(imported.Code == 0, imported.Err);
        Assert.DoesNotContain("SYNTH", imported.Out + imported.Err);
    }

    [Fact]
    public void Of_a_path_that_names_another_every_part_counts()
    {
        const string document = """
            {"openapi":"3.1.0","info":{"title":"t","version":"1"},"servers":[{"url":"https://a.example"}],
             "paths":{"/x":{"$ref":"#/components/pathItems/one"}},
             "components":{"pathItems":{
               "one":{"$ref":"#/components/pathItems/two","servers":[{"url":"https://b.example"}],"post":{"operationId":"add","responses":{"201":{"description":"ok"}}}},
               "two":{"servers":[{"url":"https://c.example"}],"get":{"operationId":"read","responses":{"200":{"description":"ok"}}}}}}}
            """;
        Assert.Equal(["GET", "POST"], All(OpenApiImporter.Parse(document)).Select(r => r.Method).Order(StringComparer.Ordinal));
        Assert.Equal("https://b.example", OpenApiImporter.FindOperation(document, "read")!.BaseUrl);
        Assert.Equal("https://b.example", OpenApiImporter.FindOperation(document, "add")!.BaseUrl);
    }
}
