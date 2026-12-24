using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What an OpenAPI document says about an answer: a reference can lead anywhere in the
/// document, and a writeOnly property is required in a request only.</summary>
public class OpenApiReferenceAndWriteOnlyTests
{
    /// <summary>The response schema of <c>GET /a</c>, as an imported request and as <c>call</c> carry it.</summary>
    private static string[] Schemas(string response, string schemas = "{}", string more = "")
    {
        string document = Document(response, schemas, more);
        var request = OpenApiImporter.Parse(document).Folders.Single().Requests.Single(r => r.Url == "/a");
        return [request.Assertions.Single(a => a.Op == AssertOp.MatchesSchema).Value,
                OpenApiImporter.FindOperation(document, "GET /a")!.ResponseSchemas["200"]!];
    }

    private static string Document(string response, string schemas = "{}", string more = "", string server = "http://127.0.0.1:9") => $$"""
        { "openapi": "3.0.3", "info": { "title": "t", "version": "1" }, "servers": [ { "url": "{{server}}" } ],
          "paths": { "/a": { "get": { "operationId": "getA", "responses": { "200": { "description": "ok",
            "content": { "application/json": { "schema": {{response}} } } } } } }{{more}} },
          "components": { "schemas": {{schemas}},
            "responses": { "Shared": { "description": "ok", "content": { "application/json": { "schema": { "type": "object", "required": ["id"] } } } } } } }
        """;

    private static string? Error(string schema, string json)
    {
        using var doc = JsonDocument.Parse(json);
        return JsonSchemaCheck.FirstError(schema, doc.RootElement);
    }

    private static void Accepts(string[] schemas, params string[] answers)
    {
        foreach (string schema in schemas)
            foreach (string answer in answers) Assert.Null(Error(schema, answer));
    }

    private static void Rejects(string[] schemas, params string[] answers)
    {
        foreach (string schema in schemas)
            foreach (string answer in answers) Assert.NotNull(Error(schema, answer));
    }

    private const string Items = """
        , "/items/{id}": { "get": { "responses": { "200": { "description": "ok", "content": { "application/json": { "schema":
            { "type": "object", "required": ["id"], "properties": { "id": { "type": "integer" },
              "parent": { "$ref": "#/paths/~1items~1%7Bid%7D/get/responses/200/content/application~1json/schema" } } } } } } },
            "parameters": [ { "name": "id", "in": "path", "schema": { "type": "integer" } } ] } }
        """;

    [Theory]
    [InlineData("#/paths/~1items~1%7Bid%7D/get/responses/200/content/application~1json/schema")]
    [InlineData("#/paths/~1items~1{id}/get/responses/200/content/application~1json/schema")]
    public void A_reference_into_paths_is_followed_and_one_back_to_itself_ends(string reference)
    {
        string[] schemas = Schemas($$"""{ "$ref": "{{reference}}" }""", more: Items);

        Accepts(schemas, """{ "id": 1 }""", """{ "id": 1, "parent": { "id": 2, "parent": { "id": 3 } } }""");
        Rejects(schemas, """{ "id": "1" }""", """{ "id": 1, "parent": { "id": 2, "parent": { "id": "x" } } }""");
    }

    [Fact]
    public void References_into_responses_lists_and_the_inside_of_a_shared_schema_are_followed()
    {
        string[] response = Schemas("""{ "$ref": "#/components/responses/Shared/content/application~1json/schema" }""");
        Accepts(response, """{ "id": 1 }""");
        Rejects(response, "{}");

        string[] inside = Schemas("""{ "type": "array", "items": { "$ref": "#/components/schemas/User/allOf/1/properties/name" } }""",
            """{ "User": { "allOf": [ {}, { "properties": { "name": { "type": "string" } } } ] } }""");
        Accepts(inside, """["x"]""");
        Rejects(inside, "[1]");
    }

    [Fact]
    public void A_reference_that_leads_nowhere_accepts_any_value_and_is_named()
    {
        string response = """
            { "type": "object", "required": ["id"], "properties": { "id": { "type": "integer" }, "other": { "$ref": "other.json#/Thing" },
              "one": { "oneOf": [ { "$ref": "#/components/schemas/Gone" }, { "type": "string" } ] }, "no": { "not": { "$ref": "#/components/schemas/Gone" } } } }
            """;
        string[] schemas = Schemas(response);
        Accepts(schemas, """{ "id": 1, "other": 5, "one": "text", "no": 1 }""");
        Rejects(schemas, """{ "id": "1" }""");

        using var folder = new CliFolder();
        var (code, _, err) = folder.Run("import", "openapi", folder.Write("api.json", Document(response)));
        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("warning: the reference 'other.json#/Thing' leads nowhere in the document", err);
        Assert.Contains("'#/components/schemas/Gone'", err);
    }

    [Fact]
    public void A_schema_keeps_the_definitions_it_brings_along()
    {
        string[] schemas = Schemas("""{ "$defs": { "Id": { "type": "integer" } }, "properties": { "id": { "$ref": "#/$defs/Id" }, "next": { "$ref": "#" } } }""");
        Accepts(schemas, """{ "id": 1, "next": { "id": 2 } }""");
        Rejects(schemas, """{ "id": "1" }""", """{ "next": { "id": "2" } }""");
        Assert.Empty(OpenApiImporter.Parse(Document("""{ "$defs": { "Id": {} }, "items": { "$ref": "#/$defs/Id" } }""")).Warnings);
    }

    [Fact]
    public void A_required_writeOnly_property_is_not_demanded_of_an_answer()
    {
        string[] own = Schemas("""{ "type": "object", "required": ["ok", "password"], "properties": { "ok": { "type": "integer" }, "password": { "type": "string", "writeOnly": true } } }""");
        Accepts(own, """{ "ok": 1 }""", """{ "ok": 1, "password": "still allowed" }""");
        Rejects(own, "{}", """{ "ok": 1, "password": 5 }""");

        string[] byReference = Schemas("""{ "type": "array", "items": { "$ref": "#/components/schemas/User" } }""", """
            { "User": { "required": ["ok", "password", "pin"], "properties": { "password": { "$ref": "#/components/schemas/Secret" },
                        "pin": { "allOf": [ { "$ref": "#/components/schemas/Secret" } ] } } }, "Secret": { "type": "string", "writeOnly": true } }
            """);
        Accepts(byReference, """[{ "ok": 1 }]""");
        Rejects(byReference, "[{}]");
    }

    [Theory]
    // The requirement and the property stand in different parts of an allOf, either way round.
    [InlineData("""{ "allOf": [ { "$ref": "#/components/schemas/Marked" }, { "required": ["ok", "password"] } ] }""")]
    [InlineData("""{ "allOf": [ { "required": ["ok", "password"] } ], "properties": { "password": { "writeOnly": true } } }""")]
    [InlineData("""{ "allOf": [ { "$ref": "#/components/schemas/Demands" }, { "$ref": "#/components/schemas/Marked" } ] }""")]
    [InlineData("""{ "allOf": [ { "$ref": "#/components/schemas/Through" } ], "properties": { "password": { "writeOnly": true } } }""")]
    [InlineData("""{ "$ref": "#/components/schemas/Demands", "properties": { "password": { "writeOnly": true } } }""")]
    public void The_mark_counts_for_everything_the_schema_is_combined_with(string response)
    {
        string[] schemas = Schemas($$"""{ "type": "object", "properties": { "a": {{response}}, "b": { "$ref": "#/components/schemas/Demands" } } }""", """
            { "Marked": { "properties": { "password": { "writeOnly": true } } }, "Demands": { "required": ["ok", "password"] },
              "Through": { "allOf": [ { "$ref": "#/components/schemas/Demands" } ] } }
            """);
        Accepts(schemas, """{ "a": { "ok": 1 } }""");
        Rejects(schemas, """{ "a": {} }""");
        // Where nothing marks the property, it is still required.
        Rejects(schemas, """{ "b": { "ok": 1 } }""");
    }

    [Fact]
    public void The_mark_does_not_reach_a_property_of_another_object()
    {
        string[] schemas = Schemas("""{ "properties": { "code": { "writeOnly": true }, "child": { "required": ["code"] } } }""");
        Rejects(schemas, """{ "child": {} }""");
    }

    [Fact]
    public void An_alternative_that_asks_for_less_does_not_make_an_answer_match_twice()
    {
        string[] schemas = Schemas("""{ "oneOf": [ { "$ref": "#/components/schemas/User" }, { "$ref": "#/components/schemas/Admin" } ] }""", """
            { "User": { "required": ["name", "password"], "properties": { "password": { "writeOnly": true } } }, "Admin": { "required": ["name", "role"] } }
            """);
        Accepts(schemas, """{ "name": "n" }""", """{ "name": "n", "role": "r" }""");
        Rejects(schemas, "{}");
    }

    [Fact]
    public async Task Call_run_and_diff_env_pass_a_correct_answer()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{\"id\":1}", "Content-Type: application/json"));
        using var folder = new CliFolder();
        string api = folder.Write("api.json", Document("""{ "$ref": "#/paths/~1u/get/responses/200/content/application~1json/schema" }""", more: """
            , "/u": { "get": { "responses": { "200": { "description": "ok", "content": { "application/json": { "schema":
                { "type": "object", "required": ["id", "password"], "properties": { "password": { "writeOnly": true } } } } } } } } }
            """, server: server.BaseUrl));

        await Task.Run(() =>
        {
            var (code, text, err) = folder.Run("call", api, "getA");
            Assert.True(code == ExitCodes.Ok, text + err);

            Assert.Equal(ExitCodes.Ok, folder.Run("import", "openapi", api).Code);
            (code, text, err) = folder.Run("run", "--all");
            Assert.True(code == ExitCodes.Ok, text + err);

            (code, text, err) = folder.Run("diff-env", "--openapi", api, "--left-url", server.BaseUrl, "--right-url", server.BaseUrl, "--fail-on", "breaking");
            Assert.True(code == ExitCodes.Ok, text + err);
        });
    }

    [Fact]
    public void Twin_follows_the_references_and_leaves_the_password_out()
    {
        using var engine = new DigitalTwinEngine();
        engine.LoadOpenApiJson(Document("""{ "$ref": "#/paths/~1u/get/responses/200/content/application~1json/schema" }""",
            """{ "User": { "properties": { "name": { "type": "string" }, "password": { "type": "string", "writeOnly": true } } } }""", """
            , "/u": { "get": { "responses": { "200": { "description": "ok", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/User" } } } } } } },
              "/s": { "get": { "responses": { "200": { "$ref": "#/paths/~1u/get/responses/200" } } } }
            """));
        foreach (string path in new[] { "/a", "/u", "/s" })
            Assert.Equal("""{"name":"sample"}""", Encoding.UTF8.GetString(engine.Handle("GET", path, ReadOnlySpan<byte>.Empty)!.Body));
    }

    [Fact]
    public void An_exported_client_keeps_two_places_that_both_end_in_schema_apart()
    {
        static string Answer(string field) =>
            $$$"""{ "description": "ok", "content": { "application/json": { "schema": { "type": "object", "properties": { "{{{field}}}": { "type": "string" } } } } } }""";
        using var folder = new CliFolder();
        string api = folder.Write("api.json", Document("""
            { "type": "object", "properties": { "x": { "$ref": "#/components/responses/One/content/application~1json/schema" },
                                                "y": { "$ref": "#/components/responses/Two/content/application~1json/schema" } } }
            """).Replace("\"responses\": { \"Shared\"", $"\"responses\": {{ \"One\": {Answer("onlyInOne")}, \"Two\": {Answer("onlyInTwo")}, \"Shared\""));
        var (code, text, err) = folder.Run("export", "sdk", "typescript", "--from-openapi", api);
        Assert.True(code == ExitCodes.Ok, err);
        Assert.Contains("onlyInOne", text);
        Assert.Contains("onlyInTwo", text);
    }
}
