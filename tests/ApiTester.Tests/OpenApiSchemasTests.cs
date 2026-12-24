using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The response schema an imported request carries: what is kept, what is left out, and that
/// cutting a very large one down never makes it reject a response the whole schema accepts.</summary>
public class OpenApiSchemasTests
{
    private static string Import(string schemas, string response = """{ "$ref": "#/components/schemas/A" }""")
    {
        string spec = $$"""
            { "openapi": "3.0.0", "info": { "title": "t", "version": "1" },
              "paths": { "/a": { "get": { "responses": { "200": { "description": "ok",
                "content": { "application/json": { "schema": {{response}} } } } } } } },
              "components": { "schemas": {{schemas}} } }
            """;
        var request = OpenApiImporter.Parse(spec).Folders.Single().Requests.Single();
        return request.Assertions.Single(a => a.Op == AssertOp.MatchesSchema).Value;
    }

    private static string? Error(string schema, string json)
    {
        using var doc = JsonDocument.Parse(json);
        return JsonSchemaCheck.FirstError(schema, doc.RootElement);
    }

    [Fact]
    public void Text_the_check_never_reads_is_left_out_but_properties_with_those_names_stay()
    {
        string schema = Import("""
            { "A": { "type": "object", "description": "LONG", "x-vendor": { "a": 1 }, "example": { "$ref": "#/components/schemas/Unused" },
                     "required": ["description", "x-id"],
                     "properties": { "description": { "type": "string", "description": "LONG" }, "x-id": { "type": "integer", "example": 7 },
                                     "title": { "type": "string" }, "default": { "type": "boolean", "default": true } } },
              "Unused": { "type": "string" } }
            """);
        Assert.DoesNotContain("LONG", schema);
        Assert.DoesNotContain("x-vendor", schema);
        Assert.DoesNotContain("Unused", schema);
        Assert.Null(Error(schema, """{ "description": "d", "x-id": 1, "title": "t", "default": false }"""));
        Assert.Contains("'x-id' is required", Error(schema, """{ "description": "d" }"""));
        Assert.Contains("$.title", Error(schema, """{ "description": "d", "x-id": 1, "title": 5 }"""));
        Assert.Contains("$.default", Error(schema, """{ "description": "d", "x-id": 1, "default": "no" }"""));
    }

    [Fact]
    public void Everything_the_check_reads_is_kept_and_cycles_end()
    {
        string schema = Import("""
            { "A": { "type": "object", "properties": {
                "next": { "$ref": "#/components/schemas/A" }, "kind": { "enum": ["x", "y"] }, "n": { "type": "integer", "minimum": 1, "nullable": true },
                "list": { "type": "array", "maxItems": 2, "items": { "$ref": "#/components/schemas/a~1b" } },
                "one": { "oneOf": [ { "type": "string", "pattern": "^p" }, { "type": "number" } ] },
                "map": { "type": "object", "additionalProperties": { "$ref": "#/components/schemas/a~1b" } } } },
              "a/b": { "type": "string", "maxLength": 3 } }
            """);
        Assert.Null(Error(schema, """{ "next": { "next": { "kind": "x" } }, "n": null, "list": ["abc"], "one": "pq", "map": { "k": "v" } }"""));
        foreach (string bad in new[] { """{ "next": { "next": { "kind": "z" } } }""", """{ "n": 0 }""", """{ "list": ["abcd"] }""",
                                       """{ "list": ["a","b","c"] }""", """{ "one": "q" }""", """{ "map": { "k": "long" } }""" })
            Assert.NotNull(Error(schema, bad));
    }

    [Fact]
    public void Unevaluated_properties_are_looked_at_and_never_make_a_cut_schema_stricter()
    {
        string schemas(int size) => $$"""
            { "A": { "allOf": [ { "$ref": "#/components/schemas/Small" }, { "$ref": "#/components/schemas/Large" } ],
                     "unevaluatedProperties": { "$ref": "#/components/schemas/Extra" } },
              "Small": { "properties": { "s": { "type": "string" } } },
              "Large": { "properties": { "z": { "type": "object", "properties": { "{{new string('p', size)}}": {} } } } },
              "Extra": { "type": "integer" } }
            """;
        string whole = Import(schemas(10)), cut = Import(schemas(OpenApiSchemas.RequestLimit));
        Assert.Null(Error(whole, """{ "s": "a", "z": {}, "other": 1 }"""));
        Assert.Contains("$.other", Error(whole, """{ "s": "a", "z": {}, "other": "b" }"""));
        Assert.Null(Error(cut, """{ "s": "a", "z": {}, "other": 1 }"""));
        Assert.Contains("$.s", Error(cut, """{ "s": 1, "z": {} }"""));
    }

    [Fact]
    public void A_very_large_schema_is_cut_to_the_nearest_levels()
    {
        // Every schema refers to the next, and each is about 2 KB, so the whole chain is far over the limit.
        string schema = Import(Chain(200, 2_000));
        Assert.InRange(Encoding.UTF8.GetByteCount(schema), 1, OpenApiSchemas.RequestLimit + 4_096);
        Assert.Contains("$.next.next.id", Error(schema, """{ "id": 1, "next": { "id": 2, "next": { "id": "three" } } }"""));
        // Far enough down, the schema that would have said so was left out.
        string deep = "{ \"id\": \"no\" }";
        for (int i = 0; i < 40; i++) deep = "{ \"id\": 1, \"next\": " + deep + " }";
        Assert.Null(Error(schema, deep));
    }

    [Fact]
    public void The_first_schema_is_kept_even_when_it_is_over_the_limit_alone()
    {
        string schema = Import(Chain(3, OpenApiSchemas.RequestLimit + 100));
        Assert.Contains("$.id", Error(schema, """{ "id": "text" }"""));
    }

    /// <summary>oneOf, not and if/then/else turn a looser part into a stricter whole. A cut schema
    /// must not use one to reject what the whole schema accepts.</summary>
    [Fact]
    public void Cutting_never_rejects_what_the_whole_schema_accepts()
    {
        string pad = new('p', OpenApiSchemas.RequestLimit);
        string schemas = $$"""
            { "A": { "type": "object", "properties": {
                "one": { "oneOf": [ { "$ref": "#/components/schemas/Text" }, { "$ref": "#/components/schemas/Number" } ] },
                "not": { "not": { "$ref": "#/components/schemas/Text" } },
                "if": { "if": { "$ref": "#/components/schemas/Text" }, "then": { "enum": ["only"] } },
                "all": { "allOf": [ { "$ref": "#/components/schemas/Text" }, { "maxLength": 2 } ] } } },
              "Text": { "type": "string", "pattern": "{{pad}}|." }, "Number": { "type": "number", "enum": [1, 2], "pattern": "{{pad}}" } }
            """;
        using var spec = JsonDocument.Parse("{ \"components\": { \"schemas\": " + schemas + " } }");
        using var response = JsonDocument.Parse("""{ "$ref": "#/components/schemas/A" }""");
        var pool = new OpenApiSchemas(spec.RootElement);
        string whole = pool.Standalone(response.RootElement), cut = pool.Standalone(response.RootElement, OpenApiSchemas.RequestLimit);
        Assert.True(cut.Length < whole.Length / 2, $"{cut.Length} of {whole.Length}");

        foreach (string json in new[] { """{ "one": "text" }""", """{ "one": 1 }""", """{ "not": 5 }""", """{ "if": 5 }""", """{ "if": "only" }""", """{ "all": "ab" }""" })
        {
            Assert.Null(Error(whole, json));
            Assert.Null(Error(cut, json));
        }
        Assert.NotNull(Error(cut, """{ "all": "abc" }"""));   // what sits beside a left-out reference still applies
    }

    [Fact]
    public void A_large_spec_whose_schemas_all_refer_to_each_other_is_not_copied_for_every_request()
    {
        const int n = 1_500;
        var spec = new StringBuilder("{\"openapi\":\"3.0.0\",\"paths\":{");
        for (int i = 0; i < n; i++)
            spec.Append(i == 0 ? "" : ",").Append($"\"/r{i}\":{{\"get\":{{\"responses\":{{\"200\":{{\"content\":{{\"application/json\":{{\"schema\":{{\"$ref\":\"#/components/schemas/S{i}\"}}}}}}}}}}}}}}");
        spec.Append("},\"components\":{\"schemas\":{");
        for (int i = 0; i < n; i++)
            spec.Append(i == 0 ? "" : ",").Append($"\"S{i}\":{{\"type\":\"object\",\"description\":\"{new string('d', 200)}\",\"properties\":{{\"id\":{{\"type\":\"integer\"}},\"next\":{{\"$ref\":\"#/components/schemas/S{(i + 1) % n}\"}}}}}}");
        spec.Append("}}}");

        // Counted in memory, not seconds: a busy machine takes ten times as long over the same work.
        // Importing took minutes when each request carried a copy of the whole document.
        string text = spec.ToString();
        long before = GC.GetAllocatedBytesForCurrentThread();
        var requests = OpenApiImporter.Parse(text).Folders.Single().Requests;
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before, copies = (long)n * text.Length * sizeof(char);
        Assert.True(allocated < copies / 2, $"{allocated:N0} bytes allocated; a copy per request is {copies:N0}");
        Assert.Equal(n, requests.Count);
        Assert.All(requests, r => Assert.InRange(r.Assertions[1].Value.Length, 1, OpenApiSchemas.RequestLimit + 4_096));
    }

    private static string Chain(int count, int padding)
    {
        var sb = new StringBuilder("{");
        for (int i = 0; i < count; i++)
        {
            string name = i == 0 ? "A" : "S" + i, next = "S" + (i + 1) % count;
            sb.Append(i == 0 ? "" : ",").Append($$"""
                "{{name}}": { "type": "object", "properties": { "id": { "type": "integer" }, "tag": { "pattern": "{{new string('p', padding)}}" }, "next": { "$ref": "#/components/schemas/{{next}}" } } }
                """);
        }
        return sb.Append(",\"S0\": {}}").ToString();
    }
}
