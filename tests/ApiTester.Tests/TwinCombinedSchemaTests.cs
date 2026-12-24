using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What <c>certapi twin</c> makes up for a schema that is put together from others, leaves its
/// type out, or refers to itself.</summary>
public class TwinCombinedSchemaTests
{
    private const string Schemas = """
        {"Base":{"type":"object","required":["id"],"properties":{"id":{"type":"integer"},"pw":{"type":"string","writeOnly":true}}},
         "Named":{"properties":{"name":{"type":"string"}},"required":["name"]},
         "Cat":{"type":"object","required":["kind"],"properties":{"kind":{"const":"cat"},"lives":{"type":"integer"}}},
         "Dog":{"type":"object","required":["kind"],"properties":{"kind":{"const":"dog"}}},
         "Secret":{"allOf":[{"type":"string"},{"writeOnly":true}]},
         "Node":{"allOf":[{"$ref":"#/components/schemas/Base"},{"properties":{"children":{"items":{"$ref":"#/components/schemas/Node"}},"next":{"$ref":"#/components/schemas/Node"}}}]},
         "Itself":{"allOf":[{"$ref":"#/components/schemas/Itself"},{"$ref":"#/components/schemas/Named"}]},
         "Endless":{"required":["next"],"properties":{"next":{"$ref":"#/components/schemas/Endless"}}}}
        """;

    /// <summary>The twin's answer to a GET whose documented answer has this schema.</summary>
    private static string Answer(string schema, string schemas = Schemas)
    {
        using var twin = new DigitalTwinEngine();
        twin.LoadOpenApiJson("""
            {"openapi":"3.1.0","info":{"title":"t","version":"1"},"components":{"schemas":SCHEMAS},
             "paths":{"/x/{id}":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":ANSWER}}}}}}}}
            """.Replace("SCHEMAS", schemas).Replace("ANSWER", schema));
        return Encoding.UTF8.GetString(twin.Handle("GET", "/x/1", default).Body);
    }

    private static string? Error(string schema, string answer)
    {
        using var json = JsonDocument.Parse(answer);
        return JsonSchemaCheck.FirstError("{\"allOf\":[" + schema + "],\"components\":{\"schemas\":" + Schemas + "}}", json.RootElement);
    }

    private static string Ref(string name) => $$"""{"$ref":"#/components/schemas/{{name}}"}""";

    [Theory]
    // allOf: everything its parts say, without what is never sent back
    [InlineData("""{"allOf":[{"$ref":"#/components/schemas/Base"},{"$ref":"#/components/schemas/Named"}]}""", """{"id":42,"name":"sample"}""")]
    [InlineData("""{"properties":{"own":{"type":"boolean"}},"allOf":[{"$ref":"#/components/schemas/Base"}]}""", """{"own":true,"id":42}""")]
    [InlineData("""{"allOf":[{"type":"string"},{"format":"uuid"},{"enum":["b1a7c5a0-0000-4000-8000-000000000001"]}]}""", "\"b1a7c5a0-0000-4000-8000-000000000001\"")]
    // a property that two parts describe
    [InlineData("""{"allOf":[{"properties":{"a":{"type":"string"}}},{"properties":{"a":{"enum":["x"]}}}]}""", """{"a":"x"}""")]
    // a property whose schema is an allOf around a reference, as many documents write one with a description
    [InlineData("""{"type":"object","properties":{"p":{"allOf":[{"$ref":"#/components/schemas/Named"}],"description":"d"}}}""", """{"p":{"name":"sample"}}""")]
    [InlineData("""{"type":"object","properties":{"s":{"$ref":"#/components/schemas/Secret"},"t":{"type":"integer"}}}""", """{"t":42}""")]
    // oneOf and anyOf: the first choice
    [InlineData("""{"oneOf":[{"$ref":"#/components/schemas/Cat"},{"$ref":"#/components/schemas/Dog"}]}""", """{"kind":"cat","lives":42}""")]
    [InlineData("""{"anyOf":[{"type":"integer"},{"type":"string"}]}""", "42")]
    [InlineData("""{"anyOf":[{"type":"null"},{"type":"string"}]}""", "\"sample\"")]
    // items without a type
    [InlineData("""{"items":{"$ref":"#/components/schemas/Named"}}""", """[{"name":"sample"}]""")]
    [InlineData("""{"type":"object","properties":{"list":{"items":{"type":"integer"}}}}""", """{"list":[42]}""")]
    public void Every_part_of_a_schema_has_its_say(string schema, string answer)
    {
        Assert.Equal(answer, Answer(schema));
        Assert.Null(Error(schema, answer));
    }

    [Fact]
    public void An_example_is_given_as_it_is_and_one_of_a_part_is_completed()
    {
        Assert.Equal("""{"any":"thing"}""", Answer("""{"example":{"any":"thing"},"allOf":[{"$ref":"#/components/schemas/Base"}]}"""));
        Assert.Equal("""{"name":"Rex","id":42}""",
            Answer("""{"allOf":[{"$ref":"#/components/schemas/Base"},{"example":{"name":"Rex","pw":"x"},"properties":{"name":{"type":"string"}}}]}"""));
    }

    [Fact]
    public void A_schema_that_refers_to_itself_ends_in_an_answer_that_fits_it()
    {
        string answer = Answer(Ref("Node"));

        using var json = JsonDocument.Parse(answer);
        Assert.Equal(42, json.RootElement.GetProperty("children")[0].GetProperty("next").GetProperty("id").GetInt32());
        Assert.Null(Error(Ref("Node"), answer));
        Assert.Equal("""{"name":"sample"}""", Answer(Ref("Itself")));
        Assert.StartsWith("""{"next":{"next":""", Answer(Ref("Endless")));   // nothing fits this one, and it ends all the same
    }

    [Fact]
    public void Types_that_all_refer_to_each_other_make_no_endless_answer()
    {
        string properties = string.Join(",", Enumerable.Range(0, 30).Select(i => $"\"p{i}\":{{\"allOf\":[{Ref("T" + i)}]}}"));
        string schemas = "{" + string.Join(",", Enumerable.Range(0, 30).Select(i =>
            $"\"T{i}\":{{\"type\":\"object\",\"properties\":{{\"id\":{{\"type\":\"integer\"}},{properties}}}}}")) + "}";

        string answer = Answer(Ref("T0"), schemas);

        Assert.StartsWith("""{"id":42,"p0":{"id":42,""", answer);
        Assert.InRange(answer.Length, 100, 1_000_000);
    }
}
