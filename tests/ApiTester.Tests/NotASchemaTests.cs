using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What is no JSON Schema accepts nothing, instead of everything.</summary>
public class NotASchemaTests
{
    private static string? Error(string schema, string value = """{"id":1,"tags":["a"]}""")
    {
        using var doc = JsonDocument.Parse(value);
        return JsonSchemaCheck.FirstError(schema, doc.RootElement);
    }

    [Theory]
    [InlineData("[]", "$: []")]
    [InlineData("\"x\"", "$: \"x\"")]
    [InlineData("5", "$: 5")]
    [InlineData("null", "$: null")]
    [InlineData("""{"properties":{"id":"integer"}}""", "$.id: \"integer\"")]   // a shorthand that JSON Schema does not have
    [InlineData("""{"properties":{"tags":{"items":"string"}}}""", "$.tags[0]: \"string\"")]
    [InlineData("""{"allOf":[{"type":"object"},7]}""", "$: 7")]
    [InlineData("""{"$ref":"#/definitions/a","definitions":{"a":["x"]}}""", "$: [\"x\"]")]
    public void It_is_named(string schema, string what) =>
        Assert.Equal($"at {what} is not a schema (an object, true or false)", Error(schema));

    [Theory]
    [InlineData("{}")]
    [InlineData("true")]
    [InlineData("""{"type":"object"}""")]
    [InlineData("""{"properties":{"id":true,"tags":{"type":"array"}}}""")]
    [InlineData("""{"properties":{"id":null}}""")]   // "id:" with nothing after it, in a YAML document
    [InlineData("""{"additionalProperties":true}""")]
    [InlineData("""{"properties":{"tags":{"items":[{"type":"string"}]}}}""")]
    [InlineData("""{"properties":{"other":"integer"}}""")]   // never reached
    public void A_schema_checks_as_before(string schema) => Assert.Null(Error(schema));

    [Fact]
    public void An_assertion_fails_on_one()
    {
        var rule = new AssertionRule { Target = AssertTarget.Body, Path = "$", Op = AssertOp.MatchesSchema, Value = "[]" };
        var answer = new ApiResponse { StatusCode = 200, Body = "{}"u8.ToArray(), ContentType = "application/json" };
        var result = Assert.Single(AssertionEvaluator.Evaluate([rule], answer));
        Assert.False(result.Passed);
        Assert.Contains("not a schema", result.Actual);
    }

    /// <summary>The address of another document can hold the key it is read with.</summary>
    [Fact]
    public void A_token_in_the_address_of_another_is_not_shown()
    {
        const string schema = """{"$ref":"https://specs.example/shared.json?token=SYNTHTOKEN1#/x"}""";
        var rule = new AssertionRule { Target = AssertTarget.Body, Path = "$", Op = AssertOp.MatchesSchema, Value = schema };
        var answer = new ApiResponse { StatusCode = 200, Body = "{}"u8.ToArray(), ContentType = "application/json" };
        var result = Assert.Single(AssertionEvaluator.Evaluate([rule], answer));
        Assert.Contains("does not point into this schema", result.Actual);
        Assert.Contains("specs.example/shared.json", result.Description);
        Assert.DoesNotContain("SYNTH", result.ToString());
    }
}
