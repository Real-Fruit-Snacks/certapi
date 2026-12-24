using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The numbers of a JSON Schema check are the decimal numbers written in the JSON.</summary>
public class SchemaNumberTests
{
    private static string? Check(string schema, string value)
    {
        using var doc = JsonDocument.Parse(value);
        return JsonSchemaCheck.FirstError(schema, doc.RootElement);
    }

    [Theory]
    [InlineData("294169.09", "0.01")]
    [InlineData("111948.43", "0.01")]
    [InlineData("-294169.09", "0.01")]
    [InlineData("19.99", "0.01")]
    [InlineData("0", "0.01")]
    [InlineData("1e3", "0.1")]
    [InlineData("9007199254740993", "3")]
    [InlineData("1e300", "1e290")]      // beyond a decimal: compared in binary
    [InlineData("3e-40", "1e-40")]
    public void A_multiple_is_one_whatever_its_size(string value, string step) =>
        Assert.Null(Check($$"""{"multipleOf":{{step}}}""", value));

    [Theory]
    [InlineData("294169.095", "0.01")]
    [InlineData("0.001", "0.01")]
    [InlineData("9007199254740993", "2")]
    [InlineData("0.0000000001", "1")]
    [InlineData("3.5e-40", "1e-40")]
    public void What_is_not_a_multiple_is_still_refused(string value, string step) =>
        Assert.Contains("is not a multiple of", Check($$"""{"multipleOf":{{step}}}""", value));

    [Fact]
    public void Two_whole_numbers_that_a_double_cannot_tell_apart_are_two_numbers()
    {
        Assert.Null(Check("""{"uniqueItems":true}""", "[9007199254740992,9007199254740993]"));
        Assert.NotNull(Check("""{"const":9007199254740992}""", "9007199254740993"));
        Assert.NotNull(Check("""{"maximum":9007199254740992}""", "9007199254740993"));
        Assert.Null(Check("""{"exclusiveMinimum":9007199254740992}""", "9007199254740993"));
    }

    [Theory]
    [InlineData("""{"const":1}""", "1.0")]
    [InlineData("""{"exclusiveMinimum":0}""", "1e-40")]
    [InlineData("""{"minimum":1e300}""", "1e301")]
    [InlineData("""{"maximum":0.3}""", "0.3")]
    public void Equal_values_and_bounds_outside_a_decimal_are_judged_as_numbers(string schema, string value) =>
        Assert.Null(Check(schema, value));
}
