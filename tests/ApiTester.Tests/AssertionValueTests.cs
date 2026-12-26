using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The value of --assert is compared as it was typed, runs of spaces included.</summary>
public class AssertionValueTests
{
    [Theory]
    [InlineData("body m == a  b", "a  b")]
    [InlineData("body m != a  b", "a  b")]
    [InlineData("  body   m   ==   a  b  ", "a  b")]
    [InlineData("header X-Name contains a\tb", "a\tb")]
    [InlineData("body-text contains line1\nline2", "line1\nline2")]
    [InlineData("body-text matches \\d+  x", "\\d+  x")]
    [InlineData("body == == ==  ==", "==  ==")]
    [InlineData("status == 200", "200")]
    [InlineData("body m exists", "")]
    public void The_value_keeps_its_spaces(string expression, string value) => Assert.Equal(value, AssertionParser.Parse(expression).Value);

    [Theory]
    [InlineData("body m == a  b", true)]
    [InlineData("body m != a  b", false)]
    [InlineData("body m == a b", false)]
    public void The_verdict_is_about_the_value_as_typed(string expression, bool passes)
    {
        var response = new ApiResponse { StatusCode = 200, ContentType = "application/json", Body = Encoding.UTF8.GetBytes("""{"m":"a  b"}""") };
        Assert.Equal(passes, Assert.Single(AssertionEvaluator.Evaluate([AssertionParser.Parse(expression)], response)).Passed);
    }

    [Fact]
    public void A_value_that_is_missing_is_still_an_error() =>
        Assert.Contains("missing a value", Assert.Throws<FormatException>(() => AssertionParser.Parse("status ==  ")).Message);
}
