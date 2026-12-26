using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Characters and line breaks written as escapes in a pasted curl command arrive as they were.</summary>
public class CurlEscapeTests
{
    private static ParsedRequest Read(string command) => CurlParser.Parse(command);

    [Theory]
    [InlineData(@"hi \ud83d\ude00", "hi \U0001F600")]
    [InlineData(@"\uD83D\uDE00\ud83d\ude01!", "\U0001F600\U0001F601!")]
    [InlineData(@"\U0001F600", "\U0001F600")]
    [InlineData(@"\u00e9 \u20ac", "\u00e9 \u20ac")]
    [InlineData(@"\xc3\xa9", "\u00e9")]
    [InlineData(@"\ufffd", "\uFFFD")]
    public void A_character_written_as_an_escape_is_that_character(string escaped, string expected)
    {
        var request = Read($"curl https://a.test -d $'{escaped}'");
        Assert.Equal(expected, request.Body);
        Assert.Empty(request.Warnings);
    }

    [Theory]
    [InlineData(@"a\ud83db", "a\uFFFDb")]
    [InlineData(@"\ude00\ud83d", "\uFFFD\uFFFD")]
    [InlineData(@"a\U00110000b", "a\uFFFDb")]
    [InlineData(@"a\UFFFFFFFFb", "a\uFFFDb")]
    [InlineData(@"a\xffb", "a\uFFFDb")]
    public void One_that_is_no_whole_character_is_replaced_with_a_warning(string escaped, string expected)
    {
        var request = Read($"curl https://a.test -d $'{escaped}'");
        Assert.Equal(expected, request.Body);
        Assert.Equal([CurlParser.BrokenCharacter], request.Warnings);
    }

    [Theory]
    [InlineData("line1^\n\nline2", "line1\nline2")]
    [InlineData("line1^\n\n^\n\nline2", "line1\n\nline2")]
    [InlineData("^{^\\^\"a^\\^\":1^\n\n^}", "{\"a\":1\n}")]
    [InlineData("a^\n\ncurl b", "a\ncurl b")]
    [InlineData("a^\nb", "ab")]
    public void A_line_break_in_a_cmd_argument_gains_no_space(string body, string expected)
    {
        string command = $"curl ^\"https://a.test/^\" ^\n  -H ^\"X-A: 1^\" ^\n  --data-raw ^\"{body}^\"";
        foreach (string text in new[] { command, command.Replace("\n", "\r\n") })
        {
            var request = Read(text);
            Assert.Equal("https://a.test/", request.Url);
            Assert.Equal(expected, request.Body!.Replace("\r\n", "\n"));
            Assert.Equal("1", request.Headers.Single(h => h.Key == "X-A").Value);
        }
    }

    [Fact]
    public void A_line_that_goes_on_outside_the_quotes_still_separates_two_arguments() =>
        Assert.Equal(["curl", "https://a.test/", "-H", "X-A: 1"], CurlParser.Tokenize("curl ^\"https://a.test/^\"^\n-H ^\"X-A: 1^\""));
}
