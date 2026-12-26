using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A token whose times are no Unix seconds is still shown, with the number that is wrong in it.</summary>
public class JwtMillisecondsTests
{
    private static string Token(string payload)
    {
        static string Part(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{Part("""{"alg":"HS256"}""")}.{Part(payload)}.{Part("signature")}";
    }

    [Theory]
    [InlineData("exp", "1735128000000", "exp is not a time in seconds: 1735128000000 looks like milliseconds (2024-12-25 12:00:00 UTC)")]
    [InlineData("iat", "1735128000000.5", "iat is not a time in seconds: 1735128000000.5 looks like milliseconds")]
    [InlineData("nbf", "1735128000000000000", "nbf is not a time in seconds: 1735128000000000000")]
    [InlineData("exp", "1e300", "exp is not a time in seconds")]
    [InlineData("exp", "-9999999999999", "exp is not a time in seconds")]
    public void It_is_inspected(string claim, string number, string said)
    {
        var (code, output, error) = Run(10, "token", "inspect", Token($$"""{"sub":"ann","{{claim}}":{{number}}}"""));
        Assert.Equal(0, code);
        Assert.Contains("Subject: ann", output);
        Assert.Contains(said, output);
        Assert.Equal("", error);
    }

    [Theory]
    [InlineData("1735128000", "2024-12-25 12:00:00 UTC")]
    [InlineData("1735128000.75", "2024-12-25 12:00:00 UTC")]
    [InlineData("253402300799", "9999-12-31 23:59:59 UTC")]
    public void Seconds_are_read_as_before(string number, string shown)
    {
        Assert.True(JwtInspector.TryParse(Token($$"""{"exp":{{number}}}"""), out var token, out _));
        string text = JwtInspector.FormatText(token!);
        Assert.Contains("Expires: " + shown, text);
        Assert.DoesNotContain("Warning", text);
    }
}
