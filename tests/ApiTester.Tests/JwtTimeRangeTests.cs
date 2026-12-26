using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A token whose times cannot be dates is still shown, with what is wrong with them.</summary>
public class JwtTimeRangeTests
{
    private static string Token(string payload)
    {
        static string Part(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return Part("""{"alg":"HS256"}""") + "." + Part(payload) + ".c2ln";
    }

    [Theory]
    [InlineData("exp", "1735689600000", "looks like milliseconds (2025-01-01 00:00:00 UTC)")]
    [InlineData("nbf", "1735689600000", "looks like milliseconds (2025-01-01 00:00:00 UTC)")]
    [InlineData("iat", "1735689600000.5", "looks like milliseconds (2025-01-01 00:00:00 UTC)")]
    [InlineData("exp", "9223372036854775807", "is not a time in seconds: 9223372036854775807")]
    [InlineData("exp", "-9223372036854775808", "is not a time in seconds")]
    [InlineData("exp", "1e300", "is not a time in seconds: 1e300")]
    [InlineData("exp", "\"1735689600\"", "is not a time in seconds: 1735689600")]
    [InlineData("nbf", "null", "is not a time in seconds: null")]
    public void A_time_that_is_none_is_shown_as_it_is(string claim, string value, string said)
    {
        string token = Token($$"""{"iss":"https://issuer.example","{{claim}}":{{value}}}""");

        var result = AuthTokenInspector.InspectText(token);
        Assert.Contains(new AuthInspectField("iss", "https://issuer.example"), result.Fields);
        Assert.Contains(new AuthInspectField(claim, value.Trim('"')), result.Fields);
        Assert.Contains(result.Warnings, w => w.StartsWith($"JWT '{claim}' ", StringComparison.Ordinal) && w.Contains(said));
        if (claim == "exp") Assert.DoesNotContain(result.Warnings, w => w.Contains("has no 'exp'"));

        Assert.True(JwtInspector.TryParse(token, out var jwt, out _));
        Assert.False(jwt!.IsExpired());
        Assert.Contains(said, JwtInspector.FormatText(jwt));
    }

    [Fact]
    public void Any_other_time_reads_as_before()
    {
        var result = AuthTokenInspector.InspectText(Token("""{"iat":0,"nbf":1735689600.75,"exp":253402300799}"""));

        Assert.Equal(["1970-01-01T00:00:00.0000000+00:00", "2025-01-01T00:00:00.0000000+00:00", "9999-12-31T23:59:59.0000000+00:00"],
            result.Fields.Where(f => f.Name is "iat" or "nbf" or "exp").Select(f => f.Value));
        Assert.Empty(result.Warnings);
        Assert.Contains("JWT has no 'exp' expiration claim.", AuthTokenInspector.InspectText(Token("{}")).Warnings);
    }
}
