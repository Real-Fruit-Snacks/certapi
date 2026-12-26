using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`mcp --redact-pii` and `--redact-regex` look at a JSON number as at a string.</summary>
public class McpNumberRedactionTests
{
    private static readonly McpDlpPolicy Pii = McpDlpPolicy.Create(new McpDlpOptions { RedactPii = true });
    private static readonly McpDlpPolicy Own = McpDlpPolicy.Create(new McpDlpOptions { RedactRegexPatterns = [@"\b77\d{6}\b"] });

    [Theory]
    [InlineData("4111111111111111")]        // Visa
    [InlineData("4.111111111111111E15")]    // the same, as a spreadsheet writes it
    [InlineData("4111111111111111.0")]
    [InlineData("5555555555554444")]        // Mastercard
    [InlineData("2223003122003222")]        // Mastercard, the newer range
    [InlineData("378282246310005")]         // American Express
    [InlineData("30569309025904")]          // Diners Club
    [InlineData("6011111111111117")]        // Discover
    [InlineData("4222222222222")]           // 13 digits
    public void A_card_number_is_hidden(string number)
    {
        Assert.Equal("""{"card":"[REDACTED_CC]"}""", Pii.RedactOutput($$"""{"card":{{number}}}"""));
        Assert.Equal("""{"cards":[1,"[REDACTED_CC]"]}""", Pii.RedactOutput($$"""{"cards":[1,{{number}}]}"""));
        // The body of an answer, which a tool returns as a string.
        Assert.DoesNotContain(number, Pii.RedactOutput(JsonSerializer.Serialize(new { body = $$"""{"card":{{number}}}""" })));
    }

    [Theory]
    [InlineData("200")]
    [InlineData("4111111111111112")]        // fails the checksum
    [InlineData("1735128000007")]           // milliseconds: 13 digits that pass it
    [InlineData("1735128000000009")]        // microseconds
    [InlineData("1735128000000000007")]     // nanoseconds
    [InlineData("20251225103006")]          // a date and a time: 14 digits
    [InlineData("2025122510300006")]        // 16 of them
    [InlineData("0.4111111111111111")]      // a fraction
    [InlineData("1e40")]
    [InlineData("-1")]
    public void Any_other_number_stays_a_number(string number)
    {
        string payload = $$"""{"value":{{number}},"list":[{{number}}],"ok":true,"none":null}""";
        Assert.Equal(payload, Pii.RedactOutput(payload));
    }

    [Fact]
    public void The_numbers_above_that_pass_the_checksum_do()
    {
        foreach (string number in new[] { "1735128000007", "1735128000000009", "1735128000000000007", "20251225103006", "2025122510300006" })
            Assert.True(McpDlpPolicy.PassesLuhn(number), number);
    }

    [Theory]
    [InlineData("77123456", true)]
    [InlineData("7.7123456e7", true)]
    [InlineData("771234567", false)]
    [InlineData("200", false)]
    public void A_pattern_of_ones_own_is_looked_for_in_numbers(string number, bool hidden) =>
        Assert.Equal(hidden ? """{"emp":"[REDACTED_CUSTOM]","list":["[REDACTED_CUSTOM]"]}""" : $$"""{"emp":{{number}},"list":[{{number}}]}""",
            Own.RedactOutput($$"""{"emp":{{number}},"list":[{{number}}]}"""));

    [Theory]
    [InlineData("""{"name":"X-Api-Key","value":12345}""", """{"name":"X-Api-Key","value":"[REDACTED]"}""")]
    [InlineData("""{"name":"X-Count","value":12345}""", """{"name":"X-Count","value":12345}""")]
    [InlineData("""{"password":12345}""", """{"password":"[REDACTED]"}""")]
    public void A_number_under_the_name_of_a_credential_is_one(string payload, string shown) =>
        Assert.Equal(shown, Pii.RedactOutput(payload));
}
