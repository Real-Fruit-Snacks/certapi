using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A difference shows the start of a long value. A credential in it is cut then too, and has no closing
/// quote to be found by.</summary>
public class DiffCutValueTests
{
    private static string Added(string json)
    {
        ResponseSnapshot Of(string body) => new(200, [], Encoding.UTF8.GetBytes(body), "application/json");
        var diffs = ResponseDiff.Compare(Of("""{"a":1}"""), Of(json)).Body;
        return Assert.Single(ResponseDiff.WithoutSecrets(diffs, "application/json")).After!;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(150)]
    [InlineData(172)]
    [InlineData(185)]
    public void A_token_that_does_not_fit_is_hidden(int before)
    {
        string note = new('n', before);
        string shown = Added($$$"""{"a":1,"result":{"note":"{{{note}}}","access_token":"SYNTH{{{new string('t', 300)}}}"}}""");

        Assert.DoesNotContain("SYNTH", shown);
        Assert.DoesNotContain("tttt", shown);
        Assert.Contains(note, shown);
        Assert.EndsWith("…", shown);
    }

    [Fact]
    public void A_long_value_that_is_none_stays_readable()
    {
        string shown = Added($$$"""{"a":1,"page":{"text":"{{{new string('t', 300)}}}"}}""");
        Assert.StartsWith("{\"text\":\"tttt", shown.Replace(" ", "").Replace("\n", "").Replace("\r", ""));
        Assert.EndsWith("…", shown);
    }
}
