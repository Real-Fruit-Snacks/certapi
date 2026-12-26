using ApiTester.Cli;

namespace ApiTester.Tests;

[CollectionDefinition(nameof(SecondCtrlCTests), DisableParallelization = true)]
public sealed class SecondCtrlCCollection { }

/// <summary>Whether a second Ctrl+C ends the process is one setting for all of it, and every command that
/// starts writes it, so this runs while no other test does.</summary>
[Collection(nameof(SecondCtrlCTests))]
public class SecondCtrlCTests
{
    [Theory]
    [InlineData("@-", true)]
    [InlineData("query { ok }", false)]
    public async Task A_second_one_ends_a_query_that_is_read_from_the_input(string query, bool ends)
    {
        bool? during = null;
        await using var site = new RawHttpServer(_ =>
        {
            during = CliApp.SecondCtrlCQuits;
            return RawHttpServer.Response(200, "OK", """{"data":{"ok":true}}""");
        });
        using var typed = new StringReader("query { ok }");
        var output = new StringWriter();

        int code = CliApp.Run(["graphql", "query", site.BaseUrl + "/graphql", query], typed, output, output, services: new CliServices { UserConfigPath = null });

        Assert.True(code == 0, output.ToString());
        Assert.Equal(ends, during);
        Assert.False(CliApp.SecondCtrlCQuits);
    }
}
