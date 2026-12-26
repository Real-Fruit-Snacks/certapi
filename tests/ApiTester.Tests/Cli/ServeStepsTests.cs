using ApiTester.Cli;
using ApiTester.Cli.Commands;

namespace ApiTester.Tests.Cli;

/// <summary>The steps of `serve` that turn options into parts of the gateway, called on their own.</summary>
public class ServeStepsTests
{
    [Fact]
    public void Allowed_hosts_are_read_from_a_comma_separated_list()
    {
        var allow = ServeCommand.AllowedHosts("api.example, *.corp.example ,");
        Assert.Equal(["api.example", "*.corp.example"], allow.Entries);
        Assert.False(allow.AllowsAnyHost);
        Assert.True(ServeCommand.AllowedHosts("*").AllowsAnyHost);
    }

    [Theory]
    [InlineData("", "expects a comma-separated list")]
    [InlineData(" , ", "expects a comma-separated list")]
    [InlineData("https://api.example", "got 'https://api.example'")]
    [InlineData("ok.example,api.example:8443", "got 'api.example:8443'")]
    [InlineData("two words", "got 'two words'")]
    public void An_entry_that_is_no_host_name_is_a_usage_error(string list, string expected) =>
        Assert.Contains(expected, Assert.Throws<CliUsageException>(() => ServeCommand.AllowedHosts(list)).Message);
}
