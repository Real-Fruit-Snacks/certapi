using System.Diagnostics.Tracing;
using System.Text.RegularExpressions;
using ApiTester.Cli;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests.Cli;

public class EventTracingTests
{
    [Theory]
    [InlineData("send https://a --timing")]
    [InlineData("send https://a --TIMING")]
    [InlineData("send https://a -w %{time_total}")]
    [InlineData("send https://a -sw %{time_total}")]
    [InlineData("send https://a --write-out=%{time_total}")]
    [InlineData("--trace send https://a")]
    [InlineData("certs --trace-verbose")]
    [InlineData("serve --trace-file=t.txt")]
    [InlineData("bench https://a --pool")]
    [InlineData("--no-config connections https://a")]
    public void Events_are_on_for_a_command_that_reads_them(string line) =>
        Assert.True(EventTracing.Wanted(line.Split(' ')));

    [Theory]
    [InlineData("curl -s -w '%{time_total}' https://a")]
    [InlineData("curl -s\t-w '%{time_total}' https://a")]
    [InlineData("curl https://a --write-out '%{json}'")]
    [InlineData("curl https://a '-w' '%{time_total}'")]
    [InlineData("curl https://a \"--write-out\" '%{json}'")]
    public void A_whole_curl_command_in_one_argument_is_read_too(string curl) =>
        Assert.True(EventTracing.Wanted(new[] { "curl", curl }));

    [Theory]
    [InlineData("--version")]
    [InlineData("certs --json")]
    [InlineData("send https://a -X POST -d x=1 --follow-redirects")]
    [InlineData("curl -sSL https://www.a")]
    [InlineData("run nightly --workspace w.json")]
    public void Events_stay_off_for_the_rest(string line) =>
        Assert.False(EventTracing.Wanted(line.Split(' ')));

    [Fact]
    public void Only_the_commands_the_rule_knows_create_a_listener()
    {
        // A new user of the events must be added to EventTracing.Wanted, or it fails in the native build.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ApiTester.sln"))) dir = dir.Parent;
        if (dir is null) return;
        string sep = Path.DirectorySeparatorChar.ToString();
        var users = Directory.EnumerateFiles(Path.Combine(dir.FullName, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(sep + "obj" + sep) && !f.Contains(sep + "bin" + sep))
            .Where(f => Regex.IsMatch(File.ReadAllText(f), @"new (NetworkTrace|PhaseTimer|ConnectionInspector)\("))
            .Select(Path.GetFileName).Order(StringComparer.Ordinal);
        Assert.Equal(new[] { "BenchCommand.cs", "CliApp.cs", "ConnectionsCommand.cs", "SendCommand.cs" }, users);
    }

    [Fact]
    public void The_runtime_still_has_the_set_up_method_the_native_build_calls()
    {
        EventTracing.InitializeDefaultEventSources(null);
        Assert.Contains(EventSource.GetSources(), s => s.Name == "System.Runtime");
    }
}
