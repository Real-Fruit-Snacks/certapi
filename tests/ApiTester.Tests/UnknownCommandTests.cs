namespace ApiTester.Tests;

/// <summary>A mistyped command is answered in a line, not with the overview of all of them.</summary>
public sealed class UnknownCommandTests
{
    [Theory]
    [InlineData("sned", "send")]
    [InlineData("Dotcor", "doctor")]
    [InlineData("casette", "cassette")]
    [InlineData("frobnicate", null)]
    [InlineData("xx", null)]
    public void It_names_the_one_that_was_probably_meant(string typed, string? meant)
    {
        using var folder = new CliFolder();
        foreach (var r in new[] { folder.Run(typed, "--no-config"), folder.RunWith("", typed, "--no-config") })
        {
            Assert.Equal(2, r.Code);
            Assert.StartsWith($"Unknown command '{typed}'.", r.Err);
            Assert.Equal(meant is not null, r.Err.Contains("Did you mean"));
            if (meant is not null) Assert.Contains($"'{meant}'?", r.Err);
            Assert.Contains("certapi help", r.Err);
            Assert.Single(r.Err.Trim().Split('\n'));
        }
    }
}
