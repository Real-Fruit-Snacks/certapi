namespace ApiTester.Tests;

/// <summary><c>browse --script</c>: a script that ends with an error is one, not a result of null.</summary>
[Trait("Category", "WindowsOnly")]
public class BrowseScriptErrorTests
{
    private static async Task<(int Code, string Out, string Err)?> Browse(params string[] options)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "<title>t</title><p id=here>x", "Content-Type: text/html"));
        using var folder = new CliFolder();
        var r = folder.Run(["browse", site.BaseUrl + "/", "--no-proxy", "--wait", "0", "--timeout", "60", .. options]);
        return r.Err.Contains("WebView2 Runtime is not installed") ? null : r;
    }

    [Theory]
    [InlineData("noSuch()", "noSuch is not defined")]
    [InlineData("throw new Error('gone wrong')", "gone wrong")]
    [InlineData("let = = 1", "SyntaxError")]
    public async Task A_script_that_fails_is_reported(string script, string says)
    {
        if (await Browse("--script", script) is not { } r) return;
        Assert.Contains("error: the script failed: ", r.Err);
        Assert.Contains(says, r.Err);
        Assert.Equal(1, r.Code);
        Assert.DoesNotContain("null", r.Out);
    }

    [Theory]
    [InlineData("document.title", "\"t\"")]
    [InlineData("({a:[1,2]})", "\"a\"")]
    [InlineData("null", "null")]
    [InlineData("undefined", "null")]
    public async Task One_that_ends_well_prints_its_result(string script, string result)
    {
        if (await Browse("--script", script) is not { } r) return;
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains(result, r.Out);
    }

    [Fact]
    public async Task A_selector_that_cannot_be_read_ends_the_wait_at_once()
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        if (await Browse("--wait-for", "##here") is not { } r) return;
        Assert.Equal(1, r.Code);
        Assert.Contains("is not a valid selector", r.Err);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(50), clock.Elapsed.ToString());
    }
}
