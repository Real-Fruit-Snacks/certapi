using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Under --safe-mode, a header that asks the server for a writing method is refused by every
/// command that sends headers of the caller's, and nothing is sent.</summary>
public sealed class SafeModeMethodOverrideTests
{
    private static async Task RefusedAsync(string? saved, params string[] args)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{\"data\":{}}", "Content-Type: application/json"));
        using var dir = new TempDirectory();
        string workspace = dir.At("w.json");
        if (saved is not null) File.WriteAllText(workspace, saved.Replace("{url}", site.BaseUrl));
        var se = new StringWriter();
        int code = CliApp.Run(["--safe-mode", .. args.Select(a => a.Replace("{url}", site.BaseUrl).Replace("{workspace}", workspace)), "--no-config"],
            TextReader.Null, new StringWriter(), se, new MemoryStream(), new CliServices { LiveStatePath = dir.At("live.json"), UserConfigPath = null });
        Assert.Contains("X-HTTP-Method-Override header asks for HTTP DELETE, which is blocked", se.ToString());
        Assert.Equal(2, code);
        Assert.Empty(site.Requests);
    }

    [Theory]
    [InlineData("graphql", "query", "{url}/g", "{a}")]
    [InlineData("graphql", "introspect", "{url}/g")]
    [InlineData("sse", "{url}/s")]
    [InlineData("crawl", "{url}/")]
    [InlineData("diff-env", "--left-url", "{url}", "--right-url", "{url}", "--paths", "x")]
    public Task A_typed_header_is_refused(params string[] args) =>
        RefusedAsync(null, [.. args, "-H", "X-HTTP-Method-Override: DELETE"]);

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public Task Browse_refuses_it_before_it_starts_a_browser() =>
        RefusedAsync(null, "browse", "{url}/", "-H", "X-HTTP-Method-Override: DELETE");

    [Fact]
    public Task A_saved_request_with_such_a_header_is_not_compared() => RefusedAsync(
        """{"Collections":[{"Name":"get","Request":{"Method":"GET","Url":"{url}/a","Headers":[{"Name":"X-HTTP-Method-Override","Value":"DELETE","Enabled":true}]}}]}""",
        "diff-env", "--left-url", "{url}", "--right-url", "{url}", "--workspace", "{workspace}");
}
