using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A browser's archive also lists WebSockets, data: addresses and the files of extensions. They
/// are no requests to send, so they are left out and counted.</summary>
public class HarSocketEntryTests
{
    private static string Har(params string[] urls) => "{\"log\":{\"version\":\"1.2\",\"entries\":[" + string.Join(",", urls.Select(url =>
        $$$"""{"request":{"method":"GET","url":{{{JsonSerializer.Serialize(url)}}},"headers":[]},"response":{"content":{"mimeType":"text/plain","text":"ok"},"status":{{{(url.StartsWith("ws") ? 101 : 200)}}} } }""")) + "]}}";

    private static RawHttpServer Site() => new(_ => RawHttpServer.Response(200, "OK", "ok", "Content-Type: text/plain"));

    [Fact]
    public async Task An_import_leaves_them_out()
    {
        await using var site = Site();
        using var folder = new CliFolder();
        string har = folder.Write("s.har", Har("ws://127.0.0.1/socket", site.BaseUrl + "/page", "data:image/gif;base64,AAAA"));
        var r = folder.Run("import", "har", har);
        Assert.Equal(0, r.Code);
        Assert.Contains("warning: 2 entry(ies) not imported", r.Err);
        Assert.Contains("Imported 1 request ", r.Err);
        Assert.Equal(0, folder.Run("run", "--all", "--no-proxy").Code);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_replay_leaves_them_out_and_keeps_the_numbers_of_the_others(bool diff)
    {
        await using var site = Site();
        using var folder = new CliFolder();
        string har = folder.Write("s.har", Har("wss://127.0.0.1/socket", site.BaseUrl + "/page"));
        string[] args = [.. diff ? new[] { "run", "--diff-har", har } : ["run", har], "--no-proxy"];
        var r = folder.Run(args);
        Assert.Contains("warning: 1 entry(ies) not replayed", r.Err);
        Assert.Contains("entry 2: GET", r.Out);
        Assert.DoesNotContain("entry 1:", r.Out);
        Assert.Equal("/page", Assert.Single(site.Requests).Path);
        if (!diff) Assert.Equal(0, r.Code);
    }

    [Theory]
    [InlineData("import", "har")]
    [InlineData("run")]
    public void An_archive_with_nothing_else_is_an_error(params string[] command)
    {
        using var folder = new CliFolder();
        var r = folder.Run([.. command, folder.Write("s.har", Har("ws://127.0.0.1/socket"))]);
        Assert.Equal(3, r.Code);
        Assert.Contains("no entry of the archive has an http(s) address", r.Err);
    }
}
