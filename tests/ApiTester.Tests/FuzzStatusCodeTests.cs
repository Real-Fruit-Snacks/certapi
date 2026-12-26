namespace ApiTester.Tests;

/// <summary>--match and --hide of `certapi fuzz`.</summary>
public sealed class FuzzStatusCodeTests
{
    private static async Task<((int Code, string Out, string Err) Result, int Sent)> Fuzz(params string[] options)
    {
        await using var server = new RawHttpServer(r => r.Path == "/a" ? RawHttpServer.Response(204, "No Content") : RawHttpServer.Response(403, "Forbidden"));
        using var folder = new CliFolder();
        var r = folder.Run(["fuzz", server.BaseUrl, "-w", folder.Write("w.txt", "/a\n/b\n"), "--no-config", .. options]);
        return (r, server.Requests.Count);
    }

    [Theory]
    [InlineData("--match", "2xx", "/a", "/b")]
    [InlineData("--match", "4XX,500", "/b", "/a")]
    [InlineData("--match", "204", "/a", "/b")]
    [InlineData("--hide", "2xx", "/b", "/a")]
    public async Task A_class_of_codes_can_be_named(string option, string codes, string shown, string hidden)
    {
        var (r, _) = await Fuzz(option, codes);
        Assert.Equal(0, r.Code);
        Assert.Contains(shown, r.Out);
        Assert.DoesNotContain(hidden, r.Out);
    }

    [Theory]
    [InlineData("--match", "ok")]
    [InlineData("--match", "200,20x")]
    [InlineData("--hide", "4")]
    [InlineData("--hide", ",")]
    public async Task What_is_no_code_is_refused_before_anything_is_sent(string option, string codes)
    {
        var (r, sent) = await Fuzz(option, codes);
        Assert.Equal(2, r.Code);
        Assert.Contains(option, r.Err);
        Assert.Equal(0, sent);
    }
}
