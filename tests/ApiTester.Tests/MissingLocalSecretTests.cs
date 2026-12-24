using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>In a fresh clone of a folder workspace the secrets are not there. The warning says what the
/// server gets in their place.</summary>
public class MissingLocalSecretTests
{
    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task The_warning_says_what_is_sent_instead()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var folder = new CliFolder();
        folder.Save(
            ("post", new RequestModel { Method = "POST", Path = site.BaseUrl + "/post", Body = "{\"password\":\"PW-A\"}", ContentType = "application/json" }),
            ("get", new RequestModel { Method = "GET", Path = site.BaseUrl + "/get", Headers = [new HeaderRow { Name = "X-Api-Key", Value = "HDR-A" }] }));
        Assert.Equal(0, folder.Run("workspace", "export-dir", folder.File("shared"), "--workspace", folder.Workspace).Code);
        File.Delete(folder.File("shared/.env.local"));

        var r = folder.Run("run", "--all", "--workspace", folder.File("shared"), "--no-proxy");

        Assert.Contains("REDACTED", Encoding.UTF8.GetString(site.Requests.Single(q => q.Path == "/post").Body));
        Assert.Equal("", site.Requests.Single(q => q.Path == "/get").Header("X-Api-Key") ?? "");
        Assert.DoesNotContain("is not sent", r.Err);
        Assert.Contains("A header, parameter or sign-in is sent empty without it, and an address or a body with the word REDACTED in its place.", r.Err);
    }
}
