using System.Text.Json;

namespace ApiTester.Tests;

/// <summary>`certapi audit` judges the address it was given.</summary>
public class AuditTargetTests
{
    [Fact]
    public async Task A_redirect_is_judged_itself_and_its_target_is_named_and_left_alone()
    {
        await using var site = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(302, "Found", "", "Location: /inside?token=hunter2secret")
            : RawHttpServer.Response(200, "OK", "ok", "X-Content-Type-Options: nosniff", "Content-Security-Policy: default-src 'none'"));

        var text = StreamsKit.Run(5, "audit", site.BaseUrl + "/", "--origin", "https://evil.example");
        var json = StreamsKit.Run(5, "audit", site.BaseUrl + "/", "--json");

        Assert.Contains("(HTTP 302", text.Out);
        Assert.Contains($"It redirects to {site.BaseUrl}/inside", text.Out);
        Assert.Contains("which was not audited", text.Out);
        Assert.DoesNotContain("hunter2secret", text.Out);
        Assert.DoesNotContain("No findings", text.Out);
        Assert.All(site.Requests, r => Assert.Equal("/", r.Path));
        var root = JsonDocument.Parse(json.Out).RootElement;
        Assert.Equal(302, root.GetProperty("baselineStatus").GetInt32());
        Assert.StartsWith(site.BaseUrl + "/inside", root.GetProperty("redirectsTo").GetString());
        Assert.DoesNotContain("hunter2secret", json.Out);
    }

    [Theory]
    [InlineData("example.com/orders")]
    [InlineData("ftp://example.com/")]
    [InlineData("nonsense")]
    public void What_is_not_a_web_address_is_a_usage_error(string target)
    {
        var r = StreamsKit.Run(5, "audit", target);

        Assert.Equal(2, r.Code);
        Assert.Contains($"'{target}' is not an absolute http(s) URL", r.Err);
        Assert.DoesNotContain("Security Audit", r.Out);
    }
}
