using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A recording compared with another host: a <c>Location</c> that leads to the host that was asked
/// is the same answer when it leads to the other one there.</summary>
public class ReplayedLocationTests
{
    private static CassetteEntry Redirect(string url, string location, string header = "Location") =>
        new() { Url = url, StatusCode = 302, ResponseHeaders = [new(header, location)] };

    private static List<string> Differences(string url, string recorded, string other, string answered, string header = "Location") =>
        CassetteArchive.CompareWithLive(Redirect(url, recorded, header),
            new ApiResponse { StatusCode = 302, Headers = [new(header, answered)] }, url: other).Differences;

    [Theory]
    [InlineData("https://api.corp/old", "https://api.corp/new?x=1#top", "https://staging.corp/old", "https://staging.corp/new?x=1#top")]
    [InlineData("https://api.corp/old", "https://API.corp:443/new", "http://127.0.0.1:8080/old", "http://127.0.0.1:8080/new")]
    [InlineData("http://127.0.0.1:81/old", "http://127.0.0.1:81", "http://127.0.0.1:82/old", "http://127.0.0.1:82")]
    [InlineData("https://api.corp/old", "//api.corp/new", "https://staging.corp/old", "//staging.corp/new")]
    // to https on the ports of their own
    [InlineData("http://api.corp/old", "https://api.corp/old", "http://staging.corp/old", "https://staging.corp/old")]
    // a base URL with a path of its own
    [InlineData("https://api.corp/old", "https://api.corp/new", "https://gw.corp/api/old", "https://gw.corp/api/new")]
    // a server that names its public address wherever it runs
    [InlineData("https://api.corp/old", "https://api.corp/new", "http://127.0.0.1:8080/old", "https://api.corp/new")]
    // what names no host, or a third one, is the same everywhere
    [InlineData("https://api.corp/old", "/new", "https://staging.corp/old", "/new")]
    [InlineData("https://api.corp/old", "https://login.corp/?back=https://api.corp/old", "https://staging.corp/old", "https://login.corp/?back=https://api.corp/old")]
    [InlineData("https://api.corp/old", "https://api.corp:8443/new", "https://staging.corp/old", "https://api.corp:8443/new")]
    [InlineData("https://api.corp/old", "https://api.corp/new", "https://api.corp/old", "https://api.corp/new")]
    public void A_redirect_to_the_host_that_was_asked_is_the_same_on_the_other_one(string url, string recorded, string other, string answered)
    {
        Assert.Empty(Differences(url, recorded, other, answered));
        Assert.Empty(Differences(url, recorded, other, answered, "Content-Location"));
    }

    [Theory]
    [InlineData("https://api.corp/new", "https://staging.corp/other")]
    [InlineData("https://api.corp/new", "https://elsewhere.corp/new")]
    [InlineData("https://login.corp/", "https://staging.corp/")]
    [InlineData("https://api.corp/new?x=1", "https://staging.corp/new?x=2")]
    public void Any_other_change_is_still_one(string recorded, string answered) =>
        Assert.Contains("Location", Assert.Single(Differences("https://api.corp/old", recorded, "https://staging.corp/old", answered)));

    [Fact]
    public void Two_cassettes_of_different_hosts_agree_on_it_too()
    {
        static CassetteDocument Of(string host) => new() { Entries = { Redirect($"https://{host}/old", $"https://{host}/new") } };

        Assert.True(CassetteArchive.Diff(Of("api.corp"), Of("staging.corp")).Identical);
    }

    [Fact]
    public async Task Replay_with_a_base_url_finds_no_drift_in_a_redirect_on_the_host_itself()
    {
        static string Answer(RawRequest r) => r.Path == "/old"
            ? RawHttpServer.Response(302, "Found", "", $"Location: http://{r.Header("Host")}/new?x=1")
            : RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json");
        await using var recorded = new RawHttpServer(Answer);
        await using var other = new RawHttpServer(Answer);
        using var folder = new CliFolder();
        CassetteArchive.Save(new CassetteDocument { Entries = { Redirect(recorded.BaseUrl + "/old", recorded.BaseUrl + "/new?x=1") } }, folder.File("c.certsnap"));

        var (code, text, err) = folder.Run("cassette", "replay", folder.File("c.certsnap"), "--base-url", other.BaseUrl, "--diff", "--fail-on-diff");

        Assert.True(code == 0, text + err);
        Assert.Equal("/old", Assert.Single(other.Requests).Path);
    }
}
