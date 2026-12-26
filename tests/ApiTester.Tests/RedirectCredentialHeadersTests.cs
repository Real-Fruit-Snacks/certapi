using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A header with a credential in it stays with the origin it was typed for, whatever it is called:
/// a redirect to another one goes without it.</summary>
public sealed class RedirectCredentialHeadersTests
{
    private static readonly string[] Typed =
        ["-H", "Authorization: Bearer A", "-H", "X-Api-Key: KEY", "-H", "X-Amz-Security-Token: S", "-H", "X-Trace-Id: 7", "-H", "Accept: text/plain"];

    [Theory]
    [InlineData("send")]
    [InlineData("curl", "-L")]
    public async Task Another_origin_does_not_get_them(params string[] command)
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        await using var first = new RawHttpServer(_ => RawHttpServer.Response(302, "Found", "", $"Location: {other.BaseUrl}/t"));
        using var folder = new CliFolder();

        var r = folder.Run([.. command, .. Typed, first.BaseUrl + "/"]);

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal("KEY", Assert.Single(first.Requests).Header("X-Api-Key"));
        var redirected = Assert.Single(other.Requests);
        Assert.Null(redirected.Header("Authorization"));
        Assert.Null(redirected.Header("X-Api-Key"));
        Assert.Null(redirected.Header("X-Amz-Security-Token"));
        Assert.Equal("7", redirected.Header("X-Trace-Id"));
        Assert.Equal("text/plain", redirected.Header("Accept"));
    }

    [Theory]
    [InlineData("http://api.test/a", "https://api.test/a", true)]
    [InlineData("https://api.test/a", "http://api.test/a", false)]
    [InlineData("http://api.test/a", "https://www.api.test/a", false)]
    [InlineData("http://api.test:8080/a", "https://api.test/a", false)]
    [InlineData("http://api.test/a", "https://api.test:8443/a", false)]
    public void A_key_goes_along_only_to_the_https_address_of_the_same_server(string from, string to, bool kept)
    {
        List<KeyValuePair<string, string>> headers =
            [new("Authorization", "Bearer A"), new("Cookie", "a=1"), new("Host", "x"), new("X-Api-Key", "KEY"), new("Accept", "*/*")];

        ApiClient.LeaveCredentials(headers, new Uri(from), new Uri(to));

        Assert.Equal(kept ? ["X-Api-Key", "Accept"] : ["Accept"], headers.Select(h => h.Key));
    }

    [Fact]
    public async Task The_same_origin_does_and_the_archive_says_what_was_sent()
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        await using var first = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(302, "Found", "", "Location: /next")
            : RawHttpServer.Response(302, "Found", "", $"Location: {other.BaseUrl}/t"));
        using var folder = new CliFolder();

        Assert.Equal(0, folder.Run(["send", .. Typed, first.BaseUrl + "/", "--har", folder.File("a.har")]).Code);

        Assert.All(first.Requests, r => Assert.Equal("KEY", r.Header("X-Api-Key")));
        var archived = HarReader.ParseFile(folder.File("a.har")).Log.Entries;
        Assert.Equal([true, true, false], archived.Select(e => e.Request.Headers.Any(h => h.Name == "X-Api-Key")));
    }

    /// <summary>A signature is made with the caller's key for whoever the request goes to.</summary>
    [Fact]
    public async Task Another_origin_gets_no_signature_either()
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        await using var first = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(302, "Found", "", "Location: /next")
            : RawHttpServer.Response(302, "Found", "", $"Location: {other.BaseUrl}/t"));
        using var client = new ApiClient();

        var answer = await client.SendAsync(new ApiRequest
        {
            Method = System.Net.Http.HttpMethod.Get, Url = first.BaseUrl + "/", AwsSigV4 = new AwsSigV4Options("AKIASYNTH", "synth-key", "eu-west-1", "execute-api", "synth-session")
        }, null, new TransportOptions { FollowRedirects = true, Proxy = ProxyMode.None });

        Assert.Equal(200, answer.StatusCode);
        Assert.Equal(2, first.Requests.Count);
        Assert.All(first.Requests, r => Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIASYNTH/", r.Header("Authorization")));
        var redirected = Assert.Single(other.Requests);
        Assert.DoesNotContain(redirected.Headers, h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) || h.Key.StartsWith("X-Amz-", StringComparison.OrdinalIgnoreCase));
    }
}
