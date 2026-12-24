using System.IO;
using ApiTester.Cli;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A request has one Authorization: the one that was typed, or the sign-in that was asked for.
/// Neither the profile's nor a stored token takes its place.</summary>
public sealed class SendAuthorizationTests
{
    private static RawHttpServer Ok() => new(_ => RawHttpServer.Response(200, "OK", "x"));

    private static List<string> Sent(RawRequest request) =>
        request.Headers.Where(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).ToList();

    [Theory]
    [InlineData("-u", "me:pw")]
    [InlineData("--bearer", "x")]
    public async Task A_typed_header_wins_over_the_options(string option, string value)
    {
        await using var server = Ok();
        Assert.Equal(0, Run(5, "send", server.BaseUrl + "/", option, value, "-H", "authorization: Bearer typed").Code);
        Assert.Equal(["Bearer typed"], Sent(Assert.Single(server.Requests)));
    }

    [Fact]
    public async Task So_it_does_in_a_pasted_curl_command()
    {
        await using var server = Ok();
        Assert.Equal(0, Run(5, "curl", "-s", "-u", "me:pw", "-H", "Authorization: Bearer typed", server.BaseUrl + "/").Code);
        Assert.Equal(["Bearer typed"], Sent(Assert.Single(server.Requests)));
    }

    // Each of these answers for the request by itself. The first request of a digest or Windows sign-in
    // has no Authorization, because the server has not said yet what it wants.
    public static TheoryData<string, string[]> SignIns => new()
    {
        { "", ["--digest", "-u", "bob:pw"] },
        { "", ["--windows-user", "D\\bob", "--windows-password", "pw"] },
        { "", ["--windows-auth"] },
        { "AWS4-HMAC-SHA256", ["--aws-sigv4", "aws:amz:eu-west-1:s3", "-u", "id:secret"] },
        { "HMAC k:", ["--hmac", "s", "--hmac-key-id", "k", "--hmac-sign", "{path}", "--hmac-header", "Authorization: HMAC {keyId}:{signature}"] },
        { "Bearer other", ["-H", "Authorization: Bearer other", "--windows-auth"] },
    };

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task A_stored_token_and_the_profiles_header_stay_out_of_another_sign_in(string expected, string[] signIn)
    {
        await using var server = Ok();
        using var folder = new CliFolder();
        var state = new AppState();
        state.SessionTokens.Add(new SessionToken { Origin = TokenService.OriginOf(server.BaseUrl)!, Token = "STORED", Source = "oauth", CapturedUtc = DateTime.UtcNow });
        state.SaveTo(folder.Workspace);
        string config = folder.Write("p.json", """{"profiles":{"standing":{"headers":{"Authorization":"Bearer STANDING","X-Env":"test"}}}}""");

        var stored = folder.Run(["send", server.BaseUrl + "/", .. signIn]);
        var profile = folder.Run(["--config", config, "--profile", "standing", "send", server.BaseUrl + "/", "--no-auto-token", .. signIn]);

        Assert.True(stored.Code == 0 && profile.Code == 0, stored.Err + profile.Err);
        Assert.DoesNotContain("captured token", stored.Err);
        Assert.Equal(2, server.Requests.Count);
        foreach (var request in server.Requests)
        {
            if (expected.Length == 0) Assert.Empty(Sent(request));
            else Assert.StartsWith(expected, Assert.Single(Sent(request)));
        }
        Assert.Equal("test", server.Requests.Last().Header("X-Env"));
    }

    [Theory]
    [InlineData]
    [InlineData("--hmac", "s", "--hmac-sign", "{path}")]
    [InlineData("--hmac", "s", "--hmac-key-id", "k", "--http-signature", "cavage")]
    public async Task A_signature_in_a_header_of_its_own_goes_beside_the_token(params string[] signing)
    {
        await using var server = Ok();
        using var folder = new CliFolder();
        var state = new AppState();
        state.SessionTokens.Add(new SessionToken { Origin = TokenService.OriginOf(server.BaseUrl)!, Token = "STORED", Source = "oauth", CapturedUtc = DateTime.UtcNow });
        state.SaveTo(folder.Workspace);

        var r = folder.Run(["send", server.BaseUrl + "/", .. signing]);

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(["Bearer STORED"], Sent(Assert.Single(server.Requests)));
    }
}
