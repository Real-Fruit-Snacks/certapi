using System.Net;
using ApiTester.Cli;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>token: a pin counts for its own host only, an empty token is none, and an inspection is allowed
/// in safe mode.</summary>
public sealed class TokenHostsAndAnswersTests
{
    [Theory]
    [InlineData(true, true, 0)]
    [InlineData(true, false, 1)]
    [InlineData(false, true, 1)]
    public void In_the_device_grant_each_host_needs_its_own_pin(bool pinDeviceHost, bool pinTokenHost, int exit)
    {
        using var certificate = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("localhost", ["localhost"], [IPAddress.Loopback]);
        using var device = Peer.Http("application/json",
            """{"device_code":"d","user_code":"U","verification_uri":"https://example.test/go","interval":0,"expires_in":60}""", tls: certificate);
        using var token = Peer.Http("application/json", """{"access_token":"AT-DEV","token_type":"Bearer"}""", tls: certificate);
        using var folder = new CliFolder();
        var state = new AppState();
        if (pinDeviceHost) TrustService.Trust(state, "localhost", certificate.Thumbprint, certificate.Subject, PinKind.Leaf);
        if (pinTokenHost) TrustService.Trust(state, "127.0.0.1", certificate.Thumbprint, certificate.Subject, PinKind.Leaf);
        state.SaveTo(folder.Workspace);

        var r = folder.Run("token", "--grant", "device", "--client-id", "app", "--no-proxy",
            "--device-url", $"https://localhost:{device.Port}/device", "--token-url", $"https://127.0.0.1:{token.Port}/token");

        Assert.True(r.Code == exit, r.Err);
        Assert.Equal(exit == 0, r.Out.Contains("AT-DEV"));
        if (exit != 0) Assert.Contains("certificate is not trusted", r.Err);
    }

    [Theory]
    [InlineData("""{"access_token":""}""")]
    [InlineData("""{"token_type":"Bearer"}""")]
    public async Task An_answer_without_a_token_is_a_failure(string answer)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", answer, "Content-Type: application/json"));
        using var folder = new CliFolder();
        var r = folder.Run("token", "--token-url", server.BaseUrl + "/token", "--client-id", "app", "--client-secret", "s");
        Assert.Equal(ExitCodes.Failure, r.Code);
        Assert.Equal("", r.Out);
        Assert.Contains("did not return an access_token", r.Err);
    }

    [Fact]
    public async Task Safe_mode_lets_a_token_be_inspected_and_none_be_fetched()
    {
        const string jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbm4ifQ.";
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", """{"access_token":"x"}"""));
        using var folder = new CliFolder();
        var r = folder.Run("token", "--safe-mode", "inspect", jwt);
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("ann", r.Out);
        r = folder.Run("token", "--safe-mode", "--token-url", server.BaseUrl + "/token", "--client-id", "app", "--client-secret", "s");
        Assert.Equal(ExitCodes.Usage, r.Code);
        Assert.Empty(server.Requests);
    }
}
