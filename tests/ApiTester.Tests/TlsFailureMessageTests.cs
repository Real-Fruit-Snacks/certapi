using System.IO;
using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The common mTLS failures say what is wrong and what to do about it.</summary>
public class TlsFailureMessageTests
{
    private static Task<ApiResponse> Get(string url, TransportOptions? transport = null) =>
        new ApiClient().SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = url }, null, transport: transport);

    [Theory]
    [InlineData(MockTlsDefect.Expired, "it expired on ")]
    [InlineData(MockTlsDefect.WrongHost, "it was not issued for 127.0.0.1")]
    [InlineData(MockTlsDefect.SelfSigned, "it is self-signed")]
    public async Task An_untrusted_server_certificate_is_explained(MockTlsDefect defect, string why)
    {
        string dir = Directory.CreateTempSubdirectory("certapi-tlsmsg-").FullName;
        using var certificate = MockCertificates.Generate(MockTlsMode.Https, dir, defect).ServerCertificate!;
        Directory.Delete(dir, recursive: true);
        await using var mock = MockServer.Start(0, MockTlsMode.Https, certificate);

        var response = await Get($"https://127.0.0.1:{mock.Port}/");

        Assert.Equal(ApiErrorKind.ServerCertificateUntrusted, response.Error!.Kind);
        Assert.Contains(why, response.Error.Message);
        Assert.Contains("certapi tls 127.0.0.1", response.Error.Message);
        Assert.Contains("certapi trust add", response.Error.Message);
        // Another root vouches for neither a name nor a date, and each of these is wrong in one of them.
        Assert.DoesNotContain("--ca-file", response.Error.Message);
        Assert.DoesNotContain("Callback", response.Error.Message);
    }

    [Fact]
    public async Task An_unknown_issuer_is_named()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Somewhere Else CA");
        using var server = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        await using var mock = MockServer.Start(0, MockTlsMode.Https, server);

        var response = await Get($"https://localhost:{mock.Port}/");

        Assert.Contains("Somewhere Else CA", response.Error!.Message);
        Assert.DoesNotContain("expired", response.Error.Message);
        Assert.DoesNotContain("not issued for", response.Error.Message);
    }

    [Theory]
    [InlineData(TlsFloor.Default)]
    [InlineData(TlsFloor.Tls13)]
    public async Task A_server_that_wanted_a_client_certificate_is_named_as_the_cause(TlsFloor floor)
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("CA");
        using var server = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var client = SelfSignedCertificateFactory.CreateSignedCertificate("Client", ca, false, true);
        await using var site = await LoopbackMtlsServer.StartAsync(server, client.Thumbprint!);

        var response = await Get(site.BaseUrl, new TransportOptions { IgnoreServerCertificateErrors = true, MinTls = floor });

        Assert.Contains("asked for a client certificate", response.Error!.Message);
        Assert.Contains("--cert-file", response.Error.Message);
    }

    [Fact]
    public async Task A_connection_that_just_breaks_reports_the_cause_and_no_certificate()
    {
        await using var site = new RawHttpServer(_ => "");

        var response = await Get(site.BaseUrl + "/");

        Assert.NotEqual("An error occurred while sending the request.", response.Error!.Message);
        Assert.StartsWith("An error occurred while sending the request: ", response.Error.Message);
        Assert.DoesNotContain("certificate", response.Error.Message);
    }
}
