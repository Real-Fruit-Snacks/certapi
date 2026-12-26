using System.IO;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>audit, guard, map and tui have few connection options of their own; the configuration
/// profile holds for them all the same, and --cert chooses as it does everywhere.</summary>
public sealed class ProfileInSmallCommandsTests
{
    private static RawHttpServer Site() => new(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));

    /// <summary>Nothing listens at the proxy, so what reaches the server went past it.</summary>
    [Theory]
    [InlineData("audit")]
    [InlineData("guard", "--once")]
    [InlineData("map")]
    public async Task They_go_through_the_proxy_of_the_profile(string command, params string[] options)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        string config = folder.Write("c.json", """{"profiles":{"p":{"proxy":"http://127.0.0.1:PORT"}}}""".Replace("PORT", $"{ClosedPort.Number}"));

        folder.Run([command, server.BaseUrl + "/", .. options, "--config", config, "--profile", "p"]);

        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("audit")]
    [InlineData("map")]
    public async Task They_send_the_standing_headers_of_the_profile(string command)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        string config = folder.Write("c.json", """{"profiles":{"p":{"headers":{"X-Team":"blue"}}}}""");

        folder.Run(command, server.BaseUrl + "/", "--config", config, "--profile", "p");

        Assert.NotEmpty(server.Requests);
        Assert.Contains(server.Requests, r => r.Header("X-Team") == "blue");
    }

    /// <summary>Two certificates in a list of the test's own: the store of this PC is not read.</summary>
    [Theory]
    [InlineData("audit", "http://127.0.0.1:9/", "--cert", "svc")]
    [InlineData("audit", "http://127.0.0.1:9/", "--swap-cert", "svc")]
    [InlineData("guard", "http://127.0.0.1:9/", "--once", "--cert", "svc")]
    [InlineData("tui", "http://127.0.0.1:9/", "--once", "--cert", "svc")]
    public void A_name_that_fits_two_certificates_is_refused(params string[] command)
    {
        var r = Run(["svc-test", "svc-prod"], out var opened, command);

        Assert.True(r.Code == 3, r.Code + r.Err);
        Assert.Contains("matches 2 certificates", r.Err);
        Assert.Empty(opened);
    }

    [Theory]
    [InlineData("audit", "http://127.0.0.1:9/", "--cert", "svc")]
    [InlineData("guard", "http://127.0.0.1:9/", "--once", "--cert", "svc")]
    [InlineData("tui", "http://127.0.0.1:9/", "--once", "--cert", "svc")]
    public void Of_a_renewal_the_valid_one_is_taken(params string[] command)
    {
        var r = Run(["svc", "svc"], out var opened, command);

        Assert.DoesNotContain("matches 2", r.Err);
        Assert.Equal("renewed", Assert.Single(opened));
    }

    [Fact]
    public void A_name_that_fits_none_is_a_usage_error()
    {
        var r = Run(["svc-test", "svc-prod"], out _, "audit", "http://127.0.0.1:9/", "--cert", "other");
        Assert.Equal(2, r.Code);
        Assert.Contains("matched no client certificate", r.Err);
    }

    /// <summary>Runs with two certificates of these names: the first has run out, the second is valid.</summary>
    private static (int Code, string Err) Run(string[] names, out List<string> opened, params string[] args)
    {
        using var folder = new CliFolder();
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("CA");
        using var expired = SelfSignedCertificateFactory.CreateSignedCertificate(names[0], ca, false, true);
        using var valid = SelfSignedCertificateFactory.CreateSignedCertificate(names[1], ca, false, true);
        CertificateInfo Info(string name, X509Certificate2 cert, int days) => new()
        {
            Subject = "CN=" + name, Issuer = "CN=CA", Thumbprint = cert.Thumbprint, NotBefore = DateTime.Now.AddDays(-90),
            NotAfter = DateTime.Now.AddDays(days), HasClientAuthEku = true, Certificate = X509CertificateLoader.LoadCertificate(cert.RawData)
        };
        var asked = new List<string>();
        var se = new StringWriter();
        int code = CliApp.Run([.. args, "--no-config"], new StringWriter(), se, services: new CliServices
        {
            WorkingDirectory = Path.GetDirectoryName(folder.Workspace)!, UserConfigPath = null, LiveStatePath = folder.Workspace,
            ListCertificates = _ => [Info(names[0], expired, -5), Info(names[1], valid, 60)],
            FindCertificate = thumbprint =>
            {
                asked.Add(thumbprint == valid.Thumbprint ? "renewed" : "expired");
                return X509CertificateLoader.LoadCertificate(thumbprint == valid.Thumbprint ? valid.RawData : expired.RawData);
            }
        });
        opened = asked;
        return (code, se.ToString());
    }

    [Theory]
    [InlineData("audit")]
    [InlineData("map")]
    public async Task A_typed_token_goes_before_the_profile_s(string command)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        string config = folder.Write("c.json", """{"profiles":{"p":{"headers":{"Authorization":"Bearer theirs"}}}}""");

        folder.Run(command, server.BaseUrl + "/", "--token", "typed", "--config", config, "--profile", "p");
        Assert.NotEmpty(server.Requests);
        Assert.All(server.Requests, r => Assert.NotEqual("Bearer theirs", r.Header("Authorization")));
        Assert.Contains(server.Requests, r => r.Header("Authorization") == "Bearer typed");

        server.Requests.Clear();
        folder.Run(command, server.BaseUrl + "/", "--config", config, "--profile", "p");
        Assert.Contains(server.Requests, r => r.Header("Authorization") == "Bearer theirs");
    }
}
