using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`certapi certs --inspect-file … --expiring-within … --fail`, as a monitoring script calls it.</summary>
public sealed class CertsInspectExpiryTests
{
    private static (int Code, string Out, string Err) Inspect(int daysLeft, params string[] options)
    {
        using var folder = new CliFolder();
        using var key = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=svc.test", key,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-90), DateTimeOffset.Now.AddDays(daysLeft).AddHours(1));
        string pem = folder.Write("c.pem", cert.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem());
        return folder.Run(["certs", "--inspect-file", pem, "--no-config", .. options]);
    }

    [Theory]
    [InlineData(4, "expires within 30 day(s)")]
    [InlineData(-3, "expired on")]
    public void A_certificate_near_its_end_fails(int daysLeft, string said)
    {
        var r = Inspect(daysLeft, "--expiring-within", "30", "--fail");
        Assert.Equal(1, r.Code);
        Assert.Contains(said, r.Err);
        Assert.Contains("svc.test", r.Out);
    }

    [Fact]
    public void Without_fail_it_is_said_and_no_more()
    {
        var r = Inspect(4, "--expiring-within", "30");
        Assert.Equal(0, r.Code);
        Assert.Contains("expires within 30 day(s)", r.Err);
    }

    [Fact]
    public void One_with_time_left_passes()
    {
        var r = Inspect(60, "--expiring-within", "30", "--fail");
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("expires within", r.Err);
    }

    [Theory]
    [InlineData("--fail")]
    [InlineData("--expiring-within", "soon")]
    public void The_options_are_checked_here_too(params string[] options) => Assert.Equal(2, Inspect(60, options).Code);
}
