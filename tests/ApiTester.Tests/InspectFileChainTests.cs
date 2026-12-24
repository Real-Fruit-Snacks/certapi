using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi certs --inspect-file</c> on a file that brings the issuing certificate along.</summary>
public class InspectFileChainTests
{
    [Fact]
    public void The_chain_uses_the_certificates_in_the_same_file()
    {
        using var folder = new CliFolder();
        using var authority = SelfSignedCertificateFactory.CreateCertificateAuthority("Inspect file CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("inspect.example", authority, serverAuth: true, clientAuth: false);
        string leaf = certificate.ExportCertificatePem(), issuer = authority.ExportCertificatePem();
        string pfx = folder.File("s.pfx");
        File.WriteAllBytes(pfx, new X509Certificate2Collection { certificate, X509CertificateLoader.LoadCertificate(authority.RawData) }.Export(X509ContentType.Pkcs12, "pw")!);

        foreach (string[] file in new[] { [folder.Write("chain.pem", leaf + "\n" + issuer)], new[] { pfx, "--cert-password", "pw" } })
        {
            var (subjects, status) = Chain(folder, file);
            Assert.Equal(["CN=inspect.example", "CN=Inspect file CA"], subjects);
            Assert.DoesNotContain("PartialChain", status);
            Assert.Contains("UntrustedRoot", status);   // from the file, but not trusted for that
        }

        var (alone, missing) = Chain(folder, folder.Write("leaf.pem", leaf));
        Assert.Equal(["CN=inspect.example"], alone);
        Assert.Contains("PartialChain", missing);
    }

    [Fact]
    public void Token_inspect_says_that_it_shows_the_first_of_several()
    {
        using var authority = SelfSignedCertificateFactory.CreateCertificateAuthority("Inspect file CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("inspect.example", authority, serverAuth: true, clientAuth: false);
        string leaf = certificate.ExportCertificatePem(), both = leaf + "\n" + authority.ExportCertificatePem();
        foreach (string type in new[] { "auto", "x509" })
        {
            Assert.Contains(AuthTokenInspector.InspectText(both, type).Warnings, w => w.Contains("2 certificates"));
            Assert.DoesNotContain(AuthTokenInspector.InspectText(leaf, type).Warnings, w => w.Contains("certificates"));
        }
    }

    private static (string[] Subjects, string Status) Chain(CliFolder folder, params string[] file)
    {
        var (code, text, err) = folder.Run(["certs", "--inspect-file", .. file, "--json"]);
        Assert.True(code == ExitCodes.Ok, err);
        using var json = JsonDocument.Parse(text);
        return (json.RootElement.GetProperty("ChainSubjects").EnumerateArray().Select(s => s.GetString()!).ToArray(),
                json.RootElement.GetProperty("ChainStatus").GetRawText());
    }
}
