using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Text in front of the certificates of a PEM bundle, however long, does not hide them.</summary>
public class PemPreambleTests
{
    private static string Pem(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(5));
        return certificate.ExportCertificatePem() + "\n";
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(4000, false)]
    [InlineData(5000, false)]
    [InlineData(200_000, false)]
    [InlineData(5000, true)]
    public void The_intermediates_of_a_bundle_are_found_behind_a_preamble(int length, bool utf16)
    {
        using var dir = new TempDirectory();
        string leaf = Pem("leaf.test"), file = dir.At("bundle.pem");
        string preamble = string.Concat(Enumerable.Repeat("# subject, issuer and dates\n", length / 28 + 1))[..length];
        File.WriteAllText(file, preamble + (length > 0 ? "\n" : "") + leaf + Pem("inter.test"), utf16 ? Encoding.Unicode : new UTF8Encoding(false));

        using var first = X509Certificate2.CreateFromPem(leaf);
        var found = Assert.Single(CertificateFileLoader.LoadIntermediates(file, first.Thumbprint));
        Assert.Equal("CN=inter.test", found.Subject);
        found.Dispose();
    }
}
