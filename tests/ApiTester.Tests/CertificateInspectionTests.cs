using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi certs --inspect-file</c>: a file that cannot be opened says what is missing.</summary>
public class CertificateInspectionTests
{
    private static CliFolder WithFiles()
    {
        var folder = new CliFolder();
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Inspect CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("inspected", ca, false, true);
        using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);
        using var key = certificate.GetRSAPrivateKey()!;
        File.WriteAllBytes(folder.File("locked.pfx"), certificate.Export(X509ContentType.Pfx, "right"));
        File.WriteAllBytes(folder.File("nokey.pfx"), publicOnly.Export(X509ContentType.Pfx)!);
        File.WriteAllBytes(folder.File("public.cer"), certificate.RawData);
        folder.Write("garbage.pfx", "not a certificate");
        folder.Write("locked.pem", certificate.ExportCertificatePem() + "\n" +
            key.ExportEncryptedPkcs8PrivateKeyPem("right", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));
        return folder;
    }

    [Theory]
    [InlineData("locked.pfx", null, "'locked.pfx' is protected by a password; pass it with --cert-password.")]
    [InlineData("locked.pfx", "wrong", "The password given for 'locked.pfx' is wrong.")]
    [InlineData("garbage.pfx", null, "'garbage.pfx' could not be read as a PKCS#12")]
    public void A_pkcs12_that_does_not_open_says_why(string file, string? password, string reason)
    {
        using var folder = WithFiles();
        string[] more = password is null ? [] : ["--cert-password", password];

        var (code, _, err) = folder.Run(["certs", "--inspect-file", folder.File(file), .. more]);

        Assert.Equal(ExitCodes.Data, code);
        Assert.Contains(reason, err);
    }

    [Theory]
    [InlineData("locked.pfx", "right")]
    [InlineData("nokey.pfx", null)]
    [InlineData("public.cer", null)]
    [InlineData("locked.pem", "right")]
    public void A_file_that_opens_is_shown_with_or_without_a_key(string file, string? password)
    {
        using var folder = WithFiles();
        string[] more = password is null ? [] : ["--cert-password", password];

        var (code, text, err) = folder.Run(["certs", "--inspect-file", folder.File(file), .. more]);

        Assert.True(code == 0, err);
        Assert.Contains("CN=inspected", text);
        Assert.Equal("", err);
    }

    [Theory]
    [InlineData(null, "pass its password with --cert-password")]
    [InlineData("wrong", "The private key was not read")]
    public void A_pem_whose_key_stays_locked_is_shown_and_says_that_the_key_was_not_read(string? password, string warning)
    {
        using var folder = WithFiles();
        string[] more = password is null ? [] : ["--cert-password", password];

        var (code, text, err) = folder.Run(["certs", "--inspect-file", folder.File("locked.pem"), .. more]);

        Assert.True(code == 0, err);
        Assert.Contains("CN=inspected", text);
        Assert.Contains("warning: ", err);
        Assert.Contains(warning, err);
    }
}
