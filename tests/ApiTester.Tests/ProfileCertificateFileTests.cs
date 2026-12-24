using System.IO;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A profile's certPassword and keyFile belong to the certFile it names. A file typed on the
/// command line is used without them, unless the profile names none.</summary>
public sealed class ProfileCertificateFileTests : IDisposable
{
    private readonly CliFolder _folder = new();
    private readonly X509Certificate2 _certificate;

    public ProfileCertificateFileTests()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("CA");
        _certificate = SelfSignedCertificateFactory.CreateSignedCertificate("FileClient", ca, false, true);
        File.WriteAllBytes(_folder.File("secret.pfx"), _certificate.Export(X509ContentType.Pkcs12, "secret"));
        File.WriteAllBytes(_folder.File("open.pfx"), _certificate.Export(X509ContentType.Pkcs12));
        _folder.Write("client.pem", _certificate.ExportCertificatePem());
        using var key = _certificate.GetRSAPrivateKey()!;
        _folder.Write("client.key", key.ExportPkcs8PrivateKeyPem());
        _folder.Write("p.json", """
            {"profiles":{
              "password":{"certFile":"secret.pfx","certPassword":"secret"},
              "key":{"certFile":"client.pem","keyFile":"client.key"},
              "onlyPassword":{"certPassword":"secret"},
              "onlyKey":{"keyFile":"client.key"}}}
            """);
    }

    public void Dispose() { _certificate.Dispose(); _folder.Dispose(); }

    [Theory]
    [InlineData("password", "--cert-file", "open.pfx")]
    [InlineData("password", "-E", "open.pfx")]
    [InlineData("key", "--cert-file", "open.pfx")]
    [InlineData("key", "-E", "open.pfx")]
    // The profile's own file typed again is still its file.
    [InlineData("password", "--cert-file", "secret.pfx")]
    [InlineData("key", "--cert-file", "client.pem")]
    // A profile may hold only the password or the key, for files that are typed.
    [InlineData("onlyPassword", "--cert-file", "secret.pfx")]
    [InlineData("onlyKey", "--cert-file", "client.pem")]
    [InlineData("password", null, null)]
    [InlineData("key", null, null)]
    public void The_certificate_is_opened_with_what_belongs_to_it(string profile, string? option, string? file)
    {
        string[] typed = option is null ? [] : [option, _folder.File(file!)];
        var r = _folder.Run(["--config", _folder.File("p.json"), "--profile", profile, "send", "http://127.0.0.1:9/", "--dry-run", .. typed]);
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains(_certificate.Thumbprint, r.Out);
    }
}
