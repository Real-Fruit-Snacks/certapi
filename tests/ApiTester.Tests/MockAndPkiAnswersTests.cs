using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>Certificates that strict clients take, what `mock --routes` says it serves, and what
/// `pki serve` answers a HEAD.</summary>
public class MockAndPkiAnswersTests
{
    private static bool NamesKeyOf(X509Certificate2 leaf, X509Certificate2 issuer) =>
        leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().SingleOrDefault()?.KeyIdentifier is { } key &&
        key.Span.SequenceEqual(issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifierBytes.Span);

    private static X509Certificate2 Client(Folder dir) =>
        X509CertificateLoader.LoadPkcs12FromFile(dir.At("mock-client.pfx"), null, X509KeyStorageFlags.EphemeralKeySet);

    /// <summary>Python 3.13 and later refuse a certificate without it.</summary>
    [Fact]
    public void The_certificates_of_the_mock_name_the_key_of_their_issuer()
    {
        using var dir = new Folder();
        using var server = MockCertificates.Generate(MockTlsMode.Mtls, dir.At("")).ServerCertificate;
        using var ca = X509CertificateLoader.LoadCertificateFromFile(dir.At("mock-ca.cer"));
        using var client = Client(dir);
        Assert.True(NamesKeyOf(server, ca));
        Assert.True(NamesKeyOf(client, ca));
    }

    [Fact]
    public void Kept_certificates_without_it_are_issued_again_by_the_same_authority()
    {
        if (!SecretProtection.Default.IsAvailable) return;   // then nothing is kept
        using var dir = new Folder();
        MockCertificates.Generate(MockTlsMode.Mtls, dir.At("")).ServerCertificate.Dispose();
        byte[] authority = File.ReadAllBytes(dir.At("mock-ca.cer"));
        using var ca = X509CertificateLoader.LoadPkcs12(
            Convert.FromBase64String(SecretProtection.Default.Unprotect(File.ReadAllText(dir.At("mock-ca.key")))!), null, X509KeyStorageFlags.EphemeralKeySet);
        using (var server = Without(ca, "localhost"))
        using (var client = Without(ca, "certapi mock client"))
        {
            dir.File("mock-server.key", SecretProtection.Default.Protect(Convert.ToBase64String(server.Export(X509ContentType.Pfx)))!);
            File.WriteAllBytes(dir.At("mock-client.pfx"), client.Export(X509ContentType.Pfx));
        }

        var again = MockCertificates.Generate(MockTlsMode.Mtls, dir.At(""));
        using (again.ServerCertificate)
        using (var client = Client(dir))
        {
            Assert.True(again.Reused);
            Assert.Equal(authority, File.ReadAllBytes(dir.At("mock-ca.cer")));   // no client has to trust anything again
            Assert.True(NamesKeyOf(again.ServerCertificate, ca));
            Assert.True(NamesKeyOf(client, ca));

            using var third = MockCertificates.Generate(MockTlsMode.Mtls, dir.At("")).ServerCertificate;
            Assert.Equal(again.ServerCertificate.Thumbprint, third.Thumbprint);   // and that is once
        }
    }

    private static X509Certificate2 Without(X509Certificate2 ca, string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(System.Net.IPAddress.Loopback);
        names.AddIpAddress(System.Net.IPAddress.IPv6Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var signed = request.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(16));
        using var withKey = signed.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    [Theory]
    [InlineData("", 404)]
    [InlineData(""","fallback":{"status":418}""", 418)]
    public async Task Mock_with_routes_does_not_list_the_built_in_ones(string fallback, int status)
    {
        using var dir = new Folder();
        string routes = dir.File("routes.json", $$$"""{"routes":[{"match":{"path":"/mine"},"respond":{"status":200}}]{{{fallback}}}}""");
        var console = new HeldConsole(marker: null);
        await using (var mock = await RunningCommand.StartAsync(port => ["mock", "--port", $"{port}", "--routes", routes], console))
            Assert.StartsWith($"HTTP/1.1 {status} ", (await Wire.SendAsync(mock.Port, "GET /status/201 HTTP/1.1", "Connection: close")).Text);

        Assert.DoesNotContain("/status/<code>", console.ToString());
        Assert.Contains($"built-in routes are not served with --routes; a request matching nothing answers {status}", console.ToString());
    }

    [Fact]
    public async Task Mock_without_routes_lists_them()
    {
        var console = new HeldConsole(marker: null);
        await using (var mock = await RunningCommand.StartAsync(port => ["mock", "--port", $"{port}"], console))
            Assert.StartsWith("HTTP/1.1 201 ", (await Wire.SendAsync(mock.Port, "GET /status/201 HTTP/1.1", "Connection: close")).Text);
        Assert.Contains("routes: /  /status/<code>", console.ToString());
    }

    [Theory]
    [InlineData("/health", 200)]
    [InlineData("/ca.pem", 200)]
    [InlineData("/crl.der", 200)]
    [InlineData("/directory", 200)]
    [InlineData("/nothing", 404)]
    public async Task Pki_serve_answers_HEAD_as_GET_without_the_body(string path, int status)
    {
        using var dir = new Folder();
        LocalPki.Init(dir.At("pki"));
        await using var server = new LocalPkiServer(dir.At("pki"));
        server.Start();

        string get = (await Wire.SendAsync(server.Port, $"GET {path} HTTP/1.1", "Connection: close")).Text;
        var head = await Wire.SendAsync(server.Port, $"HEAD {path} HTTP/1.1", "Connection: close");
        Assert.StartsWith($"HTTP/1.1 {status} ", head.Text);
        Assert.Equal("", head.Body);
        Assert.Equal(Line(get, "Content-Length"), Line(head.Text, "Content-Length"));
        Assert.Equal(Line(get, "Content-Type"), Line(head.Text, "Content-Type"));
    }

    private static string Line(string answer, string name) =>
        answer.Split("\r\n").Single(l => l.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase));
}
