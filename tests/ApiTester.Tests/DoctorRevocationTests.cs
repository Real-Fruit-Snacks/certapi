using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`certapi doctor --check-revocation` prints what the handshake found out about a certificate,
/// under a private CA too.</summary>
public class DoctorRevocationTests
{
    [Fact]
    public async Task The_answer_of_a_private_ca_is_the_one_that_is_printed()
    {
        using var folder = new CliFolder();
        string dir = folder.File("pki"), tag = Guid.NewGuid().ToString("N")[..8];
        int port = Cli.ServeFixture.FreePort();
        LocalPki.Init(dir, "Doctor root " + tag, "Doctor CA " + tag, $"http://127.0.0.1:{port}");
        using var intermediate = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "intermediate.pem"));
        using var storeCleanup = new IntermediateStoreCleanup(intermediate);
        var good = LocalPki.Issue(dir, "good", ["localhost"]);
        var revoked = LocalPki.Issue(dir, "revoked", ["localhost"]);
        LocalPki.Revoke(dir, revoked.SerialHex, "key-compromise");
        await using var responder = new LocalPkiServer(dir, port);
        responder.Start();
        string root = Path.Combine(dir, "root.pem");

        string Diagnose(PkiCertRecord record, string mode)
        {
            using var server = Serve(record, Path.Combine(dir, "intermediate.pem"), out int at);
            return folder.Run(["doctor", $"https://localhost:{at}/x", "--no-proxy", "--ca-file", root, .. mode.Split(' ')]).Out;
        }

        string text = Diagnose(good, "--check-revocation");
        Assert.Contains("[ok  ] tls", text);
        Assert.Contains("revocation (online): good", text);
        Assert.DoesNotContain("RevocationStatusUnknown", text);
        Assert.DoesNotContain("OfflineRevocation", text);

        text = Diagnose(revoked, "--check-revocation");
        Assert.Contains("[FAIL] tls", text);
        Assert.Contains("REVOKED", text);
        Assert.Contains("revocation (online): Revoked", text);
        Assert.DoesNotContain("RevocationStatusUnknown", text);
    }

    [Fact]
    public async Task No_answer_is_still_said_to_be_none()
    {
        using var folder = new CliFolder();
        string dir = folder.File("pki"), tag = Guid.NewGuid().ToString("N")[..8];
        LocalPki.Init(dir, "Doctor root " + tag, "Doctor CA " + tag, $"http://127.0.0.1:{Cli.ServeFixture.FreePort()}");
        using var intermediate = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "intermediate.pem"));
        using var storeCleanup = new IntermediateStoreCleanup(intermediate);
        using var server = Serve(LocalPki.Issue(dir, "leaf", ["localhost"]), Path.Combine(dir, "intermediate.pem"), out int at);

        string text = folder.Run("doctor", $"https://localhost:{at}/x", "--no-proxy", "--ca-file", Path.Combine(dir, "root.pem"), "--revocation", "offline").Out;

        Assert.Contains("[ok  ] tls", text);
        Assert.Contains("revocation (offline): RevocationStatusUnknown", text);
        await Task.CompletedTask;
    }

    /// <summary>Presents the certificate with its intermediate and answers one request a connection.</summary>
    private static TcpListener Serve(PkiCertRecord record, string intermediate, out int port)
    {
        var certificate = X509CertificateLoader.LoadPkcs12FromFile(record.PfxPath, null);
        var context = SslStreamCertificateContext.Create(certificate,
            new X509Certificate2Collection(X509CertificateLoader.LoadCertificateFromFile(intermediate)), offline: true);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _ = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync();
                try
                {
                    await using var tls = new SslStream(client.GetStream());
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = context });
                    await StreamsKit.HeadAsync(tls, CancellationToken.None);
                    await tls.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                }
                catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException) { }
            }
        });
        return listener;
    }
}
