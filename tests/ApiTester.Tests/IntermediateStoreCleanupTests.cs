using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Tests;

public class IntermediateStoreCleanupTests
{
    [Fact]
    public async Task Serving_a_fresh_chain_leaves_the_users_intermediate_store_as_it_was()
    {
        if (!OperatingSystem.IsWindows()) return;

        using var rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=StoreCleanupRoot-" + Guid.NewGuid().ToString("N")[..8], rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using var root = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(1));

        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=StoreCleanupIssuer-" + Guid.NewGuid().ToString("N")[..8], caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey, false));
        caReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, false));
        // Inside the root's lifetime: a second "now" read a moment after the root's must not end later.
        using var caRaw = caReq.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddMonths(6), new byte[] { 5, 5 });
        using var caWithKey = caRaw.CopyWithPrivateKey(caKey);
        using var ca = X509CertificateLoader.LoadPkcs12(caWithKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
        using var caPublic = X509CertificateLoader.LoadCertificate(ca.RawData);
        using var leaf = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var leafLoaded = X509CertificateLoader.LoadPkcs12(leaf.Export(X509ContentType.Pfx), null);

        bool addedWhileServing;
        using (new IntermediateStoreCleanup(caPublic))
        {
            var context = SslStreamCertificateContext.Create(leafLoaded, new X509Certificate2Collection { caPublic }, offline: true);
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var serve = Task.Run(async () =>
            {
                using var c = await listener.AcceptTcpClientAsync();
                using var ssl = new SslStream(c.GetStream());
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = context });
            });
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, port);
                using var ssl = new SslStream(client.GetStream(), false, (_, _, _, _) => true);
                await ssl.AuthenticateAsClientAsync("localhost");
            }
            await serve.WaitAsync(TimeSpan.FromSeconds(10));
            addedWhileServing = IntermediateStoreCleanup.InStore(caPublic.Thumbprint);
        }

        // Windows put the intermediate in the store to send it (the reason for the cleanup), and the
        // cleanup took it out again.
        Assert.True(addedWhileServing);
        Assert.False(IntermediateStoreCleanup.InStore(caPublic.Thumbprint));
    }

    [Fact]
    public void An_intermediate_already_in_the_store_is_left_there()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var all = store.Certificates;
        try
        {
            if (all.Count == 0) return;
            var existing = all[0];
            using (new IntermediateStoreCleanup(existing)) { }
            Assert.True(IntermediateStoreCleanup.InStore(existing.Thumbprint));
        }
        finally { foreach (var c in all) c.Dispose(); }
    }
}
