using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`certapi guard` watches the certificate that a new visitor gets.</summary>
public class GuardCertificateTests
{
    /// <summary>An HTTPS server that keeps its connections open, and what it sent on each of them.
    /// TLS 1.2, where the server's certificate crosses the wire unencrypted.</summary>
    private sealed class Site : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public X509Certificate2 Certificate { get; set; }
        public ConcurrentQueue<Sent> Connections { get; } = new();
        public string Url => $"https://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/";

        public Site(X509Certificate2 certificate)
        {
            Certificate = certificate;
            _listener.Start();
            _ = AcceptAsync();
        }

        private async Task AcceptAsync()
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync();
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        var sent = new Sent(client.Client);
                        Connections.Enqueue(sent);
                        using var ssl = new SslStream(sent);
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = Certificate, EnabledSslProtocols = SslProtocols.Tls12
                        });
                        while ((await StreamsKit.HeadAsync(ssl, default)).Length > 0)
                            await ssl.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
                    }
                });
            }
        }

        public void Dispose() => _listener.Stop();
    }

    private sealed class Sent(Socket socket) : NetworkStream(socket)
    {
        private readonly MemoryStream _bytes = new();
        public bool Has(byte[] part) { lock (_bytes) return _bytes.ToArray().AsSpan().IndexOf(part) >= 0; }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            lock (_bytes) _bytes.Write(buffer.Span);
            return base.WriteAsync(buffer, cancellationToken);
        }
    }

    private static X509Certificate2 Certificate(int days)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(days));
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);   // a key that Windows' TLS can use
    }

    [Fact]
    public async Task A_renewed_certificate_is_seen_by_the_next_probe()
    {
        using var old = Certificate(10);
        using var renewed = Certificate(300);
        using var site = new Site(old);
        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, [new GuardTargetConfig { Name = "site", Url = site.Url }],
            transport: new TransportOptions { IgnoreServerCertificateErrors = true, Proxy = ProxyMode.None });

        var before = Assert.Single((await guard.ProbeOnceAsync()).Targets);
        site.Certificate = renewed;
        var after = Assert.Single((await guard.ProbeOnceAsync()).Targets);

        Assert.True(before.CertExpiringSoon);
        Assert.InRange(before.CertExpiryDays!.Value, 9, 10);
        Assert.True(after.Healthy, after.LastError);
        Assert.InRange(after.CertExpiryDays!.Value, 299, 300);
    }

    [Fact]
    public async Task Every_probe_has_the_server_send_its_certificate()
    {
        using var certificate = Certificate(300);
        using var site = new Site(certificate);
        using var client = new ApiClient();
        await using var guard = new PostureGuard(client, [new GuardTargetConfig { Name = "site", Url = site.Url }],
            transport: new TransportOptions { IgnoreServerCertificateErrors = true, Proxy = ProxyMode.None });

        for (int i = 0; i < 3; i++) await guard.ProbeOnceAsync();

        Assert.Equal(3, site.Connections.Count);
        Assert.All(site.Connections, sent => Assert.True(sent.Has(certificate.RawData), "the session of an earlier probe was resumed"));
    }
}
