using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A failed TLS connection names what was wrong with it, and nothing that was not.</summary>
public sealed class RefusalReasonTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-refusal-").FullName;
    private readonly X509Certificate2 _ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Test CA");
    private readonly string _caFile;

    public RefusalReasonTests()
    {
        _caFile = Path.Combine(_dir, "ca.pem");
        File.WriteAllText(_caFile, _ca.ExportCertificatePem());
    }

    public void Dispose()
    {
        _ca.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private X509Certificate2 Issue(string purpose, bool expired)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(purpose)], false));
        using var issued = request.Create(_ca, _ca.NotBefore, expired ? _ca.NotBefore.AddHours(1) : _ca.NotAfter, RandomNumberGenerator.GetBytes(8));
        using var withKey = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
    }

    private const string ForServers = "1.3.6.1.5.5.7.3.1", ForClients = "1.3.6.1.5.5.7.3.2";

    [Theory]
    [InlineData(ForServers, true, "it expired on ")]
    [InlineData(ForClients, false, "it is not meant for servers")]
    public void A_certificate_from_the_given_ca_is_refused_for_what_is_wrong_with_it(string purpose, bool expired, string why)
    {
        using var certificate = Issue(purpose, expired);
        using var server = StreamsKit.Peer.Http("text/plain", "x", tls: certificate);
        string url = $"https://localhost:{server.Port}/x";

        var r = StreamsKit.Run(5, "send", url, "--ca-file", _caFile);
        Assert.Equal(1, r.Code);
        Assert.Contains(why, r.Err);
        Assert.DoesNotContain("issuer", r.Err);
        Assert.DoesNotContain("--ca-file", r.Err);

        // Without it the issuer is part of the reason, and naming a root would not be enough.
        r = StreamsKit.Run(5, "send", url);
        Assert.Contains(why, r.Err);
        Assert.Contains("its issuer is not trusted here (Test CA)", r.Err);
        Assert.DoesNotContain("--ca-file", r.Err);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_server_that_refuses_http2_in_the_handshake_is_the_reason()
    {
        using var certificate = Issue(ForServers, expired: false);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serving = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var tls = new SslStream(client.GetStream());
            try
            {
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate, ApplicationProtocols = [SslApplicationProtocol.Http11]
                });
            }
            catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException) { }
        });
        var r = StreamsKit.Run(5, "send", $"https://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}/", "--http2", "--ca-file", _caFile);
        await serving;
        Assert.Equal(1, r.Code);
        Assert.Contains("error [Network]: The server does not speak HTTP/2", r.Err);
    }

    [Fact]
    public void Only_an_unknown_issuer_is_answered_with_ca_file()
    {
        using var certificate = Issue(ForServers, expired: false);
        using var server = StreamsKit.Peer.Http("text/plain", "x", tls: certificate);
        string url = $"https://localhost:{server.Port}/x";

        Assert.Contains("use --ca-file, ", StreamsKit.Run(5, "send", url).Err);
        Assert.Equal(0, StreamsKit.Run(5, "send", url, "--ca-file", _caFile).Code);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_server_without_http2_is_the_reason_not_the_certificate_it_offered_to_take(bool withCertificate)
    {
        using var certificate = Issue(ForServers, expired: false);
        using var client = SelfSignedCertificateFactory.CreateSignedCertificate("Client", _ca, false, true);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serving = Task.Run(async () =>
        {
            using var accepted = await listener.AcceptTcpClientAsync();
            await using var tls = new SslStream(accepted.GetStream());
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            });
            await StreamsKit.DrainAsync(tls, CancellationToken.None);
        });
        try
        {
            using var api = new ApiClient();
            var response = await api.SendAsync(
                new ApiRequest { Method = HttpMethod.Get, Url = $"https://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}/x" },
                withCertificate ? client : null,
                new TransportOptions { IgnoreServerCertificateErrors = true, Version = HttpVersionMode.Http2 });

            Assert.Contains("HTTP/2", response.Error!.Message);
            Assert.DoesNotContain("certificate", response.Error.Message);
        }
        finally { listener.Stop(); }
        try { await serving; } catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException or SocketException) { }
    }
}
