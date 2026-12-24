using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ApiTester.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A typed Host header is for the server to read. The name a connection asks for in TLS, and
/// checks the certificate against, is the URL's, however the connection is made. A proxy is asked
/// for 127.0.0.1, because it would try [::1] first for "localhost", and wait.</summary>
public class TypedHostAndTlsTests
{
    /// <summary>A CA in a file, and a server certificate from it.</summary>
    private sealed class Certificates : IDisposable
    {
        private readonly X509Certificate2 _ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Host test CA");
        public X509Certificate2 Server { get; }
        public string CaFile { get; } = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".pem");

        public Certificates(string name)
        {
            Server = IPAddress.TryParse(name, out var address)
                ? SelfSignedCertificateFactory.CreateSignedCertificate(name, _ca, true, false, ipAddresses: [address])
                : SelfSignedCertificateFactory.CreateSignedCertificate(name, _ca, true, false, [name]);
            File.WriteAllText(CaFile, _ca.ExportCertificatePem());
        }

        public void Dispose() { Server.Dispose(); _ca.Dispose(); File.Delete(CaFile); }
    }

    private static Peer Server(Certificates certificates, List<string> seen) => new(async (stream, ct) =>
    {
        string name = ((SslStream)stream).TargetHostName;
        string head = await HeadAsync(stream, ct);
        lock (seen) seen.Add($"{name} {Header(head, "Host")}");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"data\":{\"a\":1}}\n\n"), ct);
        await stream.FlushAsync(ct);
        await ((SslStream)stream).ShutdownAsync();
    }, certificates.Server);

    [Theory]
    [InlineData("send", true)]
    [InlineData("send", false)]
    [InlineData("sse", true)]
    [InlineData("sse", false)]
    [InlineData("graphql", true)]
    [InlineData("graphql", false)]
    [InlineData("ws", true)]
    [InlineData("ws", false)]
    public async Task The_certificate_is_the_one_of_the_address(string command, bool viaProxy)
    {
        await using var proxy = await LoopbackConnectProxy.StartAsync();
        string address = viaProxy ? "127.0.0.1" : "localhost";
        foreach (var (name, accepted) in new[] { (address, true), ("other.example", false) })
        {
            using var certificates = new Certificates(name);
            var seen = new List<string>();
            using var server = Server(certificates, seen);
            string url = $"{(command == "ws" ? "wss" : "https")}://{address}:{server.Port}/";
            string[] what = command switch
            {
                "send" => ["send", url, "--no-auto-token"],
                "graphql" => ["graphql", "subscribe", url, "subscription { a }"],
                _ => [command, url]
            };
            var r = Run(5, [.. what, "-H", "Host: other.example", "--ca-file", certificates.CaFile, .. viaProxy ? new[] { "--proxy", proxy.Url } : ["--no-proxy"]]);

            if (accepted) Assert.True(seen.Count == 1, r.Err);
            else Assert.Contains($"it was not issued for {address}", r.Err);
            // The peer sends no answer a WebSocket could use; that it was asked is what counts.
            Assert.Equal(accepted && command != "ws" ? 0 : 1, r.Code);
            // TLS never carries an address as the name asked for.
            Assert.Equal(!accepted ? [] : viaProxy ? [" other.example"] : ["localhost other.example"], seen);
        }
        Assert.Equal(viaProxy ? 2 : 0, proxy.ConnectCount);
    }

    [Fact]
    public Task The_header_is_the_authority_of_http2() => IsTheAuthority("--http2");

    [QuicFact]
    public Task And_of_http3() => IsTheAuthority("--http3");

    private static async Task IsTheAuthority(string version)
    {
        await using var proxy = await LoopbackConnectProxy.StartAsync();
        using var certificates = new Certificates("127.0.0.1");
        var seen = new List<string>();
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = version == "--http3" ? HttpProtocols.Http3 : HttpProtocols.Http2;
            listen.UseHttps(certificates.Server);
        }));
        await using var app = builder.Build();
        app.Run(http =>
        {
            lock (seen) seen.Add($"{http.Request.Path} {http.Request.Protocol} for {http.Request.Host}");
            if (http.Request.Path == "/from") http.Response.Redirect("/to");
            return Task.CompletedTask;
        });
        await app.StartAsync();

        string url = $"https://127.0.0.1:{new Uri(app.Urls.First()).Port}/from";
        var r = Run(10, ["send", url, "-H", "Host: other.example", version, "--no-auto-token", "--ca-file", certificates.CaFile,
            .. version == "--http3" ? new[] { "--no-proxy" } : ["--proxy", proxy.Url]]);
        Assert.True(r.Code == 0, r.Err);
        string protocol = $"HTTP/{version[^1]} for other.example";
        Assert.Equal([$"/from {protocol}", $"/to {protocol}"], seen);
    }

    [Fact]
    public async Task A_pin_is_looked_up_by_the_address()
    {
        await using var proxy = await LoopbackConnectProxy.StartAsync();
        using var certificates = new Certificates("127.0.0.1");
        using var server = Server(certificates, []);
        string workspace = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json");
        try
        {
            var state = new AppState();
            TrustService.Trust(state, "pinned.example", certificates.Server.Thumbprint, certificates.Server.Subject, PinKind.Leaf);
            state.SaveTo(workspace);
            var r = Run(5, "send", $"https://127.0.0.1:{server.Port}/", "-H", "Host: pinned.example", "--no-auto-token",
                "--workspace", workspace, "--proxy", proxy.Url);
            Assert.Contains("certificate is not trusted", r.Err);
            Assert.Equal(1, r.Code);
        }
        finally { File.Delete(workspace); }
    }
}
