using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A pinned server certificate counts wherever the server is reached from, and only for the
/// host it is pinned for.</summary>
public class PinAfterRedirectTests
{
    [Theory]
    [InlineData("batch", true)]
    [InlineData("batch", false)]
    [InlineData("diff-env", true)]
    [InlineData("diff-env", false)]
    public async Task A_pin_applies_to_the_host_a_redirect_leads_to(string command, bool pinned)
    {
        using var certificate = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("localhost", ["localhost"]);
        using var target = Peer.Http("text/plain", "ok", tls: certificate);
        await using var first = new RawHttpServer(_ =>
            RawHttpServer.Response(302, "Found", "", $"Location: https://localhost:{target.Port}/x"));
        string workspace = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json");
        try
        {
            var state = new AppState();
            TrustService.Trust(state, pinned ? "localhost" : "elsewhere.example", certificate.Thumbprint, certificate.Subject, PinKind.Leaf);
            state.SaveTo(workspace);
            var r = command == "batch"
                ? RunWith(null, 5, $"{{\"url\":\"{first.BaseUrl}/\"}}\n", "batch", "--workspace", workspace, "--no-proxy")
                : Run(5, "diff-env", "--paths", "/", "--left-url", first.BaseUrl, "--right-url", first.BaseUrl, "--workspace", workspace, "--no-proxy");
            Assert.True(r.Code == (pinned ? 0 : 1), r.Out + r.Err);
            Assert.Equal(!pinned, (r.Out + r.Err).Contains("certificate is not trusted"));
        }
        finally { File.Delete(workspace); }
    }
}
