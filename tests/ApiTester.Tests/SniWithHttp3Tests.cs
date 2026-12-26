using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>--sni together with --http3 would test another host than the one asked for, so it is
/// refused.</summary>
public sealed class SniWithHttp3Tests
{
    [Fact]
    public void Send_refuses_the_pair()
    {
        using var folder = new CliFolder();
        var r = folder.Run("send", "https://127.0.0.1:9/", "--http3", "--sni", "other.test", "--no-proxy", "--no-config");
        Assert.Equal(2, r.Code);
        Assert.Contains("--sni cannot be used with --http3", r.Err);
    }

    [Theory]
    [InlineData(HttpVersionMode.Http2)]
    [InlineData(HttpVersionMode.Http11)]
    public void With_the_other_versions_it_is_fine(HttpVersionMode version) =>
        Assert.Null(ApiClient.ValidateTransport(new TransportOptions { Version = version, Sni = "other.test", Proxy = ProxyMode.None }, "https://127.0.0.1:9/"));
}
