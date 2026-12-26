using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>--sni together with --http3 would test another host than the one asked for, so it is
/// refused. So are the options that choose the connection, and that comes before a missing QUIC library:
/// installing one would not help.</summary>
public sealed class SniWithHttp3Tests
{
    [Theory]
    [InlineData("--sni", "other.test", "--sni cannot be used with --http3")]
    [InlineData("--connect-to", "127.0.0.1:9:127.0.0.1:10", "--http3 connects inside the HTTP stack")]
    [InlineData("--interface", "127.0.0.1", "--http3 connects inside the HTTP stack")]
    public void Send_refuses_the_pair(string option, string value, string said)
    {
        using var folder = new CliFolder();
        var r = folder.Run("send", "https://127.0.0.1:9/", "--http3", option, value, "--no-proxy", "--no-config");
        Assert.Equal(2, r.Code);
        Assert.Contains(said, r.Err);
        Assert.DoesNotContain("--resolve", r.Err);   // refused with --http3 as well
    }

    [Theory]
    [InlineData(HttpVersionMode.Http2)]
    [InlineData(HttpVersionMode.Http11)]
    public void With_the_other_versions_it_is_fine(HttpVersionMode version) =>
        Assert.Null(ApiClient.ValidateTransport(new TransportOptions { Version = version, Sni = "other.test", Proxy = ProxyMode.None }, "https://127.0.0.1:9/"));
}
