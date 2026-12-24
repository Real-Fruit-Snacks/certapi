using System.IO;
using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>--pac takes a script on this machine as well as an address.</summary>
public sealed class PacFileTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi pac é-").FullName;
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_script_on_disk_decides_the_proxy(bool asFileAddress)
    {
        await using var proxy = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "through the proxy"));
        string path = Path.Combine(_dir, "all.pac");
        File.WriteAllText(path, $"function FindProxyForURL(url, host) {{ return \"PROXY 127.0.0.1:{proxy.Port}\"; }}");

        var r = StreamsKit.Run(5, "send", "http://app.localhost:9/c", "--pac", asFileAddress ? new Uri(path).AbsoluteUri : path);

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal("http://app.localhost:9/c", Assert.Single(proxy.Requests).Path);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_missing_script_is_named()
    {
        string path = Path.Combine(_dir, "none.pac");
        foreach (string given in new[] { path, new Uri(path).AbsoluteUri })
        {
            var r = StreamsKit.Run(5, "send", "http://app.localhost:9/c", "--pac", given);
            Assert.Equal(1, r.Code);
            Assert.Contains($"file not found: {given}", r.Err);
        }
    }

    [Fact]
    public async Task The_script_is_served_under_its_own_address_only_and_no_longer_than_needed()
    {
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        string url;
        using (var server = new PacFileServer("script"u8.ToArray()))
        {
            url = server.Url;
            Assert.StartsWith("http://127.0.0.1:", url);
            Assert.Equal("script", await http.GetStringAsync(url));
            Assert.Equal(404, (int)(await http.GetAsync(new Uri(new Uri(url), "/proxy.pac"))).StatusCode);
        }
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetStringAsync(url));
    }
}
