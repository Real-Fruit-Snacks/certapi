using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The HTTP version of an exchange survives the way into a HAR file and back.</summary>
public class HarHttpVersionTests
{
    private static CassetteDocument Recording(string protocol) => new()
    {
        Entries = { new CassetteEntry { Protocol = protocol, Method = "GET", Url = "https://a.test/", StatusCode = 200, ResponseBody = "x", ResponseContentType = "text/plain" } }
    };

    [Theory]
    [InlineData("http1", "HTTP/1.1")]
    [InlineData("http2", "HTTP/2")]
    [InlineData("http3", "HTTP/3")]
    public void A_recording_is_exported_and_read_back_with_its_version(string protocol, string version)
    {
        var har = CassetteArchive.ExportHar(Recording(protocol));
        var entry = Assert.Single(har.Log.Entries);
        Assert.Equal((version, version), (entry.Request.HttpVersion, entry.Response.HttpVersion));
        Assert.Equal(protocol, Assert.Single(CassetteArchive.FromHar(har).Entries).Protocol);
    }

    [Theory]
    [InlineData("h3", "http3")]
    [InlineData("h3-29", "http3")]
    [InlineData("http/3.0", "http3")]
    [InlineData("h2", "http2")]
    [InlineData("http/2.0", "http2")]
    [InlineData("HTTP/1.1", "http1")]
    [InlineData("http/1.0", "http1")]
    [InlineData("unknown", "http1")]
    [InlineData("", "http1")]
    public void The_names_browsers_write_are_understood(string version, string protocol)
    {
        var har = CassetteArchive.ExportHar(Recording("http1"));
        har.Log.Entries[0].Request.HttpVersion = version;
        Assert.Equal(protocol, Assert.Single(CassetteArchive.FromHar(har).Entries).Protocol);
    }

    [Theory]
    [InlineData("3.0", "HTTP/3")]
    [InlineData("2.0", "HTTP/2")]
    [InlineData("1.1", "HTTP/1.1")]
    [InlineData("1.0", "HTTP/1.0")]
    [InlineData(null, "HTTP/1.1")]
    public void An_exchange_written_with_har_names_the_version_it_used(string? used, string version)
    {
        var entry = HarWriter.FromExchange(new ApiRequest { Method = HttpMethod.Get, Url = "https://a.test/" },
            new ApiResponse { StatusCode = 200, Connection = new ConnectionInfo { HttpVersion = used } }, includeSecrets: false);
        Assert.Equal((version, version), (entry.Request.HttpVersion, entry.Response.HttpVersion));
    }
}
