using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Each request of a redirected exchange is in the archive with the headers it was sent with, so a
/// replay does not take a credential to a server that never got it.</summary>
public sealed class HarRedirectHeadersTests
{
    private static List<HarEntry> Record(CliFolder dir, string url, params string[] options)
    {
        var r = Run(5, ["send", url, "-L", "--har", dir.File("a.har"), "--har-include-secrets", .. options]);
        Assert.True(r.Code == 0, r.Err);
        return HarReader.Parse(dir.Read("a.har")).Log.Entries;
    }

    private static string? Header(HarEntry entry, string name) =>
        entry.Request.Headers.FirstOrDefault(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;

    [Fact]
    public async Task Another_origin_is_recorded_without_the_credentials()
    {
        using var dir = new CliFolder();
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        await using var first = new RawHttpServer(r => r.Path == "/a"
            ? RawHttpServer.Response(307, "Moved", "", "Location: /b")
            : RawHttpServer.Response(307, "Moved", "", $"Location: {other.BaseUrl}/c"));
        var entries = Record(dir, first.BaseUrl + "/a", "-H", "Authorization: Bearer T", "-H", "Cookie: sid=1", "-H", "X-Trace: 7");
        Assert.Equal(["Bearer T", "Bearer T", null], entries.Select(e => Header(e, "Authorization")));
        Assert.Equal(["sid=1", "sid=1", null], entries.Select(e => Header(e, "Cookie")));
        Assert.Equal(["7", "7", "7"], entries.Select(e => Header(e, "X-Trace")));
        Assert.Null(Assert.Single(other.Requests).Header("Authorization"));
    }

    [Fact]
    public async Task A_request_that_lost_its_body_lost_the_headers_about_it()
    {
        using var dir = new CliFolder();
        await using var server = new RawHttpServer(r => r.Path == "/a"
            ? RawHttpServer.Response(303, "See Other", "", "Location: /b")
            : RawHttpServer.Response(200, "OK", "{}"));
        var entries = Record(dir, server.BaseUrl + "/a", "-d", "{}", "-H", "Content-Language: en", "-H", "Content-Type: application/json");
        Assert.Equal(["en", null], entries.Select(e => Header(e, "Content-Language")));
        Assert.Equal(["application/json", null], entries.Select(e => e.Request.PostData?.MimeType));
        var last = server.Requests.Last();
        Assert.Equal("GET /b HTTP/1.1", last.RequestLine);
        Assert.Null(last.Header("Content-Language"));
        Assert.Null(last.Header("Content-Type"));
    }
}
