using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary><c>cassette record</c> with a --url that is wrong, or whose request fails.</summary>
public sealed class CassetteRecordFailureTests
{
    private static RawHttpServer Site() => new(r => r.Path == "/drop" ? "" : RawHttpServer.Response(200, "OK", "ok"));

    [Fact]
    public async Task Every_address_is_checked_before_the_first_request()
    {
        await using var site = Site();
        using var dir = new TempDirectory();
        var r = Run(5, "cassette", "record", dir.At("r.certsnap"), "--url", site.BaseUrl + "/a", "--url", "nonsense");
        Assert.Contains("got 'nonsense'", r.Err);
        Assert.Equal(2, r.Code);
        Assert.Empty(site.Requests);
    }

    [Fact]
    public async Task What_was_recorded_before_a_failed_request_is_kept()
    {
        await using var site = Site();
        using var dir = new TempDirectory();
        var r = Run(5, "cassette", "record", dir.At("r.certsnap"), "--url", site.BaseUrl + "/a", "--url", site.BaseUrl + "/b", "--url", site.BaseUrl + "/drop");
        Assert.Contains("/drop failed", r.Err);
        Assert.Equal(1, r.Code);
        Assert.Equal(2, CassetteArchive.Load(dir.At("r.certsnap")).Entries.Count);
    }
}
