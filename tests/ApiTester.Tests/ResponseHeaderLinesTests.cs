using System.Net.Http;
using System.Text.Json;
using ApiTester.Core;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Response headers are the lines the server sent, and what reads them sees all of a header.</summary>
public class ResponseHeaderLinesTests
{
    private static readonly string[] Lines =
    [
        "Server: BaseHTTP/0.6 Python/3.13.17", "Vary: Accept,Origin", "Allow: GET, POST", "Cache-Control: max-age=0,no-cache",
        "Content-Type: text/plain;charset=utf-8", "X-Two: a", "X-Two: b", "Set-Cookie: a=1; path=/", "Set-Cookie: b=2"
    ];

    private static RawHttpServer Server() => new(_ => RawHttpServer.Response(200, "OK", "ok", Lines));

    [Fact]
    public async Task Each_line_is_shown_as_it_arrived()
    {
        await using var server = Server();
        string har = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".har");
        try
        {
            var r = Run(5, "send", server.BaseUrl, "-i", "--no-auto-token", "--har", har, "--har-include-secrets");
            var shown = r.Out.Split('\n').Select(l => l.TrimEnd()).ToList();
            Assert.All(Lines, line => Assert.Contains(line, shown));
            using var doc = JsonDocument.Parse(File.ReadAllText(har));
            var recorded = doc.RootElement.GetProperty("log").GetProperty("entries")[0].GetProperty("response").GetProperty("headers")
                .EnumerateArray().Select(h => $"{h.GetProperty("name").GetString()}: {h.GetProperty("value").GetString()}").ToList();
            Assert.All(Lines, line => Assert.Contains(line, recorded));
        }
        finally { File.Delete(har); }
    }

    [Theory]
    [InlineData("vary contains Origin", true)]
    [InlineData("allow contains POST", true)]
    [InlineData("allow == GET, POST", true)]
    [InlineData("server contains Python", true)]
    [InlineData("x-two == a, b", true)]
    [InlineData("x-two contains b", true)]
    [InlineData("x-two != b", true)]
    [InlineData("x-two != a, b", false)]
    [InlineData("set-cookie == b=2", true)]
    [InlineData("set-cookie != b=2", false)]
    [InlineData("set-cookie contains a=1", true)]
    [InlineData("set-cookie == a=1; path=/, b=2", false)]
    // As sent, and in the spelling the header is known by elsewhere.
    [InlineData("content-type == text/plain;charset=utf-8", true)]
    [InlineData("content-type == text/plain; charset=utf-8", true)]
    [InlineData("content-type != text/plain; charset=utf-8", false)]
    [InlineData("vary == Accept, Origin", true)]
    [InlineData("x-three exists", false)]
    [InlineData("x-three != a", true)]
    [InlineData("vary exists", true)]
    public async Task An_assertion_sees_the_whole_header(string rule, bool passes)
    {
        await using var server = Server();
        var r = Run(5, "send", server.BaseUrl, "--no-auto-token", "--assert", "header " + rule);
        Assert.True(r.Code == (passes ? 0 : 1), r.Out + r.Err);
    }

    /// <summary>What a recording made from the parsed form holds for the lines above.</summary>
    private static readonly KeyValuePair<string, string>[] Parsed =
    [
        new("Server", "BaseHTTP/0.6"), new("Server", "Python/3.13.17"), new("Vary", "Accept"), new("Vary", "Origin"),
        new("Allow", "GET"), new("Allow", "POST"), new("Cache-Control", "no-cache, max-age=0"),
        new("Content-Type", "text/plain; charset=utf-8"), new("X-Two", "a"), new("X-Two", "b")
    ];

    private static readonly KeyValuePair<string, string>[] Sent = Lines.Where(l => !l.StartsWith("Set-Cookie"))
        .Select(l => l.Split(": ", 2)).Select(p => new KeyValuePair<string, string>(p[0], p[1])).ToArray();

    [Fact]
    public void A_baseline_with_parsed_headers_equals_the_lines_as_sent()
    {
        var before = new ResponseSnapshot(200, Parsed, [], null);
        Assert.Empty(ResponseDiff.Compare(before, new ResponseSnapshot(200, Sent, [], null)).Headers);

        var other = Sent.Select(h => h.Key == "Server" ? new(h.Key, "BaseHTTP/0.6 Python/3.14.0") : h).ToList();
        var change = Assert.Single(ResponseDiff.Compare(before, new ResponseSnapshot(200, other, [], null)).Headers);
        Assert.Equal(("Server", "BaseHTTP/0.6 Python/3.14.0"), (change.Name, change.After));
    }

    [Fact]
    public void So_does_a_cassette()
    {
        var entry = new CassetteEntry
        {
            Method = "GET", Url = "http://127.0.0.1/", StatusCode = 200,
            ResponseHeaders = Parsed.Select(h => new CassetteHeader(h.Key, h.Value)).ToList()
        };
        Assert.Empty(CassetteArchive.CompareWithLive(entry, new ApiResponse { StatusCode = 200, Headers = Sent }).Differences);
        var other = Sent.Select(h => h.Key == "Vary" ? new(h.Key, "Accept") : h).ToList();
        Assert.Contains("'Vary' changed", Assert.Single(CassetteArchive.CompareWithLive(entry, new ApiResponse { StatusCode = 200, Headers = other }).Differences));
    }

    /// <summary>All three forms of an HTTP date mean the same to --retry; 1994 is long past, so there is
    /// no wait at all.</summary>
    [Theory]
    [InlineData("Sun, 06 Nov 1994 08:49:37 GMT")]
    [InlineData("Sunday, 06-Nov-94 08:49:37 GMT")]
    [InlineData("Sun Nov  6 08:49:37 1994")]
    public async Task Retry_after_takes_every_form_of_a_date(string date)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(503, "Busy", "", "Retry-After: " + date));
        using var client = new ApiClient();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var r = await client.SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = server.BaseUrl }, null,
            new TransportOptions { Proxy = ProxyMode.None, Retries = 1, RetryDelay = TimeSpan.FromSeconds(20) });
        Assert.Equal(2, r.Attempts);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), clock.Elapsed.ToString());
    }
}
