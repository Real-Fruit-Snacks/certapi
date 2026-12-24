using System.Text.Json;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi cors` for a request that needs no preflight and is not sent: there is no answer to
/// judge, and that is what it says.</summary>
public class CorsNothingSentTests
{
    private const string Origin = "https://app.example";

    [Fact]
    public async Task A_simple_POST_that_is_held_back_is_not_allowed_and_not_blocked()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string[] ask = ["cors", site.BaseUrl + "/x", "--origin", Origin, "-X", "POST"];

        var text = StreamsKit.Run(5, ask);
        var quiet = StreamsKit.Run(5, [.. ask, "-q"]);
        var json = StreamsKit.Run(5, [.. ask, "--json"]);
        var form = StreamsKit.Run(5, [.. ask, "-d", "a=1", "--content-type", "application/x-www-form-urlencoded"]);
        Assert.Empty(site.Requests);

        foreach (var r in new[] { text, quiet, json, form }) Assert.Equal(1, r.Code);
        Assert.Contains("verdict    nothing was checked", text.Out);
        Assert.Contains("--actual", text.Out);
        Assert.StartsWith("nothing was checked", quiet.Out);
        foreach (var r in new[] { text, quiet, form })
        {
            Assert.DoesNotContain("the preflight allows it", r.Out);
            Assert.DoesNotContain("BLOCKED", r.Out, StringComparison.OrdinalIgnoreCase);
        }
        var root = JsonDocument.Parse(json.Out).RootElement;
        Assert.False(root.GetProperty("allowed").GetBoolean());
        Assert.Contains("nothing was checked", root.GetProperty("problems")[0].GetString());

        // Sent, it is judged by its answer.
        var sent = StreamsKit.Run(5, [.. ask, "--actual"]);
        Assert.Equal(1, sent.Code);
        Assert.Contains("verdict    blocked", sent.Out);
        Assert.Single(site.Requests);
    }

    [Fact]
    public async Task In_a_table_it_is_a_line_of_its_own_kind()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Access-Control-Allow-Origin: " + Origin));

        var r = StreamsKit.Run(5, "cors", site.BaseUrl + "/x", "--origin", Origin, "-X", "GET,POST");

        Assert.Equal(1, r.Code);
        Assert.Contains("allowed", r.Out);
        Assert.Contains("nothing was checked", r.Out.Split('\n').Single(l => l.Contains("POST")));
        Assert.DoesNotContain("preflight ok", r.Out);
        Assert.DoesNotContain("BLOCKED", r.Out);
    }

    [Fact]
    public async Task Two_addresses_that_were_not_asked_are_not_called_the_same()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));

        var r = StreamsKit.Run(5, "cors", site.BaseUrl + "/a", "--diff", site.BaseUrl + "/b", "--origin", Origin, "-X", "POST");

        Assert.Equal(1, r.Code);
        Assert.Contains("not checked", r.Out);
        Assert.DoesNotContain("behave identically", r.Out);
    }

    /// <summary>With a specification or a recording the methods are not the caller's choice.</summary>
    [Fact]
    public async Task A_sweep_and_a_recording_are_judged_by_what_could_be_checked()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(204, "No Content", "",
            "Access-Control-Allow-Origin: " + Origin, "Access-Control-Allow-Methods: DELETE"));
        using var folder = new Folder();
        string Spec(string operations) => folder.File("s.json", """{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{""" + operations + "}}}");
        string har = folder.File("r.har", $$$"""
            {"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":1,
             "request":{"method":"POST","url":"{{{site.BaseUrl}}}/beacon","httpVersion":"HTTP/1.1","headers":[{"name":"Origin","value":"{{{Origin}}}"},{"name":"Content-Type","value":"text/plain"}],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":-1},
             "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Access-Control-Allow-Origin","value":"{{{Origin}}}"}],"cookies":[],"content":{"size":0,"mimeType":"text/plain"},"redirectURL":"","headersSize":-1,"bodySize":-1},
             "cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}
            """);
        const string get = "\"get\":{\"responses\":{\"200\":{\"description\":\"d\"}}}", delete = "\"delete\":{\"responses\":{\"204\":{\"description\":\"d\"}}}";

        var both = StreamsKit.Run(5, "cors", "--from-openapi", Spec(get + "," + delete), "--base-url", site.BaseUrl, "--origin", Origin, "--preflight-only");
        var none = StreamsKit.Run(5, "cors", "--from-openapi", Spec(get), "--base-url", site.BaseUrl, "--origin", Origin, "--preflight-only");
        var live = StreamsKit.Run(5, "cors", "--from-har", har, "--live");

        Assert.True(both.Code == 0, both.Out + both.Err);
        Assert.Contains("nothing was checked", both.Out);
        Assert.Contains("1 of 2 operation check(s) allowed", both.Out);
        Assert.Equal(1, none.Code);
        Assert.True(live.Code == 0, live.Out + live.Err);
        Assert.Contains("unsent   POST", live.Out);
        Assert.All(site.Requests, r => Assert.StartsWith("OPTIONS ", r.RequestLine));
    }
}
