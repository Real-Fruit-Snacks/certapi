using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi cassette diff</c> and <c>cassette replay</c>: which exchanges are compared with
/// which, and recordings that a browser or a followed redirect made.</summary>
public class CassetteComparisonTests
{
    private static CassetteEntry Entry(string url, string body = "{}", string method = "GET", int status = 200) => new()
    {
        Method = method, Url = url, StatusCode = status, ResponseContentType = "application/json", ResponseBody = body
    };

    private static string Cassette(CliFolder folder, string name, params CassetteEntry[] entries)
    {
        var document = new CassetteDocument();
        foreach (var entry in entries)
        {
            entry.Index = document.Entries.Count;
            document.Entries.Add(entry);
        }
        CassetteArchive.Save(document, folder.File(name));
        return folder.File(name);
    }

    [Fact]
    public void Recordings_of_different_addresses_are_never_identical()
    {
        using var folder = new CliFolder();
        string left = Cassette(folder, "p.certsnap", Entry("http://h/v1/orders"));
        string right = Cassette(folder, "q.certsnap", Entry("http://h/v2/customers/9"));

        var (code, text, _) = folder.Run("cassette", "diff", left, right);

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("(2 compared: 0 identical, 2 different, 1 of them added, 1 of them missing)", text);
        Assert.Contains("[x] [0] GET http://h/v1/orders (200 vs -)", text);
        Assert.Contains("[x] [0] GET http://h/v2/customers/9 (- vs 200)", text);
    }

    [Fact]
    public void One_more_request_leaves_the_others_identical()
    {
        CassetteEntry[] Six() => [Entry("http://h/a", "[1]"), Entry("http://h/b?x=1&y=2", "[2]"), Entry("http://h/b?x=2", "[3]"),
                                  Entry("http://h/a", "[4]", "POST"), Entry("http://h/a", "[5]"), Entry("http://h/c", "[6]")];
        using var folder = new CliFolder();
        string left = Cassette(folder, "a.certsnap", Six());
        string right = Cassette(folder, "c.certsnap", [Entry("http://h/token"), .. Six()]);

        var (code, text, _) = folder.Run("cassette", "diff", left, right);
        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("(7 compared: 6 identical, 1 different, 1 of them added)", text);
        Assert.Contains("[x] [0] GET http://h/token (- vs 200)", text);

        (code, text, _) = folder.Run("cassette", "diff", right, left, "--json");
        Assert.Equal(ExitCodes.Failure, code);
        using var json = System.Text.Json.JsonDocument.Parse(text);
        Assert.Equal(6, json.RootElement.GetProperty("identicalCount").GetInt32());
        Assert.Equal(1, json.RootElement.GetProperty("differentCount").GetInt32());
        Assert.Equal(1, json.RootElement.GetProperty("missingCount").GetInt32());
        Assert.Equal(0, json.RootElement.GetProperty("addedCount").GetInt32());
        var entries = json.RootElement.GetProperty("entries");
        Assert.False(entries[0].TryGetProperty("rightIndex", out _));
        Assert.Equal(6, entries[6].GetProperty("index").GetInt32());
        Assert.Equal(5, entries[6].GetProperty("rightIndex").GetInt32());
    }

    [Fact]
    public void Repeated_requests_are_compared_in_order_and_the_host_does_not_matter()
    {
        var left = new CassetteDocument { Entries = [Entry("https://prod.example/job", "\"queued\""), Entry("https://prod.example/job", "\"done\"")] };
        var right = new CassetteDocument { Entries = [Entry("https://staging.example:8443/job", "\"queued\""), Entry("https://staging.example:8443/job", "\"failed\"")] };

        var report = CassetteArchive.Diff(left, right);

        Assert.Equal((1, 1, 0, 0), (report.IdenticalCount, report.DifferentCount, report.AddedCount, report.MissingCount));
        Assert.True(report.Entries[0].Identical);
        Assert.Contains("JSON $: value changed", Assert.Single(report.Entries[1].Differences));
    }

    [Fact]
    public void A_recording_with_credentials_is_paired_with_one_without_them()
    {
        const string secret = "https://user:pass@h/v1?api_key=K1&page=2";
        var left = new CassetteDocument { SecretsIncluded = true, Entries = [Entry(secret)] };
        var right = new CassetteDocument { Entries = [Entry(HarWriter.RecordedUrl(secret, includeSecrets: false))] };

        var report = CassetteArchive.Diff(left, right);

        Assert.True(report.Identical, CassetteArchive.FormatDiffText(report));
        Assert.DoesNotContain("K1", CassetteArchive.FormatDiffText(report));
    }

    private static string Har(params string[] entries) =>
        "{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"b\",\"version\":\"1\"},\"entries\":[" + string.Join(",", entries) + "]}}";

    private static string HarEntry(string url, string requestHeaders = "", string response = "\"status\":200,\"headers\":[],\"content\":{\"mimeType\":\"text/plain\",\"text\":\"ok\"}") =>
        $"{{\"request\":{{\"method\":\"GET\",\"url\":\"{url}\",\"headers\":[{requestHeaders}]}},\"response\":{{{response}}}}}";

    private const string PseudoHeaders =
        """{"name":":authority","value":"h"},{"name":":method","value":"GET"},{"name":":path","value":"/ok"},{"name":":scheme","value":"https"},{"name":"accept","value":"text/x"}""";

    [Fact]
    public async Task A_browser_recording_is_replayed_without_its_pseudo_headers_and_its_data_addresses()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var folder = new CliFolder();
        folder.Write("b.har", Har(HarEntry(server.BaseUrl + "/ok", PseudoHeaders), HarEntry("data:image/png;base64,AAEC" + new string('A', 500)), HarEntry(server.BaseUrl + "/last")));
        Assert.Equal(0, folder.Run("cassette", "record", folder.File("b.certsnap"), "--from-har", folder.File("b.har")).Code);
        Assert.DoesNotContain(CassetteArchive.Load(folder.File("b.certsnap")).Entries[0].RequestHeaders, h => h.Name.StartsWith(':'));

        var (code, text, err) = folder.Run("cassette", "replay", folder.File("b.certsnap"));

        Assert.True(code == 0, text + err);
        Assert.Equal(["GET /ok HTTP/1.1", "GET /last HTTP/1.1"], server.Requests.Select(r => r.RequestLine));
        Assert.Equal("text/x", server.Requests.First().Header("accept"));
        Assert.Contains("note: entry #1 is not replayed: 'data:image/png;base64,AAEC", err);
        Assert.True(err.Length < 300, err);

        // One recorded before they were left out holds them still.
        var older = Entry(server.BaseUrl + "/ok");
        older.RequestHeaders.Add(new CassetteHeader(":authority", "h"));
        (code, text, _) = folder.Run("cassette", "replay", Cassette(folder, "older.certsnap", older));
        Assert.True(code == 0, text);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task What_cannot_be_replayed_at_all_is_an_error_and_sends_nothing()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var folder = new CliFolder();
        string mixed = Cassette(folder, "mixed.certsnap", Entry(server.BaseUrl + "/first"), Entry("data:,x"), Entry("/relative"));

        var (code, _, err) = folder.Run("cassette", "replay", mixed);
        Assert.Equal(ExitCodes.Data, code);
        Assert.Contains("Entry #2 URL '/relative' is not an absolute http(s) URL (pass --base-url)", err);
        (code, _, err) = folder.Run("cassette", "replay", mixed, "--entry", "1");
        Assert.Equal(ExitCodes.Data, code);
        Assert.Contains("Entry #1 cannot be replayed: 'data:,x'", err);
        (code, _, err) = folder.Run("cassette", "replay", Cassette(folder, "data.certsnap", Entry("data:,x")), "--diff", "--fail-on-diff");
        Assert.Equal(ExitCodes.Data, code);
        Assert.Contains("Nothing to replay", err);
        Assert.Empty(server.Requests);

        Assert.Equal(0, folder.Run("cassette", "replay", mixed, "--base-url", server.BaseUrl).Code);
        Assert.Equal(["/first", "/relative"], server.Requests.Select(r => r.Path));
    }

    private static RawHttpServer Redirecting(string location = "/end") => new(r => r.Path == "/start"
        ? RawHttpServer.Response(302, "Found", "{\"moved\":true}", "Location: " + location, "Content-Type: application/json")
        : RawHttpServer.Response(200, "OK", "[1]", "Content-Type: application/json"));

    [Fact]
    public async Task A_recorded_redirect_is_compared_with_the_redirect()
    {
        await using var server = Redirecting();
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("send", server.BaseUrl + "/start", "-q", "--har", folder.File("r.har")).Code);
        Assert.Equal(0, folder.Run("cassette", "record", folder.File("r.certsnap"), "--from-har", folder.File("r.har")).Code);
        server.Requests.Clear();

        var (code, text, err) = folder.Run("cassette", "replay", folder.File("r.certsnap"), "--diff", "--fail-on-diff");

        Assert.True(code == 0, text + err);
        Assert.Equal(["/start", "/end"], server.Requests.Select(r => r.Path));

        // An archive may name the redirect and leave out what came with it.
        folder.Write("bare.har", Har(HarEntry(server.BaseUrl + "/start", "", "\"status\":302,\"headers\":[],\"redirectURL\":\"/end\",\"content\":{}")));
        Assert.Equal(0, folder.Run("cassette", "record", folder.File("bare.certsnap"), "--from-har", folder.File("bare.har")).Code);
        (code, text, err) = folder.Run("cassette", "replay", folder.File("bare.certsnap"), "--diff", "--fail-on-diff");
        Assert.True(code == 0, text + err);
    }

    [Fact]
    public async Task A_redirect_that_leads_elsewhere_is_a_difference()
    {
        await using var before = Redirecting();
        await using var after = Redirecting("/other");
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("cassette", "record", folder.File("r.certsnap"), "--url", before.BaseUrl + "/start", "--no-redirect").Code);

        var (code, text, _) = folder.Run("cassette", "replay", folder.File("r.certsnap"), "--base-url", after.BaseUrl, "--diff", "--fail-on-diff");

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("Response header 'Location' changed: /end -> /other", text);
    }

    [Fact]
    public async Task A_cassette_that_holds_the_final_answer_follows_the_redirect_again()
    {
        await using var server = Redirecting();
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("send", server.BaseUrl + "/start", "-q", "--cassette", folder.File("s.certsnap")).Code);
        Assert.Equal(200, Assert.Single(CassetteArchive.Load(folder.File("s.certsnap")).Entries).StatusCode);

        var (code, text, err) = folder.Run("cassette", "replay", folder.File("s.certsnap"), "--diff", "--fail-on-diff");

        Assert.True(code == 0, text + err);
    }

    [Fact]
    public async Task A_cassette_that_is_open_for_a_moment_is_written_when_it_closes()
    {
        using var folder = new CliFolder();
        string file = Cassette(folder, "busy.certsnap", Entry("http://h/a"));
        var reader = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);

        var save = Task.Run(() => CassetteArchive.AppendEntry(file, Entry("http://h/b")));
        // Long enough for the first attempt to have been refused; a slow machine only makes the test weaker.
        await Task.WhenAny(save, Task.Delay(100));
        reader.Dispose();
        await save;

        Assert.Equal(2, CassetteArchive.Load(file).Entries.Count);
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(file)!));   // and no temporary file is left
    }
}
