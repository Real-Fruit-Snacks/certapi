using System.IO;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An archive lists a redirect and the request it led to as two entries, so a replay sends each of
/// them once and compares the redirect with the redirect.</summary>
public sealed class HarRedirectReplayTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-har-redirect-").FullName;
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string At(string name) => Path.Combine(_dir, name);

    private static RawHttpServer Server() => new(r => r.Path switch
    {
        "/s/p307" => RawHttpServer.Response(307, "Temporary Redirect", "moved", "Location: /orders", "Content-Type: text/plain"),
        "/s/token" => RawHttpServer.Response(302, "Found", "", "Location: /orders?access_token=abc123"),
        _ => RawHttpServer.Response(200, "OK", "{\"ok\":true}", "Content-Type: application/json")
    });

    private static string[] Lines(RawHttpServer server) =>
        server.Requests.Select(r => $"{r.RequestLine.Split(' ')[0]} {r.Path} {Encoding.UTF8.GetString(r.Body)}".TrimEnd()).ToArray();

    [Fact]
    public async Task A_recorded_redirect_and_its_target_are_each_sent_once()
    {
        await using var server = Server();
        Assert.Equal(0, StreamsKit.Run(5, "send", server.BaseUrl + "/s/p307", "-d", "{\"o\":1}", "--har", At("a.har")).Code);
        string[] recorded = ["POST /s/p307 {\"o\":1}", "POST /orders {\"o\":1}"];
        Assert.Equal(recorded, Lines(server));
        server.Requests.Clear();

        var replay = StreamsKit.Run(5, "run", At("a.har"));
        Assert.True(replay.Code == 0, replay.Out + replay.Err);
        Assert.Contains("2 passed", replay.Out);
        Assert.Equal(recorded, Lines(server));
        server.Requests.Clear();

        var diff = StreamsKit.Run(5, "run", "--diff-har", At("a.har"));
        Assert.True(diff.Code == 0, diff.Out + diff.Err);
        Assert.Equal(recorded, Lines(server));
    }

    [Fact]
    public async Task Following_is_still_there_for_who_asks_for_it()
    {
        await using var server = Server();
        StreamsKit.Run(5, "send", server.BaseUrl + "/s/p307", "-d", "{\"o\":1}", "--har", At("a.har"));
        server.Requests.Clear();

        Assert.Equal(0, StreamsKit.Run(5, "run", At("a.har"), "-L").Code);
        Assert.Equal(3, server.Requests.Count);
    }

    [Fact]
    public async Task An_entry_recorded_with_its_final_answer_is_followed_to_it()
    {
        await using var server = Server();
        Archive(server.BaseUrl + "/s/token", 200);

        var replay = StreamsKit.Run(5, "run", At("b.har"));
        Assert.True(replay.Code == 0, replay.Out + replay.Err);
        Assert.Equal(["GET /s/token", "GET /orders?access_token=abc123"], Lines(server));
    }

    [Fact]
    public async Task A_redirect_listed_without_its_headers_is_compared_by_its_status()
    {
        await using var server = Server();
        Archive(server.BaseUrl + "/s/p307", 307);
        var same = StreamsKit.Run(5, "run", "--diff-har", At("b.har"));
        Assert.True(same.Code == 0, same.Out + same.Err);

        Archive(server.BaseUrl + "/s/p307", 302);
        Assert.Equal(1, StreamsKit.Run(5, "run", "--diff-har", At("b.har")).Code);
        // Another redirect than the recorded one is not a pass without the comparison either.
        Assert.Equal(1, StreamsKit.Run(5, "run", At("b.har")).Code);
    }

    [Fact]
    public async Task A_redirects_headers_are_archived_without_the_credentials_in_its_address()
    {
        await using var server = Server();
        StreamsKit.Run(5, "send", server.BaseUrl + "/s/token", "--har", At("a.har"));
        Assert.DoesNotContain("abc123", File.ReadAllText(At("a.har")));

        var hop = HarReader.ParseFile(At("a.har")).Log.Entries[0].Response;
        Assert.Equal(302, hop.Status);
        Assert.StartsWith("/orders?access_token=", hop.Headers.Single(h => h.Name == "Location").Value);

        // The archive has the address without its token, so that is what the answer is compared with.
        var diff = StreamsKit.Run(5, "run", "--diff-har", At("a.har"));
        Assert.True(diff.Code == 0, diff.Out + diff.Err);

        StreamsKit.Run(5, "send", server.BaseUrl + "/s/token", "--har", At("a.har"), "--har-include-secrets");
        Assert.Equal("/orders?access_token=abc123",
            HarReader.ParseFile(At("a.har")).Log.Entries[0].Response.Headers.Single(h => h.Name == "Location").Value);
    }

    private void Archive(string url, int status) => File.WriteAllText(At("b.har"), HarWriter.Write([new HarEntry
    {
        Request = new HarRequest { Method = "GET", Url = url },
        Response = new HarResponse { Status = status }
    }], "1.0"));
}
