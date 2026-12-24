using System.Text;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`mock --har`, `serve --replay` and `twin --har`: a request that was recorded is answered from
/// its own recording, however its address is written.</summary>
public class RecordedRequestMatchTests
{
    private static string Entry(string url, int status, string body, string queryString = "[]") => $$"""
        {"startedDateTime":"2026-01-01T00:00:00Z","time":1,
         "request":{"method":"GET","url":{{JsonSerializer.Serialize(url)}},"httpVersion":"HTTP/1.1","headers":[],"queryString":{{queryString}},"cookies":[],"headersSize":-1,"bodySize":-1 },
         "response":{"status":{{status}},"statusText":"","httpVersion":"HTTP/1.1","headers":[],"cookies":[],"content":{"size":1,"mimeType":"text/plain","text":"{{body}}" },"redirectURL":"","headersSize":-1,"bodySize":-1},
         "cache":{},"timings":{"send":0,"wait":1,"receive":0} }
        """;

    private static string Har(params string[] entries) =>
        """{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[""" + string.Join(",", entries) + "]}}";

    private static string? Replay(string har, string pathAndQuery, out ReplayMatch kind)
    {
        using var folder = new Folder();
        var source = new HarReplaySource(HarReader.ParseFile(folder.File("r.har", har)));
        return source.Match("GET", pathAndQuery, out kind) is { } answer ? Encoding.UTF8.GetString(answer.Body) : null;
    }

    /// <summary>Browsers list the values of a query as they were sent, and other programs decoded.</summary>
    [Theory]
    [InlineData("a%20b", "c%20d")]
    [InlineData("a b", "c d")]
    public void An_encoded_query_finds_its_own_answer(string first, string second)
    {
        string har = Har(
            Entry("https://api.example/find?q=a%20b", 200, "first", $$"""[{"name":"q","value":"{{first}}"}]"""),
            Entry("https://api.example/find?q=c%20d", 200, "second", $$"""[{"name":"q","value":"{{second}}"}]"""));

        Assert.Equal("second", Replay(har, "/find?q=c%20d", out var kind));
        Assert.Equal(ReplayMatch.Exact, kind);
        Assert.Equal("first", Replay(har, "/find?q=a+b", out _));
    }

    [Fact]
    public void A_recording_that_has_the_query_only_as_a_list_is_matched_by_the_list()
    {
        string har = Har(
            Entry("https://api.example/find", 200, "first", """[{"name":"q","value":"1"}]"""),
            Entry("https://api.example/find", 200, "second", """[{"name":"q","value":"2"}]"""));

        Assert.Equal("second", Replay(har, "/find?q=2", out _));
    }

    [Theory]
    [InlineData("/a%7Eb")]
    [InlineData("/%41bc")]
    [InlineData("/c%c3%a9")]
    [InlineData("/x|y^z")]
    [InlineData("/d/./e")]
    [InlineData("/d/../e")]
    public async Task A_path_is_found_as_it_was_recorded(string path)
    {
        string har = Har(Entry("https://api.example" + path, 200, "mine"));

        Assert.Equal("mine", Replay(har, path, out _));

        using var folder = new Folder();
        await using var twin = await RunningCommand.StartAsync(port => ["twin", "--har", folder.File("r.har", har), "--port", $"{port}"]);
        var answer = await Wire.SendAsync(twin.Port, $"GET {path} HTTP/1.1", "Connection: close");
        Assert.Equal("mine", answer.Body);
    }

    [Fact]
    public async Task A_request_that_got_no_answer_does_not_hide_the_one_that_did()
    {
        string har = Har(Entry("https://api.example/orders", 0, ""), Entry("https://api.example/orders", 200, "real"),
            Entry("https://api.example/blocked", 0, ""));
        using var folder = new Folder();
        string file = folder.File("r.har", har);

        foreach (string command in new[] { "mock", "twin" })
        {
            await using var server = await RunningCommand.StartAsync(port => [command, "--har", file, "--port", $"{port}"]);
            Assert.Equal("real", (await Wire.SendAsync(server.Port, "GET /orders HTTP/1.1", "Connection: close")).Body);
            Assert.DoesNotContain("HTTP/1.1 0", (await Wire.SendAsync(server.Port, "GET /blocked HTTP/1.1", "Connection: close")).Text);
        }
    }
}
