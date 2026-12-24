using System.IO;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An archive that cannot be written, or a body it has no room for, costs nothing else that was
/// asked for.</summary>
public sealed class HarOutputTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-har-output-").FullName;
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string At(string name) => Path.Combine(_dir, name);

    [Fact]
    public async Task A_run_shows_its_results_and_reports_and_then_what_became_of_the_archive()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        var state = new AppState();
        state.Collections.Add(new CollectionNode { Name = "one", Request = new RequestModel { Method = "GET", Path = server.BaseUrl + "/x" } });
        state.SaveTo(At("ws.json"));

        // A folder: no file can be written in its place.
        var r = StreamsKit.Run(5, "run", "--all", "--workspace", At("ws.json"), "--no-record", "--har", _dir,
            "--junit", At("j.xml"), "--md", At("r.md"), "--html-report", At("r.html"));

        Assert.Equal(1, r.Code);
        Assert.Contains("PASS", r.Out);
        Assert.Contains("1 passed", r.Out);
        foreach (string report in new[] { "j.xml", "r.md", "r.html" }) Assert.True(File.Exists(At(report)), report);
        Assert.StartsWith($"error: could not write --har {_dir}: ", r.Err.TrimEnd().Split('\n')[^1]);

        r = StreamsKit.Run(5, "run", "--all", "--workspace", At("ws.json"), "--no-record", "--har", _dir, "--json");
        Assert.Equal(1, r.Code);
        Assert.Equal(1, JsonDocument.Parse(r.Out).RootElement.GetProperty("summary").GetProperty("passed").GetInt32());
    }

    [Fact]
    public async Task A_send_still_writes_its_other_output_and_checks_its_assertions()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));

        var r = StreamsKit.Run(5, "send", server.BaseUrl + "/x", "--har", _dir, "--assert", "status == 200", "-w", "code %{http_code}");
        Assert.Equal(1, r.Code);
        Assert.Contains("code 200", r.Out);
        Assert.Contains("assertions: 1/1 passed", r.Err);
        Assert.Contains($"error: could not write --har {_dir}: ", r.Err);

        r = StreamsKit.Run(5, "send", server.BaseUrl + "/x", "--har", _dir, "--all-ips");
        Assert.Equal(1, r.Code);
        Assert.Contains("1 responded", r.Out);
        Assert.Contains($"error: could not write --har {_dir}: ", r.Err);
    }

    [Fact]
    public async Task An_archive_says_when_each_request_started_and_keeps_no_credentials_of_an_address()
    {
        await using var server = new RawHttpServer(r =>
        {
            Thread.Sleep(150);
            return r.Path.StartsWith("/x") ? RawHttpServer.Response(302, "Found", "", "Location: /y?access_token=TOPSECRET") : RawHttpServer.Response(200, "OK", "x");
        });
        var before = DateTimeOffset.UtcNow;
        Assert.Equal(0, StreamsKit.Run(5, "send", server.BaseUrl + "/x", "--har", At("a.har")).Code);
        var entries = HarReader.ParseFile(At("a.har")).Log.Entries;
        Assert.Equal(2, entries.Count);
        Assert.InRange(entries[0].StartedDateTime, before.AddMilliseconds(-20), before.AddSeconds(5));
        Assert.True(entries[0].StartedDateTime.AddMilliseconds(100) < entries[1].StartedDateTime);
        Assert.True(entries[1].StartedDateTime.AddMilliseconds(100) < DateTimeOffset.UtcNow);

        Assert.Equal(0, StreamsKit.Run(5, "send", server.BaseUrl + "/x", "--no-redirect", "--har", At("b.har")).Code);
        foreach (string name in new[] { "a.har", "b.har" }) Assert.DoesNotContain("TOPSECRET", File.ReadAllText(At(name)));
    }

    [Fact]
    public async Task A_redirected_answer_is_compared_with_the_recorded_answer_at_the_end()
    {
        string body = "same";
        await using var server = new RawHttpServer(r => r.Path == "/x"
            ? RawHttpServer.Response(302, "Found", "", "Location: /y") : RawHttpServer.Response(200, "OK", body));
        Assert.Equal(0, StreamsKit.Run(5, "send", server.BaseUrl + "/x", "--har", At("a.har")).Code);
        string[] again = ["send", server.BaseUrl + "/x", "--diff", At("a.har"), "--diff-fail"];
        Assert.Equal(0, StreamsKit.Run(5, again).Code);
        Assert.Equal(0, StreamsKit.Run(5, [.. again, "--no-redirect"]).Code);
        body = "other";
        Assert.Equal(1, StreamsKit.Run(5, again).Code);
    }

    // One JSON string holds 166,666,666 characters. Base64 of more bytes than this is longer.
    private const int TooManyBytes = 125_000_001;

    private static byte[] Binary()
    {
        var body = new byte[TooManyBytes];
        body[0] = 0xFF;
        return body;
    }

    [Fact]
    public void A_body_with_no_room_in_the_archive_leaves_the_reason_in_its_place()
    {
        byte[] body = Binary();
        var entry = HarWriter.FromExchange(
            new ApiRequest { Method = HttpMethod.Post, Url = "http://a.test/", BodyBytes = body },
            new ApiResponse { StatusCode = 200, Body = body }, includeSecrets: false);
        File.WriteAllText(At("big.har"), HarWriter.Write([entry], "1.0"));

        entry = Assert.Single(HarReader.ParseFile(At("big.har")).Log.Entries);
        Assert.Equal(TooManyBytes, entry.Response.Content.Size);
        Assert.Equal("", entry.Response.Content.Text);
        Assert.StartsWith("body not kept: 125,000,001 bytes ", entry.Response.Content.Comment);
        // A replay must not send the request without its body.
        Assert.StartsWith("body not kept: 125,000,001 bytes ", HarReader.MissingBody(entry));
    }

    [Fact]
    public void Text_has_more_room_than_what_has_to_be_base64()
    {
        Assert.False(HarWriter.FitsJson(Binary()));
        Assert.True(HarWriter.FitsJson(new byte[TooManyBytes]));
        Assert.False(HarWriter.FitsJson(new byte[166_666_667]));
    }

    [Fact]
    public void Send_json_says_that_it_left_the_body_out()
    {
        byte[] body = Binary();
        using var server = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(body, ct);
        });

        var r = StreamsKit.Run(5, "send", server.Http(), "--json", "--har", At("a.har"));

        Assert.Equal(1, r.Code);
        var envelope = JsonDocument.Parse(r.Out).RootElement;
        Assert.Equal(200, envelope.GetProperty("status").GetInt32());
        Assert.Equal(TooManyBytes, envelope.GetProperty("sizeBytes").GetInt32());
        Assert.False(envelope.TryGetProperty("bodyBase64", out _));
        string note = envelope.GetProperty("notes")[0].GetString()!;
        Assert.Contains("is not in the JSON", note);
        Assert.Contains("error: " + note, r.Err);
        Assert.Contains("wrote HAR to ", r.Err);
    }
}
