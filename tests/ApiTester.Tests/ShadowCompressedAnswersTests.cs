using System.IO;
using System.IO.Compression;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Cli;

namespace ApiTester.Tests;

/// <summary>`serve --shadow` compares what an answer says, also when it is compressed.</summary>
public class ShadowCompressedAnswersTests
{
    private static byte[] Compressed(string text, string coding)
    {
        using var made = new MemoryStream();
        using (Stream into = coding == "br" ? new BrotliStream(made, CompressionLevel.Fastest) : new GZipStream(made, CompressionLevel.Fastest))
            into.Write(Encoding.UTF8.GetBytes(text));
        return made.ToArray();
    }

    private static async Task<ShadowDiffRecord> CompareAsync(byte[] primary, byte[] shadow, string coding)
    {
        using var canary = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: {coding}\r\nContent-Length: {shadow.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(shadow, ct);
        });
        await using var engine = new TrafficShadowEngine(new ShadowOptions(new Uri(canary.Http()), IgnoreJsonPaths: ["ts"]));
        Assert.True(engine.TryEnqueue(new("GET", "/x", [], null, [], new ResponseSnapshot(200,
            [new("Content-Type", "application/json"), new("Content-Encoding", coding)], primary, "application/json"), 1)));
        await engine.FlushAndWriteOutputsAsync(ServeFixture.Limit);
        return Assert.Single(engine.GetDiffs());
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    public async Task The_same_JSON_is_the_same_and_an_ignored_field_is_ignored(string coding)
    {
        var record = await CompareAsync(Compressed("""{"a":1,"b":2,"ts":10}""", coding), Compressed("""{"b":2,"a":1,"ts":11}""", coding), coding);

        Assert.Empty(record.BodyDiffs);
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    public async Task A_field_that_differs_is_named(string coding)
    {
        var record = await CompareAsync(Compressed("""{"total":1}""", coding), Compressed("""{"total":2}""", coding), coding);

        Assert.Contains("total", Assert.Single(record.BodyDiffs).ToString());
    }

    [Fact]
    public async Task A_body_that_is_not_in_its_encoding_is_compared_by_its_bytes()
    {
        var record = await CompareAsync("one"u8.ToArray(), "two"u8.ToArray(), "gzip");

        Assert.False(record.Identical);
    }

    [Fact]
    public async Task An_encoding_in_two_headers_is_read_as_one()
    {
        using var canary = StreamsKit.Peer.Http("application/json", """{"b":2,"a":1}""");
        await using var engine = new TrafficShadowEngine(new ShadowOptions(new Uri(canary.Http())));
        Assert.True(engine.TryEnqueue(new("GET", "/x", [], null, [], new ResponseSnapshot(200,
            [new("Content-Type", "application/json"), new("Content-Encoding", "gzip"), new("Content-Encoding", "identity")], Compressed("""{"a":1,"b":2}""", "gzip"), "application/json"), 1)));
        await engine.FlushAndWriteOutputsAsync(ServeFixture.Limit);
        Assert.Empty(Assert.Single(engine.GetDiffs()).BodyDiffs);
    }

    [Fact]
    public async Task Headers_that_belong_to_the_callers_connection_are_not_sent_to_the_shadow()
    {
        string got = "";
        using var canary = new StreamsKit.Peer(async (stream, ct) =>
        {
            got = await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"u8.ToArray(), ct);
        });
        await using var engine = new TrafficShadowEngine(new ShadowOptions(new Uri(canary.Http())));
        Assert.True(engine.TryEnqueue(new("GET", "/x", [new("Connection", "keep-alive, X-Own"), new("X-Own", "1"), new("Keep-Alive", "timeout=5"), new("X-End", "2")], null, [],
            new ResponseSnapshot(200, [], "ok"u8.ToArray(), null), 1)));
        await engine.FlushAndWriteOutputsAsync(ServeFixture.Limit);

        Assert.Equal("2", StreamsKit.Header(got, "X-End"));
        Assert.Null(StreamsKit.Header(got, "X-Own"));
        Assert.Null(StreamsKit.Header(got, "Keep-Alive"));
    }
}
