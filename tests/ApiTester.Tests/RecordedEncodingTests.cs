using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A recorded answer that was compressed: whichever way the recording holds the body, what is
/// replayed has headers that fit it.</summary>
public class RecordedEncodingTests
{
    private static readonly string Json = "{\"items\":[" + string.Join(",", Enumerable.Range(0, 30_000).Select(i => $"{{\"id\":{i}}}")) + "]}";

    private static byte[] Encoded(string encoding, byte[] plain)
    {
        using var packed = new MemoryStream();
        using (Stream encoder = encoding switch
        {
            "gzip" => new GZipStream(packed, CompressionLevel.Fastest, leaveOpen: true),
            "br" => new BrotliStream(packed, CompressionLevel.Fastest, leaveOpen: true),
            "bare deflate" => new DeflateStream(packed, CompressionLevel.Fastest, leaveOpen: true),
            _ => new ZLibStream(packed, CompressionLevel.Fastest, leaveOpen: true)
        })
            encoder.Write(plain);
        return packed.ToArray();
    }

    private static HarEntry Entry(string encoding, string text, bool base64) => new()
    {
        Request = new HarRequest { Method = "GET", Url = "https://api.example.com/items" },
        Response = new HarResponse
        {
            Status = 200, StatusText = "OK",
            Headers = [new("Content-Type", "application/json"), new("content-encoding", encoding)],
            Content = new HarContent { MimeType = "application/json", Text = text, Encoding = base64 ? "base64" : null }
        }
    };

    private static RecordedResponse Replayed(string encoding, string text, bool base64)
    {
        var har = new Har();
        har.Log.Entries.Add(Entry(encoding, text, base64));
        return new HarReplaySource(har).Match("GET", "/items", out _)!;
    }

    private static string? EncodingOf(RecordedResponse r) =>
        r.Headers.FirstOrDefault(h => h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)).Value;

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    [InlineData("deflate")]
    [InlineData("zstd")]
    public void Text_is_replayed_without_the_encoding_it_no_longer_has(string encoding)
    {
        var replayed = Replayed(encoding, Json, base64: false);

        Assert.Null(EncodingOf(replayed));
        Assert.Equal(Json, Encoding.UTF8.GetString(replayed.Body));
    }

    [Theory]
    [InlineData("gzip", "gzip")]
    [InlineData("br", "br")]
    [InlineData("deflate", "deflate")]
    [InlineData("deflate", "bare deflate")]
    public void Bytes_that_are_still_compressed_keep_the_header(string header, string encoding)
    {
        byte[] sent = Encoded(encoding, Encoding.UTF8.GetBytes(Json));
        var replayed = Replayed(header, Convert.ToBase64String(sent), base64: true);

        Assert.Equal(header, EncodingOf(replayed));
        Assert.Equal(sent, replayed.Body);
    }

    [Fact]
    public void Zstandard_is_known_by_its_first_bytes()
    {
        Assert.Equal("zstd", EncodingOf(Replayed("zstd", Convert.ToBase64String([0x28, 0xB5, 0x2F, 0xFD, 0, 1, 2]), base64: true)));
        Assert.Null(EncodingOf(Replayed("zstd", Convert.ToBase64String("wOF2 a font"u8), base64: true)));
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    public void A_picture_that_a_browser_saved_decoded_loses_the_header(string encoding)
    {
        byte[] picture = [0x89, .. "PNG\r\n\u001a\n"u8, .. new byte[200]];
        Assert.Null(EncodingOf(Replayed(encoding, Convert.ToBase64String(picture), base64: true)));
    }

    [Fact]
    public void Bytes_that_only_begin_like_brotli_are_not_taken_for_it()
    {
        // BrotliStream reads some of these to the end of the bytes without a complaint.
        var random = new Random(5);
        int begun = 0;
        for (int i = 0; i < 300; i++)
        {
            var bytes = new byte[500];
            random.NextBytes(bytes);
            try
            {
                using var stream = new BrotliStream(new MemoryStream(bytes), CompressionMode.Decompress);
                stream.CopyTo(Stream.Null);
                begun++;
            }
            catch (InvalidOperationException) { }
            Assert.False(RecordedBody.IsEncoded(bytes, "br"));
            Assert.Null(RecordedBody.Decode(bytes, "br"));
        }
        Assert.NotEqual(0, begun);
    }

    [Fact]
    public void Several_encodings_are_taken_off_from_the_last_to_the_first()
    {
        byte[] sent = Encoded("br", Encoded("gzip", "hello"u8.ToArray()));

        Assert.True(RecordedBody.IsEncoded(sent, "gzip, br"));
        Assert.Equal("hello"u8.ToArray(), RecordedBody.Decode(sent, "gzip, br"));
        Assert.Null(RecordedBody.Decode(sent, "br, gzip"));
    }

    [Theory]
    [InlineData("mock", false)]
    [InlineData("mock", true)]
    [InlineData("serve", false)]
    [InlineData("serve", true)]
    [InlineData("twin", false)]
    [InlineData("twin", true)]
    [InlineData("twin --cassette", true)]
    public async Task A_client_can_read_the_replayed_answer(string command, bool stillCompressed)
    {
        using var dir = new Folder();
        byte[] plain = Encoding.UTF8.GetBytes(Json);
        var entry = stillCompressed ? Entry("br", Convert.ToBase64String(Encoded("br", plain)), base64: true) : Entry("br", Json, base64: false);
        string recording = command.EndsWith("--cassette") ? dir.At("session.certsnap") : dir.File("session.har", HarWriter.Write([entry], "1"));
        if (command.EndsWith("--cassette"))
            CassetteArchive.Save(new CassetteDocument
            {
                Entries =
                {
                    new CassetteEntry
                    {
                        Url = "https://api.example.com/items", StatusCode = 200, ResponseContentType = "application/json",
                        ResponseHeaders = { new("Content-Encoding", "br") }, ResponseBody = entry.Response.Content.Text, ResponseBodyEncoding = "base64"
                    }
                }
            }, recording);

        await using var server = await RunningCommand.StartAsync(port => command switch
        {
            "mock" => ["mock", "--har", recording, "--port", $"{port}", "-q"],
            "serve" => ["serve", "http://127.0.0.1:1", "--replay", recording, "--port", $"{port}", "--no-proxy"],
            "twin" => ["twin", "--har", recording, "--port", $"{port}"],
            _ => ["twin", "--cassette", recording, "--port", $"{port}"]
        });
        using var http = new HttpClient(new HttpClientHandler { AutomaticDecompression = DecompressionMethods.All, UseProxy = false }) { Timeout = Wire.Limit };

        Assert.Equal(Json, await http.GetStringAsync(server.Origin + "/items"));
    }

    [Fact]
    public async Task Twin_answers_what_it_cannot_decode_with_its_header()
    {
        using var dir = new Folder();
        byte[] sent = [0x28, 0xB5, 0x2F, 0xFD, 0, 1, 2];
        string recording = dir.File("session.har", HarWriter.Write([Entry("zstd", Convert.ToBase64String(sent), base64: true)], "1"));
        await using var twin = await RunningCommand.StartAsync(port => ["twin", "--har", recording, "--port", $"{port}"]);
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { Timeout = Wire.Limit };

        using var answer = await http.GetAsync(twin.Origin + "/items");

        Assert.Equal("zstd", Assert.Single(answer.Content.Headers.ContentEncoding));
        Assert.Equal(sent, await answer.Content.ReadAsByteArrayAsync());
    }
}
