using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A cassette made from compressed bodies: they are kept as the text they are, without the
/// credentials in them, and whatever reads the cassette finds headers that fit.</summary>
public class CompressedRecordingTests
{
    private const string Plain = """{"access_token":"SEKRETTOKEN","password":"hunter2","items":[1,2]}""";
    private const string Redacted = """{"access_token":"[REDACTED]","password":"[REDACTED]","items":[1,2]}""";

    private static byte[] Encoded(string encoding, string text)
    {
        using var packed = new MemoryStream();
        using (Stream encoder = encoding == "br" ? new BrotliStream(packed, CompressionMode.Compress, true) : new GZipStream(packed, CompressionMode.Compress, true))
            encoder.Write(Encoding.UTF8.GetBytes(text));
        return packed.ToArray();
    }

    private static List<HarNameValue> Headers(string encoding, int length) =>
        [new("Content-Type", "application/json"), new("content-encoding", encoding), new("Content-Length", $"{length}"), new("X-Own", "1")];

    private static Har Recorded(byte[] body, string encoding, string? text = null)
    {
        var har = new Har();
        har.Log.Entries.Add(new HarEntry
        {
            Request = new HarRequest
            {
                Method = "POST", Url = "https://api.example.com/v1/login", Headers = Headers(encoding, body.Length),
                PostData = new HarPostData { MimeType = "application/json", Text = Convert.ToBase64String(body), Encoding = "base64" }
            },
            Response = new HarResponse
            {
                Status = 200, StatusText = "OK", Headers = Headers(encoding, body.Length),
                Content = new HarContent { MimeType = "application/json", Text = text ?? Convert.ToBase64String(body), Encoding = text is null ? "base64" : null }
            }
        });
        return har;
    }

    /// <summary>A cassette that holds the bodies as they were sent.</summary>
    private static CassetteDocument WithBytes(byte[] body, bool secretsIncluded = false) => new()
    {
        SecretsIncluded = secretsIncluded,
        Entries =
        {
            new CassetteEntry
            {
                Method = "POST", Url = "https://api.example.com/v1/login", StatusCode = 200,
                RequestHeaders = [new("Content-Encoding", "gzip")], RequestContentType = "application/json",
                RequestBody = Convert.ToBase64String(body), RequestBodyEncoding = "base64",
                ResponseHeaders = [new("Content-Type", "application/json"), new("Content-Encoding", "gzip"), new("X-Own", "1")], ResponseContentType = "application/json",
                ResponseBody = Convert.ToBase64String(body), ResponseBodyEncoding = "base64"
            }
        }
    };

    private static void AssertPlain(CassetteEntry entry, string body)
    {
        Assert.Equal((body, null), (entry.RequestBody, entry.RequestBodyEncoding));
        Assert.Equal((body, null), (entry.ResponseBody, entry.ResponseBodyEncoding));
        foreach (var headers in new[] { entry.RequestHeaders, entry.ResponseHeaders })
            Assert.DoesNotContain(headers, h => h.Name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) || h.Name == "Content-Length");
        Assert.Contains(entry.ResponseHeaders, h => h.Name == "X-Own");
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    public void A_HAR_with_compressed_bodies_becomes_text_without_its_credentials(string encoding)
    {
        var har = Recorded(Encoded(encoding, Plain), encoding);

        AssertPlain(Assert.Single(CassetteArchive.FromHar(har).Entries), Redacted);
        AssertPlain(Assert.Single(CassetteArchive.FromHar(har, includeSecrets: true).Entries), Plain);
    }

    [Theory]
    [InlineData("gzip")]     // not compressed, whatever the header says
    [InlineData("zstd")]
    public void Bytes_that_cannot_be_decoded_stay_with_their_header(string encoding)
    {
        byte[] bytes = [0xff, 0xfe, 1, 2];

        var entry = Assert.Single(CassetteArchive.FromHar(Recorded(bytes, encoding)).Entries);

        Assert.Equal((Convert.ToBase64String(bytes), "base64"), (entry.ResponseBody, entry.ResponseBodyEncoding));
        Assert.Contains(entry.ResponseHeaders, h => h.Name == "content-encoding");
        Assert.Contains(entry.ResponseHeaders, h => h.Name == "Content-Length");
    }

    [Fact]
    public void A_text_body_in_a_HAR_has_no_encoding_left()
    {
        var entry = Assert.Single(CassetteArchive.FromHar(Recorded(Encoded("gzip", Plain), "gzip", text: Plain)).Entries);

        AssertPlain(entry, Redacted);
    }

    [Fact]
    public void An_exchange_recorded_as_it_was_sent_is_kept_as_text_too()
    {
        byte[] body = Encoded("gzip", Plain);
        KeyValuePair<string, string>[] headers = [new("Content-Encoding", "gzip"), new("Content-Length", $"{body.Length}"), new("X-Own", "1")];

        AssertPlain(CassetteArchive.FromExchange(0,
            new ApiRequest { Method = HttpMethod.Post, Url = "https://api.example.com/v1/login", Headers = headers, BodyBytes = body, ContentType = "application/json" },
            new ApiResponse { StatusCode = 200, Headers = headers, Body = body, ContentType = "application/json" }), Redacted);
    }

    [Fact]
    public void What_leaves_a_cassette_with_compressed_bodies_holds_no_credential()
    {
        var cassette = WithBytes(Encoded("gzip", Plain));

        AssertPlain(Assert.Single(CassetteArchive.RedactDocument(cassette).Entries), Redacted);
        var entry = Assert.Single(CassetteArchive.ExportHar(cassette).Log.Entries);
        Assert.Equal((Redacted, null, Redacted.Length), (entry.Response.Content.Text, entry.Response.Content.Encoding, (int)entry.Response.Content.Size));
        Assert.Equal((Redacted, null), (entry.Request.PostData!.Text, entry.Request.PostData.Encoding));
        Assert.Equal(["Content-Type", "X-Own"], entry.Response.Headers.Select(h => h.Name));
        Assert.Empty(entry.Request.Headers);
    }

    [Fact]
    public void With_the_secrets_a_HAR_gets_the_bytes_and_their_header()
    {
        byte[] body = Encoded("gzip", Plain);

        var entry = Assert.Single(CassetteArchive.ExportHar(WithBytes(body, secretsIncluded: true), includeSecrets: true).Log.Entries);

        Assert.Equal((Convert.ToBase64String(body), "base64"), (entry.Response.Content.Text, entry.Response.Content.Encoding));
        Assert.Contains(entry.Response.Headers, h => h.Name == "Content-Encoding");
    }

    [Fact]
    public void A_compressed_recording_and_a_plain_one_of_the_same_answer_are_the_same()
    {
        byte[] body = Encoded("gzip", Plain);
        var plain = CassetteArchive.FromHar(Recorded(body, "gzip"));

        Assert.True(CassetteArchive.Diff(WithBytes(body), plain).Identical);
        Assert.True(CassetteArchive.Diff(plain, WithBytes(body)).Identical);
        Assert.False(CassetteArchive.Diff(plain, WithBytes(Encoded("gzip", Plain.Replace("[1,2]", "[1,3]")))).Identical);

        KeyValuePair<string, string>[] headers = [new("Content-Type", "application/json"), new("Content-Encoding", "gzip"), new("X-Own", "1")];
        Assert.Empty(CassetteArchive.CompareWithLive(plain.Entries[0],
            new ApiResponse { StatusCode = 200, Headers = headers, Body = body, ContentType = "application/json" }).Differences);
    }

    [Fact]
    public void The_twin_and_the_generated_client_read_it()
    {
        using var folder = new CliFolder();
        string har = folder.Write("s.har", HarWriter.Write(Recorded(Encoded("gzip", Plain), "gzip").Log.Entries, "1"));

        var (code, sdk, err) = folder.Run("export", "sdk", "typescript", "--from-har", har);
        Assert.True(code == 0, err);
        Assert.Contains("items", sdk);
        Assert.DoesNotContain("ArrayBuffer", sdk);

        (code, _, err) = folder.Run("cassette", "record", folder.File("s.certsnap"), "--from-har", har);
        Assert.True(code == 0, err);
        using var twin = new DigitalTwinEngine();
        twin.LoadCassette(CassetteArchive.Load(folder.File("s.certsnap")));
        var answer = twin.Handle("POST", "/v1/login", Encoding.UTF8.GetBytes(Redacted));
        Assert.Equal((200, Redacted), (answer.StatusCode, Encoding.UTF8.GetString(answer.Body)));
        Assert.DoesNotContain(answer.Headers ?? [], h => h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase));
    }
}
