using System.Net.Http;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Credentials in a recorded body whose text is not UTF-8. The charset decides how the body is kept,
/// not whether its credentials are taken out of it.</summary>
public class RecordedBodyCharsetTests
{
    private const string Secret = "tok-SECRET-12345";
    private const string Json = "{\"name\":\"Jos\u00e9\",\"access_token\":\"" + Secret + "\",\"n\":[1,2]}";
    private const string AsciiJson = "{\"name\":\"Jose\",\"access_token\":\"" + Secret + "\"}";

    private static byte[] Bytes(Encoding encoding, string text, bool mark = false) =>
        mark ? [.. encoding.GetPreamble(), .. encoding.GetBytes(text)] : encoding.GetBytes(text);

    // "表" in Shift_JIS and Big5-like charsets ends in the byte of a backslash, which is no escape there.
    private static byte[] WithTrailingBackslash(byte lead) =>
        [.. "{\"name\":\""u8, lead, (byte)'\\', .. Encoding.ASCII.GetBytes("\",\"access_token\":\"" + Secret + "\"}")];

    private static byte[] Multipart() =>
        [.. "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"u8, .. Encoding.ASCII.GetBytes(Secret),
         .. "\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"p.png\"\r\nContent-Type: image/png\r\n\r\n"u8,
         0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, .. "\r\n--b--\r\n"u8];

    /// <summary>What has to be hidden: the body, its type, and the charset to look for the secret in.</summary>
    public static TheoryData<string, byte[], string?> Hidden => new()
    {
        { "Latin-1, declared", Bytes(Encoding.Latin1, Json), "application/json; charset=iso-8859-1" },
        { "Latin-1, not declared", Bytes(Encoding.Latin1, Json), "application/json" },
        { "Latin-1 without a type", Bytes(Encoding.Latin1, Json), null },
        { "Latin-1 as octets", Bytes(Encoding.Latin1, Json), "application/octet-stream" },
        { "Latin-1 form", Bytes(Encoding.Latin1, "user=Jos\u00e9&password=" + Secret), "application/x-www-form-urlencoded" },
        { "Latin-1 XML", Bytes(Encoding.Latin1, "<l><u>Jos\u00e9</u><password>" + Secret + "</password></l>"), "text/xml; charset=iso-8859-1" },
        { "Latin-1 event stream", Bytes(Encoding.Latin1, "data: " + Json + "\n\n"), "text/event-stream" },
        { "Latin-1 with an escaped quote after a letter", Bytes(Encoding.Latin1, "{\"name\":\"Jos\u00e9\\\"s\",\"access_token\":\"" + Secret + "\"}"), "application/json" },
        { "Latin-1 with a NUL in it", Bytes(Encoding.Latin1, "{\"name\":\"Jos\u00e9\0\",\"access_token\":\"" + Secret + "\"}"), "application/json" },
        { "Latin-1, cut off", Bytes(Encoding.Latin1, "{\"name\":\"Jos\u00e9\",\"access_token\":\"" + Secret), "application/json" },
        { "UTF-16, declared", Bytes(Encoding.Unicode, Json), "application/json; charset=utf-16" },
        { "UTF-16, only ASCII letters", Bytes(Encoding.Unicode, AsciiJson), "application/json" },
        { "UTF-16, not declared", Bytes(Encoding.Unicode, Json), "application/json" },
        { "UTF-16 with a mark", Bytes(Encoding.Unicode, Json, mark: true), null },
        { "UTF-16BE, declared", Bytes(Encoding.BigEndianUnicode, Json), "application/json; charset=utf-16be" },
        { "UTF-16BE under the plain name", Bytes(Encoding.BigEndianUnicode, Json), "application/json; charset=utf-16" },
        { "UTF-16BE, only ASCII letters", Bytes(Encoding.BigEndianUnicode, AsciiJson), "application/json" },
        { "UTF-16BE with a mark", Bytes(Encoding.BigEndianUnicode, Json, mark: true), "application/json" },
        { "UTF-16 form that starts with another script", Bytes(Encoding.Unicode, "\u540d=1&password=" + Secret), "application/x-www-form-urlencoded" },
        { "UTF-32", Bytes(Encoding.UTF32, Json), "application/json; charset=utf-32" },
        { "UTF-32 with a mark", Bytes(Encoding.UTF32, Json, mark: true), "application/json" },
        { "Latin-1 declared as UTF-16", Bytes(Encoding.Latin1, Json), "application/json; charset=utf-16" },
        { "UTF-8 declared as UTF-16", Bytes(Encoding.UTF8, Json), "application/json; charset=utf-16" },
        { "Shift_JIS with a backslash byte", WithTrailingBackslash(0x95), "application/json; charset=shift_jis" },
        { "GBK with a backslash byte", WithTrailingBackslash(0xC5), "application/json; charset=gbk" },
        { "UTF-8 with a broken byte", [.. Bytes(Encoding.UTF8, Json), 0xFF], "application/json" },
        { "a form with a file in it", Multipart(), "multipart/form-data; boundary=b" },
        { "UTF-8", Bytes(Encoding.UTF8, Json), "application/json" },
        { "UTF-8 with a mark", Bytes(Encoding.UTF8, Json, mark: true), "application/json" },
    };

    /// <summary>What has to stay as it is, to the last byte.</summary>
    public static TheoryData<string, byte[], string?> Kept => new()
    {
        { "Latin-1 without a credential", Bytes(Encoding.Latin1, "{\"name\":\"Jos\u00e9\",\"max_tokens\":5}"), "application/json; charset=iso-8859-1" },
        { "UTF-16 without a credential", Bytes(Encoding.Unicode, "{\"name\":\"Jos\u00e9\"}", mark: true), "application/json" },
        { "UTF-16 with half a character", [0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00, 0x42], "text/plain" },
        { "Shift_JIS without a credential", [.. "{\"name\":\""u8, 0x95, (byte)'\\', .. "\"}"u8], "application/json; charset=shift_jis" },
        { "a variable", Bytes(Encoding.Latin1, "{\"name\":\"Jos\u00e9\",\"password\":\"{{pw}}\"}"), "application/json" },
        { "a picture", [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF], "image/png" },
        { "protobuf", [0x0A, 0x04, 0xC3, 0x28, 0x01, 0x02, 0x10, 0x96, 0x01], "application/grpc" },
        { "bytes of no kind", [0x00, 0xFF, 0x01, 0xFE], null },
    };

    private static CassetteEntry Recorded(byte[] body, string? type) => CassetteArchive.FromExchange(0,
        new ApiRequest { Method = HttpMethod.Post, Url = "https://api.example.com/login", BodyBytes = body, ContentType = type },
        new ApiResponse { StatusCode = 200, Body = body, ContentType = type });

    /// <summary>A cassette that holds the bodies as they were sent, as one from an earlier release does.</summary>
    private static CassetteDocument WithBytes(byte[] body, string? type) => new()
    {
        Entries =
        {
            new CassetteEntry
            {
                Method = "POST", Url = "https://api.example.com/login", StatusCode = 200,
                RequestContentType = type, RequestBody = Convert.ToBase64String(body), RequestBodyEncoding = "base64",
                ResponseContentType = type, ResponseBody = Convert.ToBase64String(body), ResponseBodyEncoding = "base64",
                Frames = [new CassetteFrame { Opcode = "binary", Payload = Convert.ToBase64String(body), Encoding = "base64" }]
            }
        }
    };

    private static bool Holds(byte[] body)
    {
        foreach (var encoding in new[] { Encoding.Latin1, Encoding.Unicode, Encoding.BigEndianUnicode, Encoding.UTF32 })
            for (int skip = 0; skip < 4 && skip < body.Length; skip++)
                if (encoding.GetString(body, skip, body.Length - skip).Contains("SECRET", StringComparison.Ordinal)) return true;
        return false;
    }

    private static byte[] BodyOf(string? text, string? encoding) =>
        encoding == "base64" ? Convert.FromBase64String(text!) : Encoding.UTF8.GetBytes(text ?? "");

    private static IEnumerable<(string Where, byte[] Body)> EveryRecording(byte[] body, string? type)
    {
        var entry = Recorded(body, type);
        yield return ("request", CassetteArchive.DecodeRequestBodyBytes(entry));
        yield return ("response", CassetteArchive.DecodeResponseBodyBytes(entry));

        var older = WithBytes(body, type);
        yield return ("decoded without secrets", CassetteArchive.DecodeResponseBodyBytes(older.Entries[0], includeSecrets: false));
        var clean = Assert.Single(CassetteArchive.RedactDocument(older).Entries);
        yield return ("redacted request", CassetteArchive.DecodeRequestBodyBytes(clean));
        yield return ("redacted response", CassetteArchive.DecodeResponseBodyBytes(clean));
        // A frame has no type, so only a message that starts like a document or has no control characters is read.
        bool form = type?.StartsWith("multipart/", StringComparison.Ordinal) == true;
        if (!form) yield return ("redacted frame", Convert.FromBase64String(clean.Frames![0].Payload));

        var exported = Assert.Single(CassetteArchive.ExportHar(older).Log.Entries);
        yield return ("exported request", BodyOf(exported.Request.PostData!.Text, exported.Request.PostData.Encoding));
        yield return ("exported response", BodyOf(exported.Response.Content.Text, exported.Response.Content.Encoding));

        var imported = Assert.Single(CassetteArchive.FromHar(CassetteArchive.ExportHar(older, includeSecrets: true)).Entries);
        yield return ("imported request", CassetteArchive.DecodeRequestBodyBytes(imported));
        yield return ("imported response", CassetteArchive.DecodeResponseBodyBytes(imported));

        var frames = CassetteArchive.FromFrames(0, "ws", "GET", "wss://api.example.com/", null, 101, null, older.Entries[0].Frames!);
        if (!form) yield return ("recorded frame", Convert.FromBase64String(frames.Frames![0].Payload));

        var sent = HarWriter.FromExchange(
            new ApiRequest { Method = HttpMethod.Post, Url = "https://api.example.com/login", BodyBytes = body, ContentType = type },
            new ApiResponse { StatusCode = 200 }, includeSecrets: false);
        yield return ("sent, in a HAR file", BodyOf(sent.Request.PostData!.Text, sent.Request.PostData.Encoding));

        var recorder = new GatewayRecorder(includeSecrets: false);
        KeyValuePair<string, string>[] headers = type is null ? [] : [new("Content-Type", type)];
        recorder.Record("POST", "https://api.example.com/login", headers, body, type, 200, "OK", headers, body, 1);
        string file = Path.Combine(Path.GetTempPath(), "ca-" + Guid.NewGuid().ToString("N") + ".har");
        try
        {
            recorder.Save(file);
            var relayed = Assert.Single(HarReader.Parse(File.ReadAllText(file)).Log.Entries);
            yield return ("request through the gateway", BodyOf(relayed.Request.PostData!.Text, relayed.Request.PostData.Encoding));
            yield return ("response through the gateway", BodyOf(relayed.Response.Content.Text, relayed.Response.Content.Encoding));
        }
        finally { File.Delete(file); }
    }

    [Theory]
    [MemberData(nameof(Hidden))]
    public void A_credential_is_taken_out_whatever_the_text_is_written_in(string what, byte[] body, string? type)
    {
        Assert.True(Holds(body), what);
        foreach (var (where, kept) in EveryRecording(body, type))
        {
            Assert.False(Holds(kept), $"{what}: {where}");
            Assert.NotEmpty(kept);
        }
    }

    [Theory]
    [MemberData(nameof(Kept))]
    public void Any_other_body_keeps_its_bytes(string what, byte[] body, string? type)
    {
        foreach (var (where, kept) in EveryRecording(body, type))
            Assert.True(body.AsSpan().SequenceEqual(kept), $"{what}: {where}");
    }

    [Fact]
    public void The_rest_of_the_text_stays_in_its_charset()
    {
        var latin = Recorded(Bytes(Encoding.Latin1, Json), "application/json; charset=iso-8859-1");
        Assert.Equal("base64", latin.ResponseBodyEncoding);
        Assert.Equal("{\"name\":\"Jos\u00e9\",\"access_token\":\"[REDACTED]\",\"n\":[1,2]}", Encoding.Latin1.GetString(CassetteArchive.DecodeResponseBodyBytes(latin)));

        var wide = Recorded(Bytes(Encoding.Unicode, Json, mark: true), "application/json");
        byte[] bytes = CassetteArchive.DecodeResponseBodyBytes(wide);
        Assert.Equal([0xFF, 0xFE], bytes[..2]);
        Assert.Equal("{\"name\":\"Jos\u00e9\",\"access_token\":\"[REDACTED]\",\"n\":[1,2]}", Encoding.Unicode.GetString(bytes[2..]));

        var japanese = Recorded(WithTrailingBackslash(0x95), "application/json; charset=shift_jis");
        Assert.Equal([.. "{\"name\":\""u8, 0x95, (byte)'\\', .. "\",\"access_token\":\"[REDACTED]\"}"u8], CassetteArchive.DecodeResponseBodyBytes(japanese));
    }

    [Fact]
    public void With_the_secrets_every_byte_is_kept()
    {
        byte[] body = Bytes(Encoding.Latin1, Json);
        var entry = CassetteArchive.FromExchange(0,
            new ApiRequest { Method = HttpMethod.Post, Url = "https://api.example.com/login", BodyBytes = body, ContentType = "application/json" },
            new ApiResponse { StatusCode = 200, Body = body, ContentType = "application/json" }, includeSecrets: true);

        Assert.Equal(body, CassetteArchive.DecodeRequestBodyBytes(entry));
        Assert.Equal(body, CassetteArchive.DecodeResponseBodyBytes(entry));
    }

    [Fact]
    public void Text_that_only_says_it_is_base64_is_kept_as_text_without_its_credentials()
    {
        var har = new Har();
        har.Log.Entries.Add(new HarEntry
        {
            Request = new HarRequest { Method = "POST", Url = "https://api.example.com/login", PostData = new HarPostData { MimeType = "application/json", Text = Json, Encoding = "base64" } },
            Response = new HarResponse { Status = 200, Content = new HarContent { MimeType = "application/json", Text = Json, Encoding = "base64" } }
        });

        var entry = Assert.Single(CassetteArchive.FromHar(har).Entries);
        Assert.DoesNotContain("SECRET", entry.RequestBody + entry.ResponseBody);
        Assert.Equal((null, null), (entry.RequestBodyEncoding, entry.ResponseBodyEncoding));

        var raw = Assert.Single(CassetteArchive.FromHar(har, includeSecrets: true).Entries);
        Assert.Equal((Json, Json), (raw.RequestBody, raw.ResponseBody));

        var older = WithBytes([1], "application/json");
        (older.Entries[0].ResponseBody, older.Entries[0].Frames![0].Payload) = (Json, Json);
        var clean = CassetteArchive.RedactDocument(older).Entries[0];
        Assert.DoesNotContain("SECRET", clean.ResponseBody + clean.Frames![0].Payload);
    }

    [Fact]
    public void A_recording_without_the_credential_and_one_with_it_are_the_same_answer()
    {
        byte[] body = Bytes(Encoding.Latin1, Json);
        var clean = new CassetteDocument { Entries = { Recorded(body, "application/json; charset=iso-8859-1") } };
        var older = WithBytes(body, "application/json; charset=iso-8859-1");
        older.Entries[0].Frames = null;

        Assert.True(CassetteArchive.Diff(older, clean).Identical);
        older.Entries[0].ResponseBody = Convert.ToBase64String(Bytes(Encoding.Latin1, Json.Replace("[1,2]", "[1,3]")));
        Assert.False(CassetteArchive.Diff(older, clean).Identical);
    }

    [Fact]
    public void Only_a_body_that_was_not_read_is_named()
    {
        static bool Named(byte[] body, string? type) => CassetteArchive.UnreadBody(Recorded(body, type)) is not null;

        Assert.True(Named([0x0A, 0x04, 0xC3, 0x28, 0x01, 0x02, 0x10, 0x96, 0x01], "application/grpc"));
        Assert.True(Named([0x00, 0xFF, 0x01, 0xFE], null));
        Assert.False(Named([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF], "image/png"));
        Assert.False(Named(Bytes(Encoding.Latin1, Json), "application/json"));
        Assert.False(Named(Bytes(Encoding.Unicode, Json), "application/json"));
        Assert.False(Named("{}"u8.ToArray(), "application/json"));
    }
}
