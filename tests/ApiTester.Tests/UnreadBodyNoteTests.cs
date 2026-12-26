using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>cassette record says which bodies it could not look through for credentials.</summary>
public sealed class UnreadBodyNoteTests
{
    private static CassetteEntry Entry(byte[] body, string type) => new()
    {
        Method = "GET", Url = "https://a.test/x", ResponseContentType = type, ResponseBody = Convert.ToBase64String(body), ResponseBodyEncoding = "base64"
    };

    [Fact]
    public void A_body_that_is_not_text_is_named_and_a_picture_or_a_text_is_not()
    {
        var binary = Entry([0x0A, 0x03, 0xFF, 0xFE, 0x00, 0x81, 0x9C, 0x01], "application/octet-stream");
        var picture = Entry([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], "image/png");
        var text = new CassetteEntry { Method = "GET", Url = "https://a.test/t", ResponseContentType = "text/plain", ResponseBody = "hello" };

        Assert.Null(CassetteArchive.UnreadBodiesNote([picture, text]));
        Assert.Equal("note: 1 entry(ies) hold a body that is not text certapi can read, among them the response of GET https://a.test/x. " +
            "Credentials in it, if any, are kept as they came.", CassetteArchive.UnreadBodiesNote([text, binary, picture]));
    }

    [Fact]
    public async Task Recording_text_says_nothing()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "hello", "Content-Type: text/plain"));
        using var dir = new TempDirectory();
        var r = Run(5, "cassette", "record", dir.At("r.certsnap"), "--url", site.BaseUrl + "/a");
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("note:", r.Err);
    }
}
