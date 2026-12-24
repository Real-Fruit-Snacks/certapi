using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A cassette holds a form upload as it was sent, so a replay sends it again. It used to hold no
/// body for one, and a replay sent an empty request and passed.</summary>
public class CassetteFormUploadTests
{
    [Fact]
    public async Task A_replay_sends_the_recorded_form_again()
    {
        string dir = Directory.CreateTempSubdirectory("certapi-form-").FullName;
        try
        {
            string file = Path.Combine(dir, "up.bin"), tape = Path.Combine(dir, "t.certsnap");
            File.WriteAllBytes(file, [0, 255, 13, 10, 1]);
            await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));

            var sent = Run(5, "send", server.BaseUrl + "/up", "-F", "note=hé", "-F", $"file=@{file}", "--cassette", tape);
            Assert.True(sent.Code == 0, sent.Err);
            File.Delete(file);
            var replayed = Run(5, "cassette", "replay", tape);
            Assert.True(replayed.Code == 0, replayed.Out + replayed.Err);

            var requests = server.Requests.ToArray();
            Assert.Equal(2, requests.Length);
            Assert.Equal(Parts(requests[0]), Parts(requests[1]));

            // One recorded without its body, as older versions did, is not replayed as an empty request.
            var doc = CassetteArchive.Load(tape);
            doc.Entries[0].RequestBody = doc.Entries[0].RequestBodyEncoding = null;
            CassetteArchive.Save(doc, tape);
            var refused = Run(5, "cassette", "replay", tape);
            Assert.Equal(1, refused.Code);
            Assert.Contains("the cassette does not hold the body of this form upload", refused.Out);
            Assert.Equal(2, server.Requests.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    /// <summary>The body without its boundary, which is made anew, its lines in order and its names
    /// without quotes: both are free.</summary>
    private static string Parts(RawRequest r)
    {
        string boundary = r.Header("Content-Type")!.Split("boundary=")[1].Trim('"');
        return string.Join('\n', System.Text.Encoding.Latin1.GetString(r.Body).Replace(boundary, "B").Replace("\"", "").Split("\r\n").Order(StringComparer.Ordinal));
    }
}
