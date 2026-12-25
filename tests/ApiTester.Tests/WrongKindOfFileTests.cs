using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A file of another kind is refused with its reason, where it used to count as an empty one of the
/// kind that was asked for; and what a file given to -G holds goes into the address.</summary>
public class WrongKindOfFileTests
{
    private const string Har = """{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[]}}""";

    [Theory]
    [InlineData("cassette", "inspect", "@")]
    [InlineData("cassette", "replay", "@", "--base-url", "http://127.0.0.1:9")]
    [InlineData("cassette", "export-har", "@", "-o", "out.har")]
    [InlineData("export", "sdk", "csharp", "--from-cassette", "@")]
    public void A_har_is_not_a_cassette(params string[] command)
    {
        using var folder = new CliFolder();
        string file = folder.Write("a.har", Har);
        var r = folder.Run(command.Select(a => a == "@" ? file : a).ToArray());
        Assert.Equal(3, r.Code);
        Assert.Contains("not a cassette: it has no \"entries\"", r.Err);
        Assert.False(File.Exists(folder.File("out.har")));
    }

    [Theory]
    [InlineData(Har, "looks like a HAR file")]
    [InlineData("""{"name":"package"}""", "not an OpenAPI document")]
    [InlineData("[]", "")]
    public void No_client_is_written_from_something_that_is_no_openapi_document(string text, string reason)
    {
        using var folder = new CliFolder();
        var r = folder.Run("export", "sdk", "csharp", "--from-openapi", folder.Write("a.json", text), "-o", folder.File("client.cs"));
        Assert.Equal(3, r.Code);
        Assert.Contains(reason, r.Err);
        Assert.False(File.Exists(folder.File("client.cs")));
    }

    [Fact]
    public async Task Get_puts_the_text_of_a_data_file_into_the_address()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        using var folder = new CliFolder();
        string file = folder.Write("q.txt", "a=1&b=2\r\n");
        Assert.Equal(0, folder.Run("send", server.BaseUrl + "/x", "-G", "--data-file", file).Code);
        var sent = Assert.Single(server.Requests);
        Assert.Equal("GET /x?a=1&b=2 HTTP/1.1", sent.RequestLine);
        Assert.Empty(sent.Body);

        var both = folder.Run("send", server.BaseUrl + "/x", "-G", "--data-file", file, "-d", "c=3");
        Assert.Equal(2, both.Code);
        Assert.Contains("mutually exclusive", both.Err);
    }
}
