using ApiTester.Cli;

namespace ApiTester.Tests;

/// <summary>-G puts what a data file holds into the address, as curl does, not the file's name.</summary>
public sealed class GetWithDataFileTests
{
    [Theory]
    [InlineData("/a?q=hello&z=1", "send", "-G", "-d", "@")]
    [InlineData("/a?q=hello&z=1", "send", "-G", "--data-binary", "@")]
    [InlineData("/a?q=hello&z=1&more=x%20y", "send", "-G", "-d", "@", "--data-urlencode", "more=x y")]
    [InlineData("/a?q=hello&z=1", "curl", "-G", "-d", "@")]
    [InlineData("/a?q=hello&z=1", "curl", "-G", "--data-binary", "@")]
    public async Task The_files_content_is_the_query(string path, params string[] command)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        string file = folder.Write("f.txt", command[2] == "--data-binary" ? "q=hello&z=1" : "q=hello\r\n&z=1\n");

        var r = folder.Run([.. command.Select(a => a == "@" ? "@" + file : a), server.BaseUrl + "/a"]);

        Assert.True(r.Code == 0, r.Err);
        var sent = Assert.Single(server.Requests);
        Assert.Equal($"GET {path} HTTP/1.1", sent.RequestLine);
        Assert.Empty(sent.Body);
    }

    [Fact]
    public async Task Raw_data_is_still_taken_as_written()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("send", server.BaseUrl + "/a", "-G", "--data-raw", "@f.txt").Code);
        Assert.Equal("/a?@f.txt", Assert.Single(server.Requests).Path);
    }

    [Fact]
    public async Task A_file_that_is_missing_or_not_text_stops_the_command()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        System.IO.File.WriteAllBytes(folder.File("b.bin"), [0, 1, 0xFF]);
        Assert.Equal(ExitCodes.Data, folder.Run("send", server.BaseUrl + "/a", "-G", "-d", "@" + folder.File("none.txt")).Code);
        var r = folder.Run("send", server.BaseUrl + "/a", "-G", "-d", "@" + folder.File("b.bin"));
        Assert.Equal(ExitCodes.Usage, r.Code);
        Assert.Contains("not text", r.Err);
        Assert.Empty(server.Requests);
    }
}
