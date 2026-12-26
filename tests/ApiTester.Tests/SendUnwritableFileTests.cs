using System.IO;
using ApiTester.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A file that cannot be written does not cost the answer of a request that has been sent, and a
/// folder that does not exist stops the command before it is.</summary>
public sealed class SendUnwritableFileTests
{
    private static RawHttpServer Ok() => new(_ => RawHttpServer.Response(200, "OK", "{\"a\":1}", "Content-Type: application/json"));

    [Fact]
    public async Task A_cassette_that_cannot_be_updated_leaves_the_rest_of_the_command_alone()
    {
        await using var server = Ok();
        using var folder = new CliFolder();
        string bad = folder.Write("bad.certsnap", "junk");

        var r = folder.Run("send", server.BaseUrl + "/", "-d", "x", "--cassette", bad, "--assert", "status == 500", "-w", "code %{http_code}");

        Assert.Equal(ExitCodes.Failure, r.Code);
        Assert.Contains("code 200", r.Out);
        Assert.Contains("assertions: 0/1 passed", r.Err);
        Assert.Contains("could not update cassette", r.Err);
        Assert.Equal("junk", folder.Read("bad.certsnap"));

        Assert.Equal(ExitCodes.Failure, folder.Run("send", server.BaseUrl + "/", "--cassette", bad, "--assert", "status == 200").Code);
    }

    [Fact]
    public async Task A_header_file_that_cannot_be_written_does_not_cost_the_body()
    {
        await using var server = Ok();
        using var folder = new CliFolder();

        // A folder: no file can be written in its place.
        var r = folder.Run("send", server.BaseUrl + "/", "-D", Path.GetDirectoryName(folder.Workspace)!, "--pretty", "--assert", "status == 200");

        Assert.Equal(ExitCodes.Failure, r.Code);
        Assert.Contains("\"a\": 1", r.Out);
        Assert.Contains("could not write --dump-header", r.Err);
        Assert.Contains("assertions: 1/1 passed", r.Err);
    }

    [Theory]
    [InlineData("-D")]
    [InlineData("-o")]
    public async Task A_missing_folder_is_refused_before_anything_is_sent(string option)
    {
        await using var server = Ok();
        using var folder = new CliFolder();

        var r = folder.Run("send", server.BaseUrl + "/", "-d", "x", option, folder.File("missing/file.txt"));

        Assert.Equal(ExitCodes.Usage, r.Code);
        Assert.Contains("directory does not exist", r.Err);
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("-D")]
    [InlineData("-o")]
    public async Task What_is_no_file_in_a_folder_is_still_written_to(string option)
    {
        await using var server = Ok();
        using var folder = new CliFolder();
        foreach (string target in new[] { "/dev/null", "NUL", "-", folder.File("file.txt") })
        {
            var r = folder.Run("send", server.BaseUrl + "/", option, target);
            Assert.True(r.Code == 0, target + ": " + r.Err);
        }
    }

    [Theory]
    [InlineData("/dev/null")]
    [InlineData("NUL")]
    public async Task The_bytes_of_the_connection_can_be_thrown_away(string target)
    {
        await using var server = Ok();
        using var folder = new CliFolder();
        var r = folder.Run("send", server.BaseUrl + "/", "--wire-file", target);
        Assert.True(r.Code == 0, r.Err);
        Assert.Single(server.Requests);
    }

    /// <summary>The cookies of the whole session are lost, so the command did not do what it was asked to.</summary>
    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task Serve_fails_when_its_cookie_jar_cannot_be_written()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok", "Set-Cookie: a=1"));
        using var folder = new CliFolder();
        var ended = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var console = new HeldConsole(marker: null);
        await using (var serve = await RunningCommand.StartAsync(port => ["serve", site.BaseUrl, "--port", $"{port}", "--no-config", $"--cookie-jar={folder.File("jar")}"], console, (args, output, error, services) =>
        {
            int code = CliApp.Run(args, output, error, services: services);
            ended.TrySetResult(code);
            return code;
        }))
        {
            await Wire.SendAsync(serve.Port, "GET / HTTP/1.1", "Connection: close");
            Directory.CreateDirectory(folder.File("jar"));   // in the place of the file
        }
        Assert.Equal(ExitCodes.Failure, await ended.Task.WaitAsync(Wire.Limit));
        Assert.Contains("the cookie jar was not written", console.ToString());
    }
}
