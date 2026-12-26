using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What `certapi send` was asked to write and could not makes it exit 1, and what it writes is
/// what was asked for.</summary>
public sealed class SendLostOutputTests
{
    private static RawHttpServer Site() => new(_ => RawHttpServer.Response(200, "OK", """{"id":7}""", "Content-Type: application/json"));

    [Theory]
    [InlineData("x=missing.path", 1)]
    [InlineData("x=id", 0)]
    public async Task A_capture_that_finds_nothing(string capture, int code)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        var state = new AppState();
        var environment = new ApiEnvironment { Name = "E" };
        state.Environments.Add(environment);
        state.ActiveEnvironmentId = environment.Id;
        state.SaveTo(folder.Workspace);

        var r = folder.Run("send", server.BaseUrl + "/", "--env", "E", "--capture", capture, "-q", "--no-config");

        Assert.True(r.Code == code, r.Code + r.Err);
        Assert.Equal(code == 1, r.Err.Contains("capture 'x' failed", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_wire_file_in_a_folder_that_is_not_there_is_refused_before_the_request()
    {
        await using var server = Site();
        using var folder = new CliFolder();

        var r = folder.Run("send", server.BaseUrl + "/", "--wire-file", folder.File("nofolder/w.txt"), "-q", "--no-config");

        Assert.Equal(2, r.Code);
        Assert.Contains("--wire-file", r.Err);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task A_wire_file_that_cannot_be_written()
    {
        await using var server = Site();
        using var folder = new CliFolder();
        Directory.CreateDirectory(folder.File("w.txt"));   // a folder of that name

        var r = folder.Run("send", server.BaseUrl + "/", "--wire-file", folder.File("w.txt"), "-q", "--no-config");

        Assert.True(r.Code == 1, r.Code + r.Err);
        Assert.Contains("could not write the wire transcript", r.Err);
        Assert.Single(server.Requests);
    }

    /// <summary>curl reads escapes in the format alone, not in the values it fills in.</summary>
    [Fact]
    public async Task A_backslash_in_a_value_of_w_stays()
    {
        await using var server = Site();
        using var folder = new CliFolder();
        Directory.CreateDirectory(folder.File("temp"));
        string file = folder.File("temp") + "\\new.txt";

        var r = folder.Run("send", server.BaseUrl + "/", "-o", file, "-w", "[%{filename_effective}]\\n", "-q", "--no-config");

        Assert.True(r.Code == 0, r.Err);
        Assert.Contains($"[{file}]\n", r.Out);
    }

    [Theory]
    [InlineData("999999999999999")]
    [InlineData("9223372036854775807")]
    [InlineData("253402300800")]
    public async Task A_cookie_that_never_expires_is_sent(string expires)
    {
        await using var server = Site();
        using var folder = new CliFolder();
        string jar = folder.Write("jar.txt", $"127.0.0.1\tFALSE\t/\tFALSE\t{expires}\tkeep\tme\n127.0.0.1\tFALSE\t/\tFALSE\t1000000000\told\tone\n");

        var r = folder.Run("send", server.BaseUrl + "/", "-b", jar, "-q", "--no-config");

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal("keep=me", Assert.Single(server.Requests).Header("Cookie"));
    }
}
