using System.IO;
using ApiTester.Cli;
using ApiTester.Core;
using ApiTester.Tests.Cli;

namespace ApiTester.Tests.Servers;

/// <summary>`serve --record`: the recording is written when the gateway stops, so whether it can be
/// is found out when it starts.</summary>
public class ServeRecordingTargetTests
{
    private static async Task<(int Code, string Error)> RecordOne(string target, Action? meanwhile = null)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        int code = -1;
        var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--record", target },
            run: (args, output, error, services) => code = CliApp.Run(args, output, error, services: services));
        await using (serve)
        {
            await Wire.SendAsync(serve.Port, "GET /recorded HTTP/1.1", "Connection: close");
            meanwhile?.Invoke();
        }
        return (code, serve.Error);
    }

    [Fact]
    public async Task A_missing_folder_is_made()
    {
        using var dir = new Folder();
        string target = dir.At(Path.Combine("captures", "today", "session.har"));
        var (code, _) = await RecordOne(target);

        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("/recorded", File.ReadAllText(target));
        Assert.Equal(new[] { target }, Directory.GetFileSystemEntries(Path.GetDirectoryName(target)!));
    }

    [Fact]
    public async Task A_folder_that_goes_while_the_gateway_runs_is_made_again()
    {
        using var dir = new Folder();
        string target = dir.At(Path.Combine("captures", "session.har"));
        var (code, _) = await RecordOne(target, () => Directory.Delete(dir.At("captures")));

        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("/recorded", File.ReadAllText(target));
    }

    [Fact]
    public void Check_finds_a_missing_folder_well_and_does_not_make_it()
    {
        using var dir = new Folder();
        string target = dir.At(Path.Combine("captures", "session.har"));
        var (code, _, error) = ServersTests.Run("serve", "http://127.0.0.1:9", "--port", "8443", "--record", target, "--check");

        Assert.True(code == ExitCodes.Ok, error);
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(dir.At("x"))!));
    }

    [Theory]
    [InlineData("read-only.har")]
    [InlineData("read-only.har", "--check")]
    [InlineData("folder")]
    [InlineData("folder", "--check")]
    [InlineData("read-only.har/session.har")]
    [InlineData("read-only.har/session.har", "--check")]
    [InlineData("read-only.har/in/session.har", "--check")]
    public void A_target_that_cannot_be_written_is_refused_before_anything_is_recorded(string name, params string[] check)
    {
        using var dir = new Folder();
        var readOnly = new FileInfo(dir.File("read-only.har", "earlier")) { IsReadOnly = true };
        Directory.CreateDirectory(dir.At("folder"));
        try
        {
            string target = dir.At(name);
            var (code, _, error) = StreamsKit.Run(10, new[] { "serve", "http://127.0.0.1:9", "--port", $"{ServeFixture.FreePort()}", "--record", target }.Concat(check).ToArray());

            Assert.Equal(ExitCodes.Data, code);
            Assert.Contains($"--record: cannot write to {target}", error);
            Assert.DoesNotContain("listening on", error);
            Assert.Equal("earlier", File.ReadAllText(readOnly.FullName));
        }
        finally { readOnly.IsReadOnly = false; }
    }

    [Theory]
    [InlineData("--shadow-diff")]
    [InlineData("--shadow-export-suite")]
    public async Task The_files_of_the_shadow_are_made_sure_of_as_well(string option)
    {
        using var dir = new Folder();
        Directory.CreateDirectory(dir.At("folder"));
        var refused = StreamsKit.Run(10, "serve", "http://127.0.0.1:9", "--port", $"{ServeFixture.FreePort()}", "--shadow", "http://127.0.0.1:9", option, dir.At("folder"));
        Assert.Equal(ExitCodes.Data, refused.Code);
        Assert.Contains($"{option}: cannot write to {dir.At("folder")}", refused.Err);

        foreach (string[] listener in new string[][] { [], ["--h2-listener"] })
        {
            string target = dir.At(Path.Combine("made" + listener.Length, "shadow.json"));
            await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
            foreach (bool blocked in new[] { false, true })
            {
                int code = -1;
                var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--shadow", site.BaseUrl, option, target }.Concat(listener),
                    run: (args, output, error, services) => code = CliApp.Run(args, output, error, services: services));
                await using (serve)
                {
                    await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close");
                    if (blocked) { File.Delete(target); Directory.CreateDirectory(target); }
                }
                Assert.Equal(blocked ? ExitCodes.Failure : ExitCodes.Ok, code);
                Assert.Equal(blocked, serve.Error.Contains("warning: could not write the shadow results"));
                Assert.Equal(!blocked, File.Exists(target));
            }
        }
    }

    [Fact]
    public async Task A_recording_that_cannot_be_written_at_the_end_is_kept_elsewhere_and_the_exit_code_says_so()
    {
        using var dir = new Folder();
        string target = dir.At("session.har");
        var (code, error) = await RecordOne(target, () => Directory.CreateDirectory(target));

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains($"warning: could not write the recording to {target}", error);
        const string kept = "were kept in ";
        string file = error[(error.IndexOf(kept, StringComparison.Ordinal) + kept.Length)..].Split(".har")[0] + ".har";
        Assert.Contains("/recorded", File.ReadAllText(file));
        File.Delete(file);
        Assert.Equal(new[] { target }, Directory.GetFileSystemEntries(Path.GetDirectoryName(target)!));   // no half-written file beside it
    }
}
