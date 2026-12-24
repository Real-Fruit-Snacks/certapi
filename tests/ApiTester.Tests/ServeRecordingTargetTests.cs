using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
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

    /// <summary>One request to <paramref name="site"/>, whose caller hangs up once <paramref name="until"/>
    /// has arrived, or stays until the gateway stops.</summary>
    private static async Task<HarEntry> RecordBrokenOff(StreamsKit.Peer site, string until, bool callerLeaves, params string[] options)
    {
        using var dir = new Folder();
        string target = dir.At("session.har");
        var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.Http(), "--port", $"{port}", "--record", target }.Concat(options));
        using var client = new TcpClient();
        await using (serve)
        {
            await client.ConnectAsync(IPAddress.Loopback, serve.Port);
            await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"GET /recorded HTTP/1.1\r\nHost: 127.0.0.1:{serve.Port}\r\n\r\n"));
            var received = new StringBuilder();
            var buffer = new byte[4096];
            using var limit = new CancellationTokenSource(Wire.Limit);
            while (!received.ToString().Contains(until))
                received.Append(Encoding.ASCII.GetString(buffer, 0, await client.GetStream().ReadAsync(buffer, limit.Token)));
            if (callerLeaves)
            {
                client.Close();
                await ServersTests.WaitUntil(() => serve.Error.Contains("GET    /recorded"));
            }
        }
        Assert.Contains("(recorded)", serve.Error);
        return Assert.Single(HarReader.Parse(File.ReadAllText(target)).Log.Entries);
    }

    private static StreamsKit.Peer Holding(string head, string body) => new(async (stream, ct) =>
    {
        await StreamsKit.HeadAsync(stream, ct);
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}"), ct);
        await Task.Delay(Timeout.Infinite, ct);
    });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_event_stream_is_recorded_whoever_ends_it(bool callerLeaves)
    {
        using var site = Holding("Content-Type: text/event-stream", "data: one\n\n");
        var entry = await RecordBrokenOff(site, "data: one\n\n", callerLeaves);

        Assert.Equal("data: one\n\n", entry.Response.Content.Text);
        Assert.Contains("broke off after 11 bytes", entry.Response.Content.Comment);
    }

    [Fact]
    public async Task A_part_of_a_body_is_not_recorded_as_if_it_were_all_of_it()
    {
        using var site = Holding("Content-Type: application/json\r\nContent-Length: 5000", "{\"a\":1");
        var entry = await RecordBrokenOff(site, "{\"a\":1", callerLeaves: true);

        Assert.Equal("", entry.Response.Content.Text);
        Assert.Equal("body not kept: the response broke off after 6 bytes", entry.Response.Content.Comment);
    }

    /// <summary>Over HTTP/2 the site can say later than with the last byte that it was the last.</summary>
    [Fact]
    public async Task A_response_is_whole_with_its_last_byte()
    {
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            await stream.ReadExactlyAsync(new byte[24], ct);   // the preface
            await stream.WriteAsync(new byte[] { 0, 0, 0, 4, 0, 0, 0, 0, 0 }, ct);
            var frame = new byte[9];
            while (true)
            {
                await stream.ReadExactlyAsync(frame, ct);
                await stream.ReadExactlyAsync(new byte[frame[0] << 16 | frame[1] << 8 | frame[2]], ct);
                if (frame[3] != 1) continue;
                // HEADERS: status 200, content-length 5. DATA: "whole", without the flag that ends it.
                await stream.WriteAsync(new byte[] { 0, 0, 5, 1, 4, 0, 0, 0, 1, 0x88, 0x0F, 0x0D, 1, (byte)'5' }, ct);
                await stream.WriteAsync((byte[])[0, 0, 5, 0, 0, 0, 0, 0, 1, .. "whole"u8], ct);
            }
        });
        var entry = await RecordBrokenOff(site, "whole", callerLeaves: false, "--http2-prior-knowledge");

        Assert.Equal("whole", entry.Response.Content.Text);
        Assert.Null(entry.Response.Content.Comment);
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
