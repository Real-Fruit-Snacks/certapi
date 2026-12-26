using System.IO;
using System.Net.WebSockets;
using ApiTester.Core;
using ApiTester.Tests.Servers;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Close codes that .NET's WebSocket takes for a protocol error, and lines that are piped to
/// `certapi ws` while it waits for its last reply.</summary>
public class WebSocketCloseCodeTests
{
    private static Peer Closing(byte[] before, int code, string reason) => new(async (stream, ct) =>
    {
        using var socket = await UpgradeAsync(stream, ct);
        await stream.WriteAsync(before, ct);
        // Byte by byte: a frame may arrive in any pieces.
        foreach (byte b in CloseFrame(code, reason)) { await stream.WriteAsync(new[] { b }, ct); await stream.FlushAsync(ct); }
        await DrainAsync(stream, ct);
    });

    /// <summary>A message with one of the longer length fields, holding what looks like a close frame.</summary>
    private static byte[] Message(int length)
    {
        var payload = new byte[length];
        CloseFrame(1012, "").CopyTo(payload, 0);
        byte[] head = length > ushort.MaxValue
            ? [0x82, 127, 0, 0, 0, 0, (byte)(length >> 24), (byte)(length >> 16), (byte)(length >> 8), (byte)length]
            : [0x82, 126, (byte)(length >> 8), (byte)length];
        return [.. head, .. payload];
    }

    [Theory]
    [InlineData(1012, "1012 service restart: back soon")]
    [InlineData(1013, "1013 try again later: back soon")]
    [InlineData(1014, "1014 bad gateway: back soon")]
    [InlineData(1011, "1011 internal server error: back soon")]
    public void Ws_names_the_code_the_server_closed_with(int code, string words)
    {
        using var server = Closing([.. Message(300), .. Frame(9, []), .. Message(70_000)], code, "back soon");
        var r = Run(5, "ws", server.Ws);
        Assert.Equal(1, r.Code);
        Assert.Contains("[binary 300 bytes]", r.Out);
        Assert.Contains("[binary 70000 bytes]", r.Out);
        Assert.Contains("the server closed the connection after 2 messages: " + words, r.Err);
    }

    [Theory]
    [InlineData(1012, 1001, "1012 service restart: back soon")]
    [InlineData(1013, 1011, "1013 try again later: back soon")]
    [InlineData(1001, 1001, "back soon")]
    [InlineData(4999, 4999, "back soon")]
    [Trait("Category", "WindowsOnly")]
    public async Task The_gateway_passes_it_on_as_far_as_windows_can_say_it(int code, int passed, string reason)
    {
        using var site = Closing([], code, "back soon");
        await using var gateway = await RunningCommand.StartAsync(port =>
            ["serve", $"http://127.0.0.1:{site.Port}", "--port", $"{port}", "--no-proxy", "--allow-upgrade", "--no-config"]);
        await using var session = new WebSocketSession();
        await session.ConnectAsync(gateway.Origin.Replace("http://", "ws://") + "/x");
        WebSocketMessage? last = null;
        await foreach (var message in session.ReceiveAllAsync()) last = message;
        Assert.True(last is { IsClose: true }, session.Fault ?? "no close");
        Assert.Equal(passed, last!.CloseCode);
        Assert.Equal(reason, last.CloseDescription);
    }

    /// <summary>Input whose second line comes a moment after the reply to the first.</summary>
    private sealed class SlowLines(params string[] lines) : TextReader
    {
        private int _next;
        public override async ValueTask<string?> ReadLineAsync(CancellationToken ct)
        {
            if (_next > 0) await Task.Delay(100, ct);
            return _next < lines.Length ? lines[_next++] : null;
        }
    }

    [Fact]
    public async Task Ws_sends_the_piped_lines_that_come_after_its_last_reply()
    {
        var received = new List<string>();
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            await SendAsync(socket, "welcome", ct);
            while (await ReceiveAsync(socket, ct) is { Length: > 0 } line) lock (received) received.Add(line);
        });
        var so = new StringWriter();
        var se = new StringWriter();
        int code = await Task.Run(() => ApiTester.Cli.CliApp.Run(["ws", server.Ws, "--expect", "1", "--no-config"], new SlowLines("a", "b", "c"), so, se, new MemoryStream(),
            RunningCommand.Services(CancellationToken.None))).WaitAsync(Wire.Limit);
        Assert.True(code == 0, se.ToString());
        Assert.Equal("welcome", so.ToString().Trim());
        await ServersTests.WaitUntil(() => { lock (received) return received.Count == 3; });
        lock (received) Assert.Equal(["a", "b", "c"], received);
    }

    [Fact]
    public async Task Ws_sends_a_long_input_to_a_server_that_answers_every_line()
    {
        int received = 0;
        string answer = new('x', 64_000);   // more than the connection holds when nobody reads them
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            while (await ReceiveAsync(socket, ct) is { Length: > 0 }) { received++; await SendAsync(socket, answer, ct); }
        });
        var se = new StringWriter();
        string input = string.Concat(Enumerable.Repeat(new string('y', 4000) + "\n", 400));
        int code = await Task.Run(() => ApiTester.Cli.CliApp.Run(["ws", server.Ws, "--expect", "1", "-q", "--no-config"], new StringReader(input), new StringWriter(), se, new MemoryStream(),
            new ApiTester.Cli.CliServices { UserConfigPath = null, LiveStatePath = Path.GetTempPath() + Guid.NewGuid() + ".json", ListCertificates = _ => [], InputWithin = TimeSpan.FromSeconds(20) })).WaitAsync(Wire.Limit);
        Assert.True(code == 0, se.ToString());
        Assert.Equal("", se.ToString());
        await ServersTests.WaitUntil(() => Volatile.Read(ref received) == 400);
    }

    /// <summary>As from <c>yes</c>, or a log that is being followed.</summary>
    private sealed class EndlessLines : TextReader
    {
        public override async ValueTask<string?> ReadLineAsync(CancellationToken ct)
        {
            await Task.Delay(20, ct);
            return "y";
        }
    }

    [Fact]
    public async Task Ws_leaves_an_input_that_never_ends()
    {
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            await SendAsync(socket, "welcome", ct);
            while (await ReceiveAsync(socket, ct) is { Length: > 0 }) { }
        });
        var se = new StringWriter();
        int code = await Task.Run(() => ApiTester.Cli.CliApp.Run(["ws", server.Ws, "--expect", "1", "-q", "--no-config"], new EndlessLines(), new StringWriter(), se, new MemoryStream(),
            RunningCommand.Services(CancellationToken.None))).WaitAsync(Wire.Limit);
        Assert.True(code == 0, se.ToString());
        Assert.Contains("the rest of it was not sent", se.ToString());
    }
}
