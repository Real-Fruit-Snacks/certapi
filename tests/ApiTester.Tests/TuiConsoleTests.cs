using System.IO;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi tui` writes escape codes only while the console acts on them.</summary>
public class TuiConsoleTests
{
    /// <summary>The console's mode, and how much had been written when it was put back.</summary>
    private sealed class Codes(StringWriter console) : IDisposable
    {
        public string? WrittenBefore, WrittenUntil;
        public Codes TurnOn() { WrittenBefore = console.ToString(); return this; }
        public void Dispose() => WrittenUntil = console.ToString();
    }

    private static CliServices Stopped()
    {
        using var stop = new CancellationTokenSource();
        stop.Cancel();   // as Ctrl+C does: the workbench draws once and leaves
        return RunningCommand.Services(stop.Token);
    }

    [Fact]
    public void The_console_acts_on_them_from_the_first_code_to_the_last()
    {
        var output = new StringWriter();
        var codes = new Codes(output);

        int code = TuiCommand.Run(new Args(["http://127.0.0.1:1/"], "tui"), output, new StringWriter(), Stopped(), interactive: true, codes.TurnOn);

        Assert.Equal(ExitCodes.Ok, code);
        Assert.Equal("", codes.WrittenBefore);
        Assert.StartsWith("\u001b[?1049h", output.ToString());
        Assert.EndsWith("\u001b[?1049l", codes.WrittenUntil);
        Assert.Equal(codes.WrittenUntil, output.ToString());
    }

    [Fact]
    public void A_console_that_cannot_is_not_drawn_on()
    {
        var output = new StringWriter();

        var refused = Assert.Throws<CliFailureException>(() =>
            TuiCommand.Run(new Args(["http://127.0.0.1:1/"], "tui"), output, new StringWriter(), Stopped(), interactive: true, () => null));

        Assert.Contains("--once", refused.Message);
        Assert.Equal("", output.ToString());
    }

    [Theory]
    [InlineData(true, "--once")]
    [InlineData(false, "--insecure")]
    public void Without_a_console_to_draw_on_nothing_is_changed(bool interactive, string option)
    {
        var output = new StringWriter();

        TuiCommand.Run(new Args(["http://127.0.0.1:1/", option], "tui"), output, new StringWriter(), Stopped(), interactive,
            () => throw new InvalidOperationException("the console was touched"));

        Assert.DoesNotContain('\u001b', output.ToString());
        Assert.Contains("http://127.0.0.1:1/", output.ToString());
    }
}
