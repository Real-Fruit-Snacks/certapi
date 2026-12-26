using System.IO.Pipes;

namespace ApiTester.Tests;

/// <summary>`certapi daemon stop` and `status`: only a daemon that is not there is "not running".</summary>
public sealed class DaemonStopTests
{
    /// <summary>A pipe that takes the connection and never says anything.</summary>
    private static NamedPipeServerStream Silent(out string name)
    {
        name = "certapi-test-" + Guid.NewGuid().ToString("N");
        var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        _ = pipe.WaitForConnectionAsync();
        return pipe;
    }

    private static async Task<(int Code, string Out, string Err)> Daemon(string sub, string name)
    {
        using var folder = new CliFolder();
        var run = Task.Run(() => folder.Run("daemon", sub, "--pipe", name, "--no-config"));
        Assert.Same(run, await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(30))));
        return await run;
    }

    [Fact]
    public async Task One_that_does_not_answer_is_not_called_stopped()
    {
        await using var silent = Silent(out string name);

        var r = await Daemon("stop", name);

        Assert.Equal(1, r.Code);
        Assert.DoesNotContain("not running", r.Out);
        Assert.Contains("does not answer", r.Err);
    }

    [Fact]
    public async Task Nor_is_it_called_not_running()
    {
        await using var silent = Silent(out string name);

        var r = await Daemon("status", name);

        Assert.Equal(1, r.Code);
        Assert.Contains("does not answer", r.Out);
    }

    [Fact]
    public async Task One_that_is_not_there_is_not_running()
    {
        string name = "certapi-test-" + Guid.NewGuid().ToString("N");
        var stop = await Daemon("stop", name);
        Assert.Equal(0, stop.Code);
        Assert.Contains("not running", stop.Out);
        Assert.Contains("not running", (await Daemon("status", name)).Out);
    }

    /// <summary>A second one on the same pipe would leave two.</summary>
    [Fact]
    public async Task Beside_one_that_does_not_answer_no_other_is_started()
    {
        if (!OperatingSystem.IsWindows()) return;   // where a socket can be left over from one that is gone
        await using var silent = Silent(out string name);

        var r = await Daemon("start", name);

        Assert.Equal(1, r.Code);
        Assert.Contains("does not answer, so no other was started", r.Err);
    }
}
