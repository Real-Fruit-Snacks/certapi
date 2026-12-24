using System.IO;
using ApiTester.Cli;

namespace ApiTester.Tests;

/// <summary>Commands that run at the same time can write to one --log-file.</summary>
public sealed class SharedLogFileTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".log");
    public void Dispose() => File.Delete(_path);

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void Every_line_of_every_command_is_there_and_whole()
    {
        const int commands = 4, lines = 200;
        File.WriteAllText(_path, "from an earlier command" + Environment.NewLine);
        var warnings = new StringWriter();
        var logs = Enumerable.Range(0, commands).Select(_ => CliLog.Create(debug: false, _path, warnings)).ToArray();
        Assert.Equal("", warnings.ToString());

        var writers = logs.Select((log, id) => new Thread(() =>
        {
            for (int i = 0; i < lines; i++) log.Debug($"<{id}:{i}:{new string('x', 50 + i)}é>");
        })).ToArray();
        foreach (var writer in writers) writer.Start();
        foreach (var writer in writers) writer.Join();
        foreach (var log in logs) log.Dispose();

        var written = File.ReadAllLines(_path);
        Assert.Equal(1 + commands * lines, written.Length);
        Assert.Equal("from an earlier command", written[0]);
        for (int id = 0; id < commands; id++)
            for (int i = 0; i < lines; i++)
                Assert.Single(written, line => line.EndsWith($"<{id}:{i}:{new string('x', 50 + i)}é>", StringComparison.Ordinal));
    }

    [Fact]
    public void A_device_can_still_be_the_log()
    {
        var warnings = new StringWriter();
        using var log = CliLog.Create(debug: false, "NUL", warnings);
        log.Debug("x");
        Assert.Equal("", warnings.ToString());
    }
}
