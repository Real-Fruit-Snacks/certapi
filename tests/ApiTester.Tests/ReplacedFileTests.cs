using System.IO;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A file that another program has open for a moment is replaced once it is free.</summary>
public sealed class ReplacedFileTests
{
    [Theory]
    [InlineData("wiki")]
    [InlineData("proxy")]
    public async Task The_replacement_waits_for_a_reader(string file)
    {
        using var dir = new CliFolder();
        string path = dir.Write(file, "old");
        var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var write = Task.Run(() =>
        {
            if (file == "wiki") WikiCommand.WriteFileAtomically(Path.GetDirectoryName(path)!, file, "new", overwrite: true);
            else new SystemProxyRecord(7, null, null, null).Write(path);
        });
        await Task.WhenAny(write, Task.Delay(150));
        reader.Dispose();
        await write;
        Assert.NotEqual("old", dir.Read(file));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(path)!));
    }
}
