using System.IO;
using ApiTester.Cli;

namespace ApiTester.Tests;

/// <summary>A command run in this process that a test ends as Ctrl+C would.</summary>
internal static class StoppableRun
{
    internal static async Task<(int Code, string Out, string Err)> Async(CancellationToken stop, params string[] args) =>
        await WithInput(stop, "", args);

    internal static async Task<(int Code, string Out, string Err)> WithInput(CancellationToken stop, string input, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        int code = await Task.Run(() => CliApp.Run([.. args, "--no-config"], new StringReader(input), so, se, new MemoryStream(), new CliServices
        {
            LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
            UserConfigPath = null,
            Cancel = stop
        })).WaitAsync(TimeSpan.FromSeconds(30), CancellationToken.None);
        return (code, so.ToString(), se.ToString());
    }
}

/// <summary>A folder of its own for one test, gone when the test is over.</summary>
internal sealed class TempDirectory : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("certapi-test-").FullName;
    public string At(string name) => Path.Combine(Root, name);
    public void Dispose() => Directory.Delete(Root, recursive: true);
}
