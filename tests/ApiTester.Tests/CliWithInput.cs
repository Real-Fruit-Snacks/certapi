using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A command that reads stdin (<c>mcp</c>, <c>ws</c>, <c>sse</c>, …), run in a <see cref="CliFolder"/>
/// without a look at the certificates of this PC.</summary>
internal static class CliWithInput
{
    public static (int Code, string Out, string Err) RunWith(this CliFolder folder, string input, params string[] args) =>
        folder.RunWith(_ => new StringReader(input), args);

    /// <param name="input">Makes the input, given what the command has written so far.</param>
    public static (int Code, string Out, string Err) RunWith(this CliFolder folder, Func<Func<string>, TextReader> input, params string[] args)
    {
        var text = new StringWriter();
        var so = TextWriter.Synchronized(text);   // locks itself, so that is the lock to read under
        string Written() { lock (so) return text.ToString(); }
        var se = new StringWriter();
        int code = CliApp.Run(args, input(Written), so, se, new MemoryStream(), new CliServices
        {
            UserConfigPath = null, LiveStatePath = folder.Workspace, WorkingDirectory = Path.GetDirectoryName(folder.Workspace)!,
            StreamAnswerWithin = TimeSpan.FromSeconds(5), ListCertificates = _ => Array.Empty<CertificateInfo>()
        });
        return (code, Written(), se.ToString());
    }
}
