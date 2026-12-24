using System.Globalization;
using ApiTester.Cli;

// Dates and numbers are written the same way on every Windows: a script that reads "1.5" or
// "2026-12-31" must not get "1,5", or a year of another calendar, from a machine set to another region.
CultureInfo.CurrentCulture = CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;

var argv0 = Environment.GetCommandLineArgs().FirstOrDefault();
var effectiveArgs = CliApp.ResolveMultiCallArgs(Environment.ProcessPath, args, argv0);
EventTracing.Configure(effectiveArgs);
CliApp.WarmUpForSend(effectiveArgs);

using var cts = new CancellationTokenSource();
// Ctrl+C cancels the work in hand, so nothing is cut off mid-write (serve's recording, a cookie
// jar). A command blocked reading stdin (mcp, fuzz -w -) cannot notice that, so for those alone a
// second Ctrl+C ends the process.
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = !(cts.IsCancellationRequested && CliApp.SecondCtrlCQuits);
    cts.Cancel();
};

// Text is UTF-8 wherever it is redirected, and goes to a console as characters. The console's code page
// (437 or 850 on most machines) would damage it, and it cannot be switched for a while either: it belongs
// to the window, so two certapi commands in one pipeline would switch it under each other's output.
// UTF-16 is the encoding with which .NET reads and writes characters at a console, and it leaves the code
// page alone.
var utf8 = new System.Text.UTF8Encoding(false);
if (OperatingSystem.IsWindows())
{
    if (Console.IsInputRedirected) Console.SetIn(new StreamReader(Console.OpenStandardInput(), ApiTester.Core.InputText.Utf8, detectEncodingFromByteOrderMarks: true));
    else
        try
        {
            Console.InputEncoding = System.Text.Encoding.Unicode;
            Console.SetIn(new TypedText(Console.In));
        }
        catch (IOException) { /* no console to configure */ }
    if (!Console.IsOutputRedirected || !Console.IsErrorRedirected)
        try { Console.OutputEncoding = System.Text.Encoding.Unicode; }
        catch (IOException) { /* no console to configure */ }
}
// Console.Out writes through a 256-byte buffer and flushes after every write, and on Windows each
// flush is a system call: a 60 MB formatted body (--pretty, --json) going to a file or a pipe took
// over ten seconds, against one second for the same bytes as a raw body. Redirected output gets a
// 64 KB buffer instead — still flushed after every write, so streamed output (sse, ws, a server's
// log, an MCP reply) appears as it happens. A console keeps the console's own writer.
TextWriter stdout = Console.Out;
if (Console.IsOutputRedirected)
    stdout = TextWriter.Synchronized(new StreamWriter(Console.OpenStandardOutput(), utf8, bufferSize: 64 * 1024)
    {
        AutoFlush = true
    });
// The same for stderr, which carries --trace-verbose and --debug's full output when redirected.
TextWriter stderr = Console.Error;
if (Console.IsErrorRedirected)
    stderr = TextWriter.Synchronized(new StreamWriter(Console.OpenStandardError(), utf8, bufferSize: 64 * 1024)
    {
        AutoFlush = true
    });
try
{
    return CliApp.Run(effectiveArgs, Console.In, stdout, stderr,
                      Console.IsOutputRedirected || !OperatingSystem.IsWindows() ? Console.OpenStandardOutput() : new Utf8TextStream(stdout),
                      new CliServices
                      {
                          Cancel = cts.Token,
                          StdoutIsTerminal = !Console.IsOutputRedirected,
                          StderrIsTerminal = !Console.IsErrorRedirected,
                      });
}
finally
{
    try { stdout.Flush(); } catch (IOException) { /* the reader went away */ }
    try { stderr.Flush(); } catch (IOException) { /* the reader went away */ }
    ApiTester.Core.WarmUp.Finish();
}
