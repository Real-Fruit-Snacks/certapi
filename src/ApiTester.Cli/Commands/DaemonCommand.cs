using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi daemon start|status|stop</c>: manages the user-scoped warm mTLS connection
/// &amp; certificate daemon used by <c>certapi send --warm</c>.</summary>
public static class DaemonCommand
{
    public static string Help => HelpText.For("daemon");

    /// <summary>How long a daemon has for the answer to a ping or a stop, which it gives at once even
    /// while requests are on their way.</summary>
    private static readonly TimeSpan AnswerWithin = TimeSpan.FromSeconds(3);

    /// <summary>What the daemon answers, or null: there is none, or it does not answer in time.</summary>
    private static WarmDaemonResponse? Ask(string op, string? pipeName, int connectWithinMs, CliServices services)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
        limit.CancelAfter(AnswerWithin);
        try
        {
            return WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = op }, pipeName, connectWithinMs, limit.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (!services.Cancel.IsCancellationRequested) { return null; }
    }

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? pipeName = args.Value("--pipe");
        string? idleRaw = args.Value("--idle-timeout");
        bool foreground = args.Flag("--foreground");
        bool json = args.Flag("--json");
        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);

        int idleSeconds = 600;
        if (idleRaw is not null && (!int.TryParse(idleRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out idleSeconds) || idleSeconds <= 0))
            throw new CliUsageException($"--idle-timeout expects a positive number of seconds, got '{idleRaw}'.");

        string sub = positionals[0].ToLowerInvariant();
        switch (sub)
        {
            case "status":
            {
                var resp = Ask("ping", pipeName, 500, services);
                if (resp is null || !resp.Ok)
                {
                    if (json) stdout.WriteLine("{\"running\":false}");
                    else stdout.WriteLine(WarmDaemonClient.PipeExists(pipeName) ? "daemon: does not answer" : "daemon: not running");
                    return ExitCodes.Failure;
                }
                if (json)
                {
                    stdout.WriteLine(CliJson.WriteIndented(w =>
                    {
                        w.WriteStartObject();
                        w.WriteBoolean("running", true);
                        w.WriteString("pipe", pipeName ?? WarmDaemonServer.DefaultPipeName());
                        w.WriteNumber("pid", resp.Pid);
                        w.WriteNumber("uptimeSeconds", resp.UptimeSeconds);
                        w.WriteNumber("servedRequests", resp.ServedRequests);
                        w.WriteNumber("cachedCertificates", resp.CachedCertificates);
                        w.WriteEndObject();
                    }));
                }
                else
                {
                    stdout.WriteLine($"daemon: running (pid {resp.Pid}, pipe {pipeName ?? WarmDaemonServer.DefaultPipeName()}, uptime {resp.UptimeSeconds:0.#}s, {resp.ServedRequests} request(s), {resp.CachedCertificates} cert(s))");
                }
                return ExitCodes.Ok;
            }

            case "stop":
            {
                var asked = Stopwatch.StartNew();
                var resp = Ask("stop", pipeName, 500, services);
                // One that is on its way out keeps its pipe for a moment longer than it answers.
                while (resp is not { Ok: true } && asked.Elapsed < TimeSpan.FromSeconds(2) && WarmDaemonClient.PipeExists(pipeName))
                {
                    Thread.Sleep(10);
                    resp = Ask("stop", pipeName, 500, services);
                }
                if (resp is null || !resp.Ok)
                {
                    if (WarmDaemonClient.PipeExists(pipeName))
                    {
                        stderr.WriteLine($"error: the daemon on pipe {pipeName ?? WarmDaemonServer.DefaultPipeName()} does not answer, so it was not stopped. It may be busy: try again, or end its process.");
                        return ExitCodes.Failure;
                    }
                    stdout.WriteLine("daemon: not running");
                    return ExitCodes.Ok;
                }
                // The daemon answers before it is gone, and until it is, a start right after this finds it.
                var waited = Stopwatch.StartNew();
                while (WarmDaemonClient.PipeExists(pipeName))
                {
                    services.Cancel.ThrowIfCancellationRequested();
                    if (waited.Elapsed > TimeSpan.FromSeconds(10))
                    {
                        stderr.WriteLine($"error: the daemon (pid {resp.Pid}) was told to stop, but is still there.");
                        return ExitCodes.Failure;
                    }
                    Thread.Sleep(5);
                }
                stdout.WriteLine($"daemon: stopped (pid {resp.Pid})");
                return ExitCodes.Ok;
            }

            case "start":
            {
                var asked = Stopwatch.StartNew();
                var existing = Ask("ping", pipeName, 250, services);
                // A daemon that is stopping keeps its pipe for a moment, and a second one cannot start
                // until it is gone.
                while (existing is not { Ok: true } && asked.Elapsed < TimeSpan.FromSeconds(2) && WarmDaemonClient.PipeExists(pipeName))
                {
                    Thread.Sleep(10);
                    existing = Ask("ping", pipeName, 250, services);
                }
                if (existing is { Ok: true })
                {
                    stdout.WriteLine($"daemon: already running (pid {existing.Pid})");
                    return ExitCodes.Ok;
                }
                // On Linux and macOS a daemon that crashed leaves its socket behind, and a new one takes its place.
                if (OperatingSystem.IsWindows() && WarmDaemonClient.PipeExists(pipeName))
                {
                    stderr.WriteLine($"error: the daemon on pipe {pipeName ?? WarmDaemonServer.DefaultPipeName()} does not answer, so no other was started. It may be busy: try again, or end its process.");
                    return ExitCodes.Failure;
                }

                if (foreground)
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
                    var server = new WarmDaemonServer(pipeName, TimeSpan.FromSeconds(idleSeconds));
                    try
                    {
                        server.Start();
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        stderr.WriteLine($"error: could not bind daemon pipe '{server.PipeName}': {ex.Message}");
                        server.DisposeAsync().AsTask().GetAwaiter().GetResult();
                        return ExitCodes.Failure;
                    }
                    stderr.WriteLine($"certapi daemon listening on pipe '{server.PipeName}' (idle timeout {idleSeconds}s; Ctrl+C to stop)");
                    using (cts.Token.Register(() => server.RequestStop()))
                        server.WaitForExitAsync().GetAwaiter().GetResult();
                    server.DisposeAsync().AsTask().GetAwaiter().GetResult();
                    return ExitCodes.Ok;
                }

                string exe = Environment.ProcessPath ?? "certapi";
                var childArgs = new List<string>();
                if (Path.GetFileNameWithoutExtension(exe).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                {
                    var cmdArgs = Environment.GetCommandLineArgs();
                    if (cmdArgs.Length > 0 && cmdArgs[0].EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                        childArgs.Add(cmdArgs[0]);
                }
                childArgs.Add("daemon");
                childArgs.Add("start");
                childArgs.Add("--foreground");
                childArgs.Add("--idle-timeout");
                childArgs.Add(idleSeconds.ToString(CultureInfo.InvariantCulture));
                if (!string.IsNullOrWhiteSpace(pipeName))
                {
                    childArgs.Add("--pipe");
                    childArgs.Add(pipeName);
                }
                if (!TryStartDetached(exe, childArgs, out int childPid))
                {
                    int why = Marshal.GetLastWin32Error();
                    stderr.WriteLine("error: could not start background daemon process" + (why == 0 ? "." : ": " + new System.ComponentModel.Win32Exception(why).Message));
                    return ExitCodes.Failure;
                }

                try
                {
                    for (int i = 0; i < 20; i++)
                    {
                        var ping = Ask("ping", pipeName, 150, services);
                        if (ping is { Ok: true })
                        {
                            stdout.WriteLine($"daemon: started (pid {ping.Pid}, pipe {pipeName ?? WarmDaemonServer.DefaultPipeName()})");
                            return ExitCodes.Ok;
                        }
                        if (!IsProcessAlive(childPid)) break;
                        Thread.Sleep(50);
                    }
                }
                catch (OperationCanceledException)
                {
                    TryKillProcess(childPid);
                    throw;
                }
                TryKillProcess(childPid);
                stderr.WriteLine("error: background daemon did not answer in time.");
                return ExitCodes.Failure;
            }

            default:
                throw new CliUsageException($"Unknown daemon subcommand '{positionals[0]}'. Use start, status, or stop.");
        }
    }

    private static bool IsProcessAlive(int pid)
    {
        if (pid <= 0) return false;
        try { using var p = Process.GetProcessById(pid); return !p.HasExited; }
        catch { return false; }
    }

    private static void TryKillProcess(int pid)
    {
        if (pid <= 0) return;
        try { using var p = Process.GetProcessById(pid); if (!p.HasExited) p.Kill(); }
        catch { }
    }

    /// <summary>Launch a fully detached background process on Windows with <c>bInheritHandles=false</c>
    /// so pipelines like <c>certapi daemon start 2&gt;&amp;1 | more</c> never block waiting on inherited
    /// stdout/stderr handles.</summary>
    private static bool TryStartDetached(string exe, IReadOnlyList<string> arguments, out int pid)
    {
        pid = 0;
        if (OperatingSystem.IsWindows())
        {
            var sb = new StringBuilder();
            AppendQuotedArg(sb, exe);
            foreach (var a in arguments) { sb.Append(' '); AppendQuotedArg(sb, a); }
            var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
            const uint DETACHED_PROCESS = 0x00000008;
            const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
            const uint CREATE_NO_WINDOW = 0x08000000;
            bool ok = CreateProcessW(
                lpApplicationName: exe,
                lpCommandLine: sb,
                lpProcessAttributes: IntPtr.Zero,
                lpThreadAttributes: IntPtr.Zero,
                bInheritHandles: false,
                dwCreationFlags: DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                lpEnvironment: IntPtr.Zero,
                lpCurrentDirectory: Environment.SystemDirectory,   // always there, and nobody has to delete it
                ref si,
                out var pi);
            if (!ok) return false;
            pid = (int)pi.dwProcessId;
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            return true;
        }

        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi);
        if (proc is null) return false;
        pid = proc.Id;
        try { proc.StandardInput.Close(); } catch { }
        try { proc.StandardOutput.Close(); } catch { }
        try { proc.StandardError.Close(); } catch { }
        return true;
    }

    private static void AppendQuotedArg(StringBuilder sb, string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0)
        {
            sb.Append(arg);
            return;
        }
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\') { backslashes++; continue; }
            if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1).Append('"');
                backslashes = 0;
                continue;
            }
            if (backslashes > 0) { sb.Append('\\', backslashes); backslashes = 0; }
            sb.Append(c);
        }
        if (backslashes > 0) sb.Append('\\', backslashes * 2);
        sb.Append('"');
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);
}
