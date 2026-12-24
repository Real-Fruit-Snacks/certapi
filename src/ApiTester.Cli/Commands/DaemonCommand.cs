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
                var resp = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName, 500, services.Cancel)
                    .GetAwaiter().GetResult();
                if (resp is null || !resp.Ok)
                {
                    if (json) stdout.WriteLine("{\"running\":false}");
                    else stdout.WriteLine("daemon: not running");
                    return ExitCodes.Failure;
                }
                if (json)
                {
                    stdout.WriteLine(JsonSerializer.Serialize(new DaemonStatusDto(
                        Running: true,
                        Pipe: pipeName ?? WarmDaemonServer.DefaultPipeName(),
                        Pid: resp.Pid,
                        UptimeSeconds: resp.UptimeSeconds,
                        ServedRequests: resp.ServedRequests,
                        CachedCertificates: resp.CachedCertificates), DaemonCliJsonContext.Default.DaemonStatusDto));
                }
                else
                {
                    stdout.WriteLine($"daemon: running (pid {resp.Pid}, pipe {pipeName ?? WarmDaemonServer.DefaultPipeName()}, uptime {resp.UptimeSeconds:0.#}s, {resp.ServedRequests} request(s), {resp.CachedCertificates} cert(s))");
                }
                return ExitCodes.Ok;
            }

            case "stop":
            {
                var resp = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "stop" }, pipeName, 500, services.Cancel)
                    .GetAwaiter().GetResult();
                if (resp is null || !resp.Ok)
                {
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
                var existing = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName, 250, services.Cancel)
                    .GetAwaiter().GetResult();
                // A daemon that is stopping keeps its pipe for a moment, and a second one cannot start
                // until it is gone.
                for (var waited = Stopwatch.StartNew();
                     existing is not { Ok: true } && waited.Elapsed < TimeSpan.FromSeconds(2) && WarmDaemonClient.PipeExists(pipeName);)
                {
                    Thread.Sleep(10);
                    existing = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName, 250, services.Cancel)
                        .GetAwaiter().GetResult();
                }
                if (existing is { Ok: true })
                {
                    stdout.WriteLine($"daemon: already running (pid {existing.Pid})");
                    return ExitCodes.Ok;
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
                    stderr.WriteLine("error: could not start background daemon process.");
                    return ExitCodes.Failure;
                }

                try
                {
                    for (int i = 0; i < 20; i++)
                    {
                        var ping = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName, 150, services.Cancel)
                            .GetAwaiter().GetResult();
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
                lpCurrentDirectory: Path.GetTempPath(),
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

internal sealed record DaemonStatusDto(bool Running, string Pipe, int Pid, double UptimeSeconds, long ServedRequests, int CachedCertificates);

[System.Text.Json.Serialization.JsonSerializable(typeof(DaemonStatusDto))]
[System.Text.Json.Serialization.JsonSourceGenerationOptions(GenerationMode = System.Text.Json.Serialization.JsonSourceGenerationMode.Metadata, WriteIndented = true, PropertyNamingPolicy = System.Text.Json.Serialization.JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class DaemonCliJsonContext : System.Text.Json.Serialization.JsonSerializerContext { }
