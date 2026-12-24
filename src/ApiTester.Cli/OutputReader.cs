using System.Runtime.InteropServices;

namespace ApiTester.Cli;

/// <summary>Notices that the program reading this one's output has gone, as <c>head</c> does after its
/// last line in <c>certapi sse … | head</c>. .NET's console stream reports a write to a pipe nobody
/// reads as a success, so a command that prints until it is stopped would run on for nobody.</summary>
internal static class OutputReader
{
    private const int StdOutputHandle = -11;
    private const uint FileTypePipe = 3;
    private const int FilePipeLocalInformation = 24;
    private const uint PipeDisconnected = 1, PipeClosing = 4;

    /// <summary>True when standard output is a pipe whose reading end is closed. Asks for the state
    /// of the pipe instead of writing nothing to it: to a pipe that carries messages, as those of
    /// older Git Bash versions do, an empty write is a message, and the reader takes it for the end.</summary>
    /// <param name="stdout">What the command writes to. A caller that collects the output in memory
    /// is always there, whatever this process's own output is.</param>
    public static bool HasGone(TextWriter stdout)
    {
        if (stdout is StringWriter || !OperatingSystem.IsWindows()) return false;
        IntPtr handle = GetStdHandle(StdOutputHandle);
        if (handle == IntPtr.Zero || handle == new IntPtr(-1) || GetFileType(handle) != FileTypePipe) return false;
        return NtQueryInformationFile(handle, out _, out var pipe, (uint)Marshal.SizeOf<PipeInformation>(), FilePipeLocalInformation) == 0 &&
               pipe.State is PipeClosing or PipeDisconnected;
    }

    /// <summary>Cancels <paramref name="stop"/> once the reader has gone, also while nothing arrives
    /// that could be written. Dispose it when the command has stopped listening.</summary>
    /// <param name="listening">False for as long as the command has something to finish whether or
    /// not anybody reads what it prints, such as a message to publish.</param>
    public static Watch StopWhenGone(TextWriter stdout, CancellationTokenSource stop, Func<bool>? listening = null) =>
        new(stdout, stop, listening);

    /// <summary>What a command says when it ends for this reason.</summary>
    public const string Notice = "stopped: nothing reads the output any more";

    public sealed class Watch : IDisposable
    {
        private readonly PeriodicTimer _timer = new(TimeSpan.FromMilliseconds(250));

        /// <summary>The reader went away, and that is why the command was stopped.</summary>
        public bool Gone { get; private set; }

        public Watch(TextWriter stdout, CancellationTokenSource stop, Func<bool>? listening)
        {
            if (stdout is StringWriter || !OperatingSystem.IsWindows()) return;
            _ = Task.Run(async () =>
            {
                while (await _timer.WaitForNextTickAsync())
                {
                    if (listening?.Invoke() == false || !HasGone(stdout)) continue;
                    Gone = true;
                    try { stop.Cancel(); } catch (ObjectDisposedException) { /* stopped already */ }
                    return;
                }
            });
        }

        public void Dispose() => _timer.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatus { public IntPtr Status, Information; }

    // FILE_PIPE_LOCAL_INFORMATION
    [StructLayout(LayoutKind.Sequential)]
    private struct PipeInformation
    {
        public uint Type, Configuration, MaximumInstances, CurrentInstances, InboundQuota,
            ReadDataAvailable, OutboundQuota, WriteQuotaAvailable, State, End;
    }

    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32.dll")] private static extern uint GetFileType(IntPtr handle);
    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationFile(IntPtr handle, out IoStatus status, out PipeInformation information,
        uint length, int informationClass);
}
