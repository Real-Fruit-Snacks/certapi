using System.Runtime.InteropServices;

namespace ApiTester.Cli;

/// <summary>Lets a long-running command finish when Windows ends the process under it: its console
/// window is closed, or the user signs out or shuts down. Ctrl+C cancels and leaves the command to
/// end by itself; these three do not wait for it. No <c>finally</c> block and no ProcessExit handler
/// runs, and the process is gone as soon as the console handler returns, or after about five seconds
/// whatever it does. So the handler cancels the command and returns only once the command has put
/// back and written what it has to.
/// <para>Windows does not report a sign-out to a process that has loaded user32.dll, so what must
/// not be left behind (a proxy setting) needs a repair at the next start as well.</para></summary>
internal sealed class ConsoleClose : IDisposable
{
    internal const uint WindowClosed = 2, UserSignsOut = 5, MachineShutsDown = 6;   // CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT

    /// <summary>Less than the five seconds Windows grants, so the process ends by itself.</summary>
    private static readonly TimeSpan Grace = TimeSpan.FromSeconds(4.5);

    private static readonly object Gate = new();
    private static readonly List<ConsoleClose> Running = new();
    private static readonly HandlerRoutine Routine = OnSignal;   // kept alive for the life of the process
    private static bool _installed;

    private readonly CancellationTokenSource _stop;
    private readonly ManualResetEventSlim _finished = new();
    private readonly Action? _first;

    /// <param name="cancel">What stops the command otherwise (Ctrl+C).</param>
    /// <param name="first">What cannot wait for the command to come to its end.</param>
    public ConsoleClose(CancellationToken cancel, Action? first = null)
    {
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        Token = _stop.Token;
        _first = first;
        lock (Gate)
        {
            Running.Add(this);
            if (_installed || !OperatingSystem.IsWindows()) return;
            // Installed once and never removed: it does nothing while no command is running.
            _installed = SetConsoleCtrlHandler(Routine, true);
        }
    }

    /// <summary>Cancelled by Ctrl+C and by the end of the console.</summary>
    public CancellationToken Token { get; }

    /// <summary>The process has seconds left: write what must be kept and wait for nothing else.</summary>
    public bool Closing { get; private set; }

    /// <summary>The command has done all it had to.</summary>
    public void Dispose()
    {
        lock (Gate) Running.Remove(this);
        _finished.Set();
        _stop.Dispose();
    }

    internal static bool OnSignal(uint signal)
    {
        if (signal is not (WindowClosed or UserSignsOut or MachineShutsDown)) return false;
        ConsoleClose[] running;
        lock (Gate) running = Running.ToArray();
        if (running.Length == 0) return false;
        foreach (var command in running)
        {
            command.Closing = true;
            try { command._first?.Invoke(); } catch { /* the command tries again on its way out */ }
        }
        foreach (var command in running)
            try { _ = command._stop.CancelAsync(); } catch (ObjectDisposedException) { /* it has just finished */ }
        long until = Environment.TickCount64 + (long)Grace.TotalMilliseconds;
        foreach (var command in running)
            command._finished.Wait(TimeSpan.FromMilliseconds(Math.Max(0, until - Environment.TickCount64)));
        return true;
    }

    private delegate bool HandlerRoutine(uint signal);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(HandlerRoutine handler, bool add);
}
