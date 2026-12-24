using System.Runtime.InteropServices;

namespace ApiTester.Cli;

/// <summary>Has the console act on escape codes for a while. A classic console window prints them as
/// text until a program asks for that; Windows Terminal and SSH act on them either way.</summary>
internal static class ConsoleEscapeCodes
{
    private const int StandardOutput = -11;
    private const uint EnableVirtualTerminalProcessing = 0x0004;

    /// <summary>Turns them on for the console stdout writes to. Dispose, after the last code, to put the
    /// original mode back. Null when this console cannot do it.</summary>
    public static IDisposable? TurnOn()
    {
        if (!OperatingSystem.IsWindows()) return new Restore(0, 0);
        IntPtr screen = GetStdHandle(StandardOutput);
        if (!GetConsoleMode(screen, out uint mode)) return null;
        if ((mode & EnableVirtualTerminalProcessing) != 0) return new Restore(0, 0);
        return SetConsoleMode(screen, mode | EnableVirtualTerminalProcessing) ? new Restore(screen, mode) : null;
    }

    private sealed class Restore(IntPtr screen, uint mode) : IDisposable
    {
        public void Dispose()
        {
            if (screen != 0) SetConsoleMode(screen, mode);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
}
