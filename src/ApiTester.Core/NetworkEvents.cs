using System.Diagnostics.Tracing;

namespace ApiTester.Core;

/// <summary>Whether .NET's own networking events reach this process: what <see cref="NetworkTrace"/>,
/// <see cref="PhaseTimer"/> and <see cref="ConnectionInspector"/> read. The native certapi.exe
/// leaves them off unless the command line asks for something that reads them, because setting them
/// up takes several milliseconds of every start.</summary>
public static class NetworkEvents
{
    /// <summary>The runtime's own switch. It is read once, when the first event source is touched.</summary>
    public const string Switch = "System.Diagnostics.Tracing.EventSource.IsSupported";

    /// <summary>Throws when the events are off. A listener would otherwise report that nothing
    /// happened, which looks like an answer.</summary>
    internal static void Require()
    {
        if (AppContext.TryGetSwitch(Switch, out bool on) && !on)
            throw new InvalidOperationException("Networking events are switched off in this process, so there is nothing to trace or time.");
    }
}
