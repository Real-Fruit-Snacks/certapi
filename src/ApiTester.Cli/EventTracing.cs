using System.Diagnostics.Tracing;
using System.Runtime.CompilerServices;
using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>Switches .NET's networking events on or off for this run of the native certapi.exe (see
/// <see cref="NetworkEvents"/>). EventTracing.xml stops the runtime from setting its event sources up
/// before Main, so that the choice can be made here, from the command line.</summary>
internal static class EventTracing
{
    /// <summary>Whether anything on this command line reads the events: `bench` and `connections`,
    /// the --trace options, --timing, and curl's -w/--write-out. The match is deliberately loose. An
    /// argument may be a whole pasted curl command, and events nobody reads cost only
    /// milliseconds.</summary>
    internal static bool Wanted(IReadOnlyList<string> args)
    {
        foreach (string arg in args)
        {
            if (arg.Equals("bench", StringComparison.OrdinalIgnoreCase) ||
                arg.Equals("connections", StringComparison.OrdinalIgnoreCase) ||
                arg.Contains("--trace", StringComparison.OrdinalIgnoreCase) ||
                arg.Contains("--timing", StringComparison.OrdinalIgnoreCase) ||
                arg.Contains("--write-out", StringComparison.OrdinalIgnoreCase))
                return true;
            // -w, alone or in a bundle (-sw), and quoted where the whole command is one argument.
            foreach (string word in arg.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                if (word.TrimStart('\'', '"', '^', '$') is ['-', not '-', ..] option && option.Contains('w'))
                    return true;
        }
        return false;
    }

    /// <summary>Called before anything else in Main: the runtime reads the switch once.</summary>
    internal static void Configure(IReadOnlyList<string> args)
    {
#if CERTAPI_AOT
        bool wanted = Wanted(args);
        AppContext.SetSwitch(NetworkEvents.Switch, wanted);
        // The set-up EventTracing.xml left out. It has to come before the first listener: without
        // it, a listener that exists before the runtime's own sources stops all of them.
        if (wanted) InitializeDefaultEventSources(null);
#endif
    }

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = nameof(InitializeDefaultEventSources))]
    internal static extern void InitializeDefaultEventSources(EventSource? owner);
}
