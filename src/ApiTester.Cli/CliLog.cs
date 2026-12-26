using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ApiTester.Cli;

/// <summary>Diagnostic sink for the global --debug / --log-file options. Debug lines go to
/// stderr when debug is on and to the log file always; the log file also receives every line
/// the command writes to stderr (via <see cref="WrapStderr"/>). Logging never throws — a
/// broken log file must not break the command.</summary>
public sealed class CliLog : IDisposable
{
    public static CliLog None { get; } = new(debug: false, file: null, stderr: TextWriter.Null);

    private readonly TextWriter _stderr;
    private readonly FileStream? _file;
    private readonly object _lock = new();

    // Time since the process started, so a line says where in the run it happened — including the
    // runtime's own start-up, which the first line's offset shows. Measured once, when diagnostics
    // are on at all; a monotonic clock from there.
    private readonly TimeSpan _startOffset;
    private readonly long _created = System.Diagnostics.Stopwatch.GetTimestamp();

    public bool DebugEnabled { get; }

    /// <summary>Whether a debug line goes anywhere: --debug, or a --log-file.</summary>
    public bool Active => DebugEnabled || _file is not null;

    private CliLog(bool debug, FileStream? file, TextWriter stderr)
    {
        DebugEnabled = debug;
        _file = file;
        _stderr = stderr;
        if (debug || file is not null)
        {
            try
            {
                using var self = System.Diagnostics.Process.GetCurrentProcess();
                var sinceStart = DateTime.Now - self.StartTime;
                _startOffset = sinceStart > TimeSpan.Zero && sinceStart < TimeSpan.FromMinutes(10) ? sinceStart : TimeSpan.Zero;
            }
            catch { _startOffset = TimeSpan.Zero; }
        }
    }

    /// <summary>Time since the process started.</summary>
    public TimeSpan Elapsed => _startOffset + System.Diagnostics.Stopwatch.GetElapsedTime(_created);

    private string Stamp() => $"[+{Elapsed.TotalSeconds.ToString("0.000", System.Globalization.CultureInfo.InvariantCulture)}s]";

    /// <summary>Open the sink. A log file that cannot be opened is a one-line warning, not an error.</summary>
    public static CliLog Create(bool debug, string? logFilePath, TextWriter stderr)
    {
        FileStream? file = null;
        if (logFilePath is not null)
        {
            try
            {
                if (Path.GetDirectoryName(logFilePath) is { Length: > 0 } dir) Directory.CreateDirectory(dir);
                file = OpenShared(logFilePath);
            }
            catch (Exception ex)
            {
                stderr.WriteLine($"warning: could not open log file '{logFilePath}': {ex.Message}");
            }
        }
        return new CliLog(debug, file, stderr);
    }

    /// <summary>Opens the log so that several commands can write to it at the same time. Through a handle
    /// that may only append, Windows puts every write at the end of the file as it is at that moment, so
    /// no command writes over another's lines.</summary>
    private static FileStream OpenShared(string path)
    {
        const FileShare share = FileShare.ReadWrite;
        var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, share, bufferSize: 0);
        if (!OperatingSystem.IsWindows()) return file;
        var appending = ReOpenFile(file.SafeFileHandle, FileAppendData | Synchronize, (uint)share, 0);
        // Not every file system or device can do that; the plain handle still reaches the end.
        if (appending.IsInvalid) { appending.Dispose(); return file; }
        file.Dispose();
        return new FileStream(appending, FileAccess.Write, bufferSize: 0);
    }

    private const uint FileAppendData = 0x4, Synchronize = 0x100000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle ReOpenFile(SafeFileHandle original, uint access, uint share, uint flags);

    /// <summary>A debug diagnostic: stderr under --debug, log file always.</summary>
    public void Debug(string message)
    {
        if (!DebugEnabled && _file is null) return;
        string stamp = Stamp();
        if (DebugEnabled) _stderr.WriteLine($"debug: {stamp} {message}");
        ToFile("debug", message, stamp);
    }

    /// <summary>Record a line the command wrote to stderr (notes, warnings, errors).</summary>
    public void Note(string line) => ToFile("stderr", line, _file is null ? null : Stamp());

    /// <summary>The error text for an exception: full chain and stack under --debug.</summary>
    public string Describe(Exception ex) => DebugEnabled ? ex.ToString() : ex.Message;

    /// <summary>Wrap stderr so every completed line is also recorded in the log file.</summary>
    public TextWriter WrapStderr(TextWriter stderr) => _file is null ? stderr : new TeeWriter(stderr, this);

    private void ToFile(string level, string message, string? stamp)
    {
        if (_file is null) return;
        lock (_lock)
        {
            try
            {
                // One write for the whole line, so that no other command's line lands inside it.
                byte[] line = Encoding.UTF8.GetBytes($"{DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture)} [{level}] {stamp} {message}{Environment.NewLine}");
                if (_file.CanSeek) _file.Seek(0, SeekOrigin.End);
                _file.Write(line);
            }
            catch { /* never break the command over logging */ }
        }
    }

    public void Dispose()
    {
        try { _file?.Dispose(); }
        catch { /* never break the command over logging */ }
    }

    private sealed class TeeWriter : TextWriter
    {
        private readonly TextWriter _inner;
        private readonly CliLog _log;
        private readonly System.Text.StringBuilder _line = new();

        public TeeWriter(TextWriter inner, CliLog log) { _inner = inner; _log = log; }

        public override System.Text.Encoding Encoding => _inner.Encoding;

        // Several threads write here at once (--trace's network events, bench and fuzz workers):
        // one lock keeps each write whole on the terminal and each line whole in the log.
        private readonly object _gate = new();

        public override void Write(char value)
        {
            lock (_gate)
            {
                _inner.Write(value);
                Track(value);
            }
        }

        public override void Write(string? value)
        {
            if (value is null) return;
            lock (_gate)
            {
                _inner.Write(value);
                foreach (var c in value) Track(c);
            }
        }

        public override void WriteLine(string? value)
        {
            lock (_gate)
            {
                _inner.WriteLine(value);
                foreach (var c in value ?? "") Track(c);
                Track('\n');
            }
        }

        private void Track(char value)
        {
            if (value == '\n')
            {
                _log.Note(_line.ToString().TrimEnd('\r'));
                _line.Clear();
            }
            else _line.Append(value);
        }

        public override void Flush() { lock (_gate) _inner.Flush(); }
    }
}

/// <summary>Extracts the global --debug / --log-file options, which are valid anywhere on any
/// command line, before command dispatch.</summary>
public static class GlobalOptions
{
    public static (string[] Remaining, bool Debug, string? LogFile) Extract(string[] args)
    {
        var extracted = ExtractAll(args);
        return (extracted.Remaining, extracted.Debug, extracted.LogFile);
    }

    /// <summary>Every option that applies to all commands alike, taken off the line before the
    /// command reads what is left: the diagnostics pair, and the configuration trio
    /// (<c>--config</c>, <c>--profile</c>, <c>--no-config</c>). Configuration is global for the
    /// same reason diagnostics are — a profile carries the identity and transport half of any
    /// command, so it must not have to be re-declared per command.</summary>
    public static (string[] Remaining, bool Debug, string? LogFile, string? Config, string? Profile, bool NoConfig)
        ExtractAll(string[] args) => ExtractEverything(args) is var e
            ? (e.Remaining, e.Debug, e.LogFile, e.Config, e.Profile, e.NoConfig)
            : default;

    /// <summary>Every global option, including the network trace. Trace is global for the same
    /// reason the diagnostics pair is: the question "what did the network stack actually do" is
    /// asked of whichever command happens to be failing.</summary>
    public static (string[] Remaining, bool Debug, string? LogFile, string? Config, string? Profile,
                   bool NoConfig, bool Trace, string? TraceFile, IReadOnlyList<string> TraceFilters,
                   bool TraceVerbose, bool TraceIncludeSecrets, bool SafeMode)
        ExtractEverything(string[] args)
    {
        var rest = new List<string>(args.Length);
        var traceFilters = new List<string>();
        bool debug = false, noConfig = false, trace = false, traceVerbose = false, traceIncludeSecrets = false, safeMode = false;
        string? logFile = null, config = null, profile = null, traceFile = null;

        // The global options follow the same rules as every command's: --name=value is the same as
        // --name value, a single-value option given twice is refused rather than guessed at, and
        // nothing after "--" is an option at all.
        string[] valued = { "--log-file", "--config", "--profile", "--trace-file", "--trace-filter" };
        var expanded = new List<string>(args.Length + 2);
        bool ended = false;
        foreach (var arg in args)
        {
            if (ended) { expanded.Add(arg); continue; }
            if (arg == "--") { ended = true; expanded.Add(arg); continue; }
            int eq = arg.IndexOf('=');
            if (eq > 2 && arg.StartsWith("--", StringComparison.Ordinal) &&
                valued.Contains(arg[..eq], StringComparer.OrdinalIgnoreCase))
            {
                expanded.Add(arg[..eq]);
                expanded.Add(arg[(eq + 1)..]);
            }
            else expanded.Add(arg);
        }
        args = expanded.ToArray();
        string Once(string name, string? current, string value) =>
            current is null ? value : throw new CliUsageException($"Option '{name}' was given more than once, and it takes one value.");

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--") { rest.AddRange(args[i..]); break; }
            if (args[i].Equals("--debug", StringComparison.OrdinalIgnoreCase)) { debug = true; continue; }
            if (args[i].Equals("--no-config", StringComparison.OrdinalIgnoreCase)) { noConfig = true; continue; }
            if (args[i].Equals("--safe-mode", StringComparison.OrdinalIgnoreCase)) { safeMode = true; continue; }
            if (args[i].Equals("--log-file", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length) throw new CliUsageException("Option --log-file needs a value.");
                logFile = Once("--log-file", logFile, args[++i]);
                continue;
            }
            if (args[i].Equals("--config", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length) throw new CliUsageException("Option --config needs a value.");
                config = Once("--config", config, args[++i]);
                continue;
            }
            if (args[i].Equals("--profile", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length) throw new CliUsageException("Option --profile needs a value.");
                profile = Once("--profile", profile, args[++i]);
                continue;
            }
            if (args[i].Equals("--trace", StringComparison.OrdinalIgnoreCase)) { trace = true; continue; }
            if (args[i].Equals("--trace-verbose", StringComparison.OrdinalIgnoreCase))
            { trace = true; traceVerbose = true; continue; }
            if (args[i].Equals("--trace-include-secrets", StringComparison.OrdinalIgnoreCase))
            { traceIncludeSecrets = true; continue; }
            if (args[i].Equals("--trace-file", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length) throw new CliUsageException("Option --trace-file needs a value.");
                traceFile = Once("--trace-file", traceFile, args[++i]);
                trace = true;
                continue;
            }
            if (args[i].Equals("--trace-filter", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length) throw new CliUsageException("Option --trace-filter needs a value.");
                traceFilters.AddRange(args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                trace = true;
                continue;
            }
            rest.Add(args[i]);
        }

        if (noConfig && (config is not null || profile is not null))
            throw new CliUsageException("--no-config cannot be combined with --config or --profile.");
        if (traceIncludeSecrets && !trace)
            throw new CliUsageException("--trace-include-secrets only applies together with --trace.");

        return (rest.ToArray(), debug, logFile, config, profile, noConfig,
                trace, traceFile, traceFilters, traceVerbose, traceIncludeSecrets, safeMode);
    }

    /// <summary>The global options of a line, written out again for a program that is to start certapi
    /// the same way. An option left out here would be lost without a word: --safe-mode most of all.</summary>
    public static IReadOnlyList<string> Given(string[] args)
    {
        var g = ExtractEverything(args);
        var given = new List<string>();
        void Switch(bool on, string name) { if (on) given.Add(name); }
        void Value(string? value, string name) { if (value is not null) given.AddRange([name, value]); }
        Switch(g.SafeMode, "--safe-mode");
        Switch(g.NoConfig, "--no-config");
        Value(g.Config, "--config");
        Value(g.Profile, "--profile");
        Switch(g.Debug, "--debug");
        Value(g.LogFile, "--log-file");
        Switch(g.Trace, "--trace");
        Switch(g.TraceVerbose, "--trace-verbose");
        Value(g.TraceFile, "--trace-file");
        Value(g.TraceFilters.Count > 0 ? string.Join(',', g.TraceFilters) : null, "--trace-filter");
        Switch(g.TraceIncludeSecrets, "--trace-include-secrets");
        return given;
    }
}
