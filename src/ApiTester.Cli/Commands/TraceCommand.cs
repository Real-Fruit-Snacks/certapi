using System.Globalization;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi trace</c>: zero-proxy Windows ETW kernel &amp; runtime TLS tracer
/// (<c>Microsoft-Windows-Schannel-Events</c>, .NET <c>System.Net.Security</c>, optional
/// <c>Microsoft-Windows-CAPI2</c>) with deterministic offline JSONL replay.</summary>
public static class TraceCommand
{
    public static string Help => HelpText.For("trace");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? pidRaw = args.Value("--pid");
        string? processName = args.Value("--process");
        string? hostSub = args.Value("--host");
        string? durationRaw = args.Value("--duration");
        bool errorsOnly = args.Flag("--errors-only");
        bool includeCapi2 = args.Flag("--capi2");
        string? replayPath = args.Value("--replay-events");
        string? outPath = args.Value("--out");
        bool json = args.Flag("--json");

        var positionals = args.Positionals();
        if (positionals.Count > 0)
            throw new CliUsageException($"Unexpected argument '{positionals[0]}'.\n" + Help);

        int? pid = null;
        if (pidRaw is not null)
        {
            if (!int.TryParse(pidRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPid) || parsedPid <= 0)
                throw new CliUsageException($"--pid expects a positive integer, got '{pidRaw}'.");
            pid = parsedPid;
        }

        TimeSpan? duration = null;
        if (durationRaw is not null)
        {
            if (!double.TryParse(durationRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out double secs) ||
                !double.IsFinite(secs) || secs <= 0)
                throw new CliUsageException($"--duration expects a positive number of seconds, got '{durationRaw}'.");
            duration = TimeSpan.FromSeconds(secs);
        }

        if (replayPath is not null && duration is not null)
            throw new CliUsageException("--duration only applies to live ETW capture, not --replay-events.");
        if (!string.IsNullOrWhiteSpace(replayPath) && !string.IsNullOrWhiteSpace(outPath) &&
            string.Equals(Path.GetFullPath(replayPath), Path.GetFullPath(outPath), StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException("--out cannot point to the same file as --replay-events.");

        var filter = new EtwTraceFilter(pid, processName, hostSub, errorsOnly, includeCapi2);

        StreamWriter? jsonlWriter = null;
        object writeLock = new();
        try
        {
            if (!string.IsNullOrWhiteSpace(outPath))
            {
                string fullOut = Path.GetFullPath(outPath);
                if (Path.GetDirectoryName(fullOut) is { Length: > 0 } dir)
                    Directory.CreateDirectory(dir);
                jsonlWriter = new StreamWriter(fullOut, append: false, new UTF8Encoding(false));
            }

            void OnEvent(TlsTraceEvent ev)
            {
                lock (writeLock)
                {
                    if (jsonlWriter is not null)
                    {
                        jsonlWriter.WriteLine(EtwTlsTracer.SerializeEventJsonLine(ev));
                        jsonlWriter.Flush();
                    }
                    if (!json)
                    {
                        stdout.WriteLine(EtwTlsTracer.FormatEventLine(ev));
                        stdout.Flush();
                    }
                }
            }

            EtwTraceSummary summary;
            if (!string.IsNullOrWhiteSpace(replayPath))
            {
                try
                {
                    summary = EtwTlsTracer.ReplayJsonlAsync(replayPath, filter, OnEvent, services.Cancel)
                        .GetAwaiter().GetResult();
                }
                catch (FileNotFoundException ex) { throw new CliDataException(ex.Message); }
                catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
            }
            else
            {
                if (!json)
                {
                    stderr.WriteLine($"[i] starting live ETW TLS trace session '{EtwTlsTracer.SessionName}' (Schannel + System.Net.Security{(includeCapi2 ? " + CAPI2" : "")})" +
                        (duration is { } d ? $" for {d.TotalSeconds:0.#} s" : " — press Ctrl+C to stop") + " ...");
                    stderr.Flush();
                }
                try
                {
                    summary = EtwTlsTracer.RunLiveAsync(filter, duration, OnEvent, services.Cancel)
                        .GetAwaiter().GetResult();
                }
                catch (EtwPrivilegeException ex)
                {
                    stderr.WriteLine($"[x] {ex.Message}");
                    return ExitCodes.Failure;
                }
                catch (PlatformNotSupportedException ex)
                {
                    stderr.WriteLine($"[x] {ex.Message}");
                    return ExitCodes.Failure;
                }
            }

            if (json)
            {
                stdout.WriteLine(EtwTlsTracer.SerializeSummaryJson(summary));
            }
            else
            {
                stderr.WriteLine($"[ok] trace complete: {summary.MatchedCount} matched ({summary.ErrorCount} errors) out of {summary.TotalObserved} observed in {summary.ElapsedMs:0.0} ms.");
            }
            return ExitCodes.Ok;
        }
        finally
        {
            jsonlWriter?.Dispose();
        }
    }
}
