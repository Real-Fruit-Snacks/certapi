using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi daemon start|status|stop</c>: manages the user-scoped warm mTLS connection
/// &amp; certificate daemon used by <c>certapi send --warm</c>.</summary>
public static class DaemonCommand
{
    public const string Help = """
        Usage: certapi daemon start [--idle-timeout <seconds>] [--pipe <name>] [--foreground]
               certapi daemon status [--pipe <name>] [--json]
               certapi daemon stop [--pipe <name>]

        Manages a lightweight, user-scoped background daemon over a Windows named pipe that keeps
        pooled HTTP/2 and HTTP/3 connections and unlocked Windows-store client certificates warm
        across CLI invocations. Repeated `certapi send --warm` calls reuse live mTLS sessions in
        a few milliseconds without repeated smart-card PIN prompts.

          --idle-timeout <sec>  Stop automatically after this many idle seconds (default 600)
          --pipe <name>         Override the user-scoped named pipe name
          --foreground          Run in the current console instead of spawning detached
          --json                Print daemon status as JSON

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi daemon start
          certapi send https://api.corp/health --cert "CN=svc" --warm
          certapi daemon status --json
          certapi daemon stop
        """;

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
                stdout.WriteLine($"daemon: stopped (pid {resp.Pid})");
                return ExitCodes.Ok;
            }

            case "start":
            {
                var existing = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName, 250, services.Cancel)
                    .GetAwaiter().GetResult();
                if (existing is { Ok: true })
                {
                    stdout.WriteLine($"daemon: already running (pid {existing.Pid})");
                    return ExitCodes.Ok;
                }

                if (foreground)
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
                    var server = new WarmDaemonServer(pipeName, TimeSpan.FromSeconds(idleSeconds));
                    server.Start();
                    stderr.WriteLine($"certapi daemon listening on pipe '{server.PipeName}' (idle timeout {idleSeconds}s; Ctrl+C to stop)");
                    using (cts.Token.Register(() => server.RequestStop()))
                        server.WaitForExitAsync().GetAwaiter().GetResult();
                    server.DisposeAsync().AsTask().GetAwaiter().GetResult();
                    return ExitCodes.Ok;
                }

                string exe = Environment.ProcessPath ?? "certapi";
                var psi = new ProcessStartInfo(exe)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                psi.ArgumentList.Add("daemon");
                psi.ArgumentList.Add("start");
                psi.ArgumentList.Add("--foreground");
                psi.ArgumentList.Add("--idle-timeout");
                psi.ArgumentList.Add(idleSeconds.ToString(CultureInfo.InvariantCulture));
                if (!string.IsNullOrWhiteSpace(pipeName))
                {
                    psi.ArgumentList.Add("--pipe");
                    psi.ArgumentList.Add(pipeName);
                }
                var proc = Process.Start(psi);
                if (proc is null)
                {
                    stderr.WriteLine("error: could not start background daemon process.");
                    return ExitCodes.Failure;
                }
                for (int i = 0; i < 20; i++)
                {
                    var ping = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName, 150, services.Cancel)
                        .GetAwaiter().GetResult();
                    if (ping is { Ok: true })
                    {
                        stdout.WriteLine($"daemon: started (pid {ping.Pid}, pipe {pipeName ?? WarmDaemonServer.DefaultPipeName()})");
                        return ExitCodes.Ok;
                    }
                    Thread.Sleep(50);
                }
                stderr.WriteLine("error: background daemon did not answer in time.");
                return ExitCodes.Failure;
            }

            default:
                throw new CliUsageException($"Unknown daemon subcommand '{positionals[0]}'. Use start, status, or stop.");
        }
    }
}

internal sealed record DaemonStatusDto(bool Running, string Pipe, int Pid, double UptimeSeconds, long ServedRequests, int CachedCertificates);

[System.Text.Json.Serialization.JsonSerializable(typeof(DaemonStatusDto))]
[System.Text.Json.Serialization.JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = System.Text.Json.Serialization.JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class DaemonCliJsonContext : System.Text.Json.Serialization.JsonSerializerContext { }
