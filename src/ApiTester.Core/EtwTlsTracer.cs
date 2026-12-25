using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

public sealed record TlsTraceEvent(
    DateTime TimestampUtc,
    string Provider,
    int EventId,
    string EventName,
    int ProcessId,
    string? ProcessName,
    string Level,
    string? TargetHost,
    string? TlsVersion,
    string? CipherSuite,
    string? ErrorCode,
    string Message,
    Dictionary<string, string>? Properties = null);

public sealed record EtwTraceFilter(
    int? Pid = null,
    string? ProcessName = null,
    string? HostSubstring = null,
    bool ErrorsOnly = false,
    bool IncludeCapi2 = false);

public sealed record EtwTraceSummary(
    long TotalObserved,
    long MatchedCount,
    long ErrorCount,
    double ElapsedMs,
    IReadOnlyList<TlsTraceEvent> Events);

public sealed class EtwPrivilegeException : UnauthorizedAccessException
{
    public EtwPrivilegeException(string message) : base(message) { }
}

/// <summary>Zero-proxy Windows kernel &amp; runtime TLS tracer built directly on <c>advapi32.dll</c>
/// ETW (<c>StartTraceW</c> / <c>EnableTraceEx2</c> / <c>OpenTraceW</c> / <c>ProcessTrace</c> /
/// <c>CloseTrace</c>) and <c>tdh.dll</c> (<c>TdhGetEventInformation</c> / <c>TdhFormatProperty</c>).
/// Subscribes to Windows <c>Schannel</c> (<c>lsasrv.dll</c>), <c>Microsoft-Windows-Schannel-Events</c>,
/// .NET <c>System.Net.Security</c>, and optionally <c>Microsoft-Windows-CAPI2</c>. Also supports
/// deterministic offline JSONL replay via <see cref="ReplayJsonlAsync"/>.</summary>
public static class EtwTlsTracer
{
    public const string SessionName = "certapi-mtls-trace";

    // Classic Windows Schannel (lsasrv.dll, Event IDs 36864..36888)
    public static readonly Guid SchannelProviderGuid = new("1f678132-5938-4686-9fdc-c8ff68f15c85");
    // Microsoft-Windows-Schannel-Events perf/diagnostic provider
    public static readonly Guid SchannelEventsProviderGuid = new("91cc1150-71aa-47e2-ae18-c96e61736b6f");
    // .NET System.Net.Security EventSource (RFC 4122 v5 SHA-1 hash of "SYSTEM.NET.SECURITY")
    public static readonly Guid DotNetSecurityProviderGuid = new("7beee6b1-e3fa-5ddb-34be-1404ad0e2520");
    // Microsoft-Windows-CAPI2 certificate chain/revocation provider
    public static readonly Guid Capi2ProviderGuid = new("5bbca4a8-b209-48dc-a8c7-b23d3e5216fb");

    private const uint ErrorSuccess = 0;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint ErrorAlreadyExists = 183;
    private const uint ErrorWmiInstanceNotFound = 4201;

    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint EventTraceControlStop = 1;
    private const uint EventControlCodeEnableProvider = 1;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const ulong InvalidProcessTraceHandle = ulong.MaxValue;
    private const byte TraceLevelVerbose = 5;

    private const int MaxStoredEvents = 10_000;

    public static bool Matches(TlsTraceEvent ev, EtwTraceFilter filter)
    {
        if (filter.Pid is { } pid && ev.ProcessId != pid)
            return false;
        if (!string.IsNullOrWhiteSpace(filter.ProcessName))
        {
            if (string.IsNullOrEmpty(ev.ProcessName) ||
                !ev.ProcessName.Contains(filter.ProcessName, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        if (!string.IsNullOrWhiteSpace(filter.HostSubstring))
        {
            bool hostHit = !string.IsNullOrEmpty(ev.TargetHost) &&
                           ev.TargetHost.Contains(filter.HostSubstring, StringComparison.OrdinalIgnoreCase);
            bool msgHit = ev.Message.Contains(filter.HostSubstring, StringComparison.OrdinalIgnoreCase);
            if (!hostHit && !msgHit) return false;
        }
        if (filter.ErrorsOnly && !IsErrorEvent(ev))
            return false;
        return true;
    }

    public static bool IsErrorEvent(TlsTraceEvent ev) =>
        ev.Level.Equals("Critical", StringComparison.OrdinalIgnoreCase) ||
        ev.Level.Equals("Error", StringComparison.OrdinalIgnoreCase) ||
        ev.Level.Equals("Warning", StringComparison.OrdinalIgnoreCase) ||
        !string.IsNullOrEmpty(ev.ErrorCode) ||
        ev.EventName.Contains("Fail", StringComparison.OrdinalIgnoreCase) ||
        ev.EventName.Contains("Alert", StringComparison.OrdinalIgnoreCase) ||
        ev.EventName.Contains("Error", StringComparison.OrdinalIgnoreCase);

    public static string FormatEventLine(TlsTraceEvent ev)
    {
        string badge = IsErrorEvent(ev)
            ? (ev.Level.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? "[!]" : "[x]")
            : (ev.EventName.Contains("Stop", StringComparison.OrdinalIgnoreCase) ||
               ev.EventName.Contains("Success", StringComparison.OrdinalIgnoreCase) ||
               ev.EventName.Contains("Complete", StringComparison.OrdinalIgnoreCase)
                ? "[ok]"
                : "[i]");
        string proc = string.IsNullOrEmpty(ev.ProcessName)
            ? $"pid={ev.ProcessId}"
            : $"{ev.ProcessName}({ev.ProcessId})";
        var sb = new StringBuilder();
        sb.Append(badge).Append(' ')
          .Append(ev.TimestampUtc.ToString("HH:mm:ss.fff")).Append("  ")
          .Append(proc).Append("  ")
          .Append(ev.Provider).Append('#').Append(ev.EventId)
          .Append(" (").Append(ev.EventName).Append(')');
        if (!string.IsNullOrEmpty(ev.TargetHost)) sb.Append("  host=").Append(ev.TargetHost);
        if (!string.IsNullOrEmpty(ev.TlsVersion)) sb.Append("  tls=").Append(ev.TlsVersion);
        if (!string.IsNullOrEmpty(ev.CipherSuite)) sb.Append("  cipher=").Append(ev.CipherSuite);
        if (!string.IsNullOrEmpty(ev.ErrorCode)) sb.Append("  err=").Append(ev.ErrorCode);
        if (!string.IsNullOrEmpty(ev.Message)) sb.Append("  ").Append(ev.Message);
        return sb.ToString();
    }

    public static string SerializeEventJsonLine(TlsTraceEvent ev) =>
        ReportWriter.Write(ev, ReportJson.TlsTrace, skipNulls: true);

    public static string SerializeSummaryJson(EtwTraceSummary summary) =>
        ReportWriter.Write(summary, ReportJson.TlsTraceSummary, indented: true, skipNulls: true);

    /// <summary>Windows <c>Schannel</c> ETW events are emitted by <c>lsass.exe</c>, carrying the
    /// real SSPI client identity in <c>CallerProcessId</c> / <c>CallerProcessImageName</c>. Prefers
    /// caller attribution when present so <c>--pid</c> and <c>--process</c> match client processes.</summary>
    internal static (int Pid, string? ProcessName) ResolveEffectiveProcess(
        int headerPid,
        IReadOnlyDictionary<string, string> props,
        Func<int, string?> lookupPid)
    {
        int effectivePid = headerPid;
        if (props.TryGetValue("CallerProcessId", out string? rawCallerPid) &&
            TryParsePid(rawCallerPid, out int callerPid) && callerPid > 0)
        {
            effectivePid = callerPid;
        }

        string? procName = null;
        if (props.TryGetValue("CallerProcessImageName", out string? img) && !string.IsNullOrWhiteSpace(img))
        {
            string raw = img.Trim().Trim('"');
            int sep = raw.LastIndexOfAny(['\\', '/']);
            string fileName = sep >= 0 ? raw[(sep + 1)..] : raw;
            string file = Path.GetFileNameWithoutExtension(fileName);
            if (!string.IsNullOrWhiteSpace(file))
                procName = file;
        }
        procName ??= lookupPid(effectivePid);
        return (effectivePid, procName);
    }

    private static bool TryParsePid(string? raw, out int pid)
    {
        pid = 0;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string s = raw.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return int.TryParse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out pid);
        return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out pid);
    }

    /// <summary>One line of a replay file, as <see cref="SerializeEventJsonLine"/> writes it. What the
    /// line leaves out is empty; what has the wrong type makes it unreadable.</summary>
    private static TlsTraceEvent? ReadEvent(string line)
    {
        using var doc = JsonDocument.Parse(line);
        var root = doc.RootElement;
        if (root.ValueKind == JsonValueKind.Null) return null;
        if (root.ValueKind != JsonValueKind.Object) throw new JsonException("an event is a JSON object.");
        if (!root.EnumerateObject().Any(p => p.Name is "provider" or "timestampUtc" or "eventId" or "eventName"))
            throw new JsonException("it has no \"provider\", \"eventId\" or \"eventName\", so it is not an event of `certapi trace`.");

        Dictionary<string, string>? properties = null;
        if (Value("properties", JsonValueKind.Object) is { } map)
        {
            properties = new();
            foreach (var p in map.EnumerateObject())
                properties[p.Name] = p.Value.ValueKind is JsonValueKind.String or JsonValueKind.Null
                    ? p.Value.GetString()! : throw Wrong("properties." + p.Name, JsonValueKind.String);
        }
        DateTime at = default;
        if (root.TryGetProperty("timestampUtc", out var time) && (time.ValueKind != JsonValueKind.String || !time.TryGetDateTime(out at)))
            throw new JsonException("\"timestampUtc\" is not a time.");
        return new TlsTraceEvent(at,
            Text("provider") ?? "", Number("eventId"), Text("eventName") ?? "", Number("processId"), Text("processName"), Text("level") ?? "",
            Text("targetHost"), Text("tlsVersion"), Text("cipherSuite"), Text("errorCode"), Text("message") ?? "", properties);

        JsonElement? Value(string name, JsonValueKind kind) =>
            !root.TryGetProperty(name, out var v) || (v.ValueKind == JsonValueKind.Null && kind != JsonValueKind.Number) ? null
            : v.ValueKind == kind ? v : throw Wrong(name, kind);
        string? Text(string name) => Value(name, JsonValueKind.String)?.GetString();
        int Number(string name) => Value(name, JsonValueKind.Number) is not { } v ? 0
            : v.TryGetInt32(out int n) ? n : throw new JsonException($"\"{name}\" is not a whole number.");
        static JsonException Wrong(string name, JsonValueKind kind) =>
            new($"\"{name}\" is not {(kind == JsonValueKind.Object ? "an object" : kind == JsonValueKind.Number ? "a number" : "text")}.");
    }

    /// <summary>Deterministically replays a JSONL file of <see cref="TlsTraceEvent"/> records
    /// through the exact same filter, counting, and callback pipeline as live ETW tracing.</summary>
    public static async Task<EtwTraceSummary> ReplayJsonlAsync(
        string jsonlPath,
        EtwTraceFilter filter,
        Action<TlsTraceEvent>? onEvent = null,
        CancellationToken ct = default)
    {
        if (!File.Exists(jsonlPath))
            throw new FileNotFoundException($"Replay events file not found: '{jsonlPath}'.", jsonlPath);

        var sw = Stopwatch.StartNew();
        long total = 0;
        long matched = 0;
        long errors = 0;
        var kept = new List<TlsTraceEvent>();

        using var reader = new StreamReader(jsonlPath, Encoding.UTF8);
        string? line;
        int lineNo = 0;
        while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
        {
            lineNo++;
            if (string.IsNullOrWhiteSpace(line)) continue;
            TlsTraceEvent? ev;
            try
            {
                ev = ReadEvent(line);
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException($"Invalid JSONL event at line {lineNo}: {ex.Message}", ex);
            }
            if (ev is null) continue;
            total++;
            if (!Matches(ev, filter)) continue;
            matched++;
            if (IsErrorEvent(ev)) errors++;
            if (kept.Count < MaxStoredEvents) kept.Add(ev);
            onEvent?.Invoke(ev);
        }

        sw.Stop();
        return new EtwTraceSummary(total, matched, errors, Math.Round(sw.Elapsed.TotalMilliseconds, 2), kept);
    }

    /// <summary>Starts a live Windows ETW real-time trace session (<c>certapi-mtls-trace</c>)
    /// subscribing to SChannel, <c>Microsoft-Windows-Schannel-Events</c>, and .NET
    /// <c>System.Net.Security</c> (plus optional CAPI2) until <paramref name="duration"/> elapses
    /// or <paramref name="ct"/> is cancelled.</summary>
    public static async Task<EtwTraceSummary> RunLiveAsync(
        EtwTraceFilter filter,
        TimeSpan? duration = null,
        Action<TlsTraceEvent>? onEvent = null,
        CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Live ETW TLS tracing is only supported on Windows. Use --replay-events <file.jsonl> on other platforms.");

        var sw = Stopwatch.StartNew();
        var state = new LiveTraceState(filter, onEvent);
        GCHandle stateHandle = GCHandle.Alloc(state);
        IntPtr propsMem = IntPtr.Zero;
        IntPtr sessionNamePtr = IntPtr.Zero;
        ulong sessionHandle = 0;
        ulong traceHandle = InvalidProcessTraceHandle;
        int traceClosed = 0;
        bool sessionStarted = false;

        void CloseTraceOnce(ulong handle)
        {
            if (handle != InvalidProcessTraceHandle && Interlocked.Exchange(ref traceClosed, 1) == 0)
            {
                try { _ = CloseTrace(handle); } catch { }
            }
        }

        try
        {
            // Clean up any stale orphaned session from a prior crash/kill before starting fresh.
            StopSessionBestEffort(SessionName);

            propsMem = AllocateTraceProperties(SessionName, out _);
            uint startRv = StartTraceW(out sessionHandle, SessionName, propsMem);
            if (startRv == ErrorAlreadyExists)
            {
                StopSessionBestEffort(SessionName);
                Marshal.FreeHGlobal(propsMem);
                propsMem = AllocateTraceProperties(SessionName, out _);
                startRv = StartTraceW(out sessionHandle, SessionName, propsMem);
            }
            if (startRv == ErrorAccessDenied)
            {
                throw new EtwPrivilegeException(
                    "Access denied starting Windows ETW session 'certapi-mtls-trace' (Win32 error 5). " +
                    "Run from an elevated prompt or add your user account to the 'Performance Log Users' group, " +
                    "or use '--replay-events <file.jsonl>' for offline replay.");
            }
            if (startRv != ErrorSuccess)
                throw new InvalidOperationException($"StartTraceW failed for '{SessionName}' (Win32 error {startRv}).");
            sessionStarted = true;

            EnableProvider(sessionHandle, SchannelProviderGuid);
            EnableProvider(sessionHandle, SchannelEventsProviderGuid);
            EnableProvider(sessionHandle, DotNetSecurityProviderGuid);
            if (filter.IncludeCapi2)
                EnableProvider(sessionHandle, Capi2ProviderGuid);

            sessionNamePtr = Marshal.StringToHGlobalUni(SessionName);
            var logfile = new EventTraceLogfileW
            {
                LoggerName = sessionNamePtr,
                ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord,
                EventRecordCallback = GetEventRecordCallbackPtr(),
                Context = GCHandle.ToIntPtr(stateHandle)
            };

            traceHandle = OpenTraceW(ref logfile);
            if (traceHandle == InvalidProcessTraceHandle)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == ErrorAccessDenied)
                    throw new EtwPrivilegeException(
                        "Access denied opening Windows ETW trace consumer (Win32 error 5). " +
                        "Run from an elevated prompt or add your user account to the 'Performance Log Users' group.");
                throw new InvalidOperationException($"OpenTraceW failed for '{SessionName}' (Win32 error {err}).");
            }

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (duration is { Ticks: > 0 } dur)
                linkedCts.CancelAfter(dur);

            ulong handleCopy = traceHandle;
            using var cancelReg = linkedCts.Token.Register(() => CloseTraceOnce(handleCopy));

            var processTask = Task.Factory.StartNew(() =>
            {
                InvokeProcessTrace(handleCopy);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            await processTask.ConfigureAwait(false);
            sw.Stop();
            return state.ToSummary(sw.Elapsed.TotalMilliseconds);
        }
        finally
        {
            CloseTraceOnce(traceHandle);
            if (sessionStarted)
                StopSessionBestEffort(SessionName);
            if (sessionNamePtr != IntPtr.Zero)
                Marshal.FreeHGlobal(sessionNamePtr);
            if (propsMem != IntPtr.Zero)
                Marshal.FreeHGlobal(propsMem);
            if (stateHandle.IsAllocated)
                stateHandle.Free();
        }
    }

    private static void EnableProvider(ulong sessionHandle, Guid providerGuid)
    {
        uint rv = EnableTraceEx2(
            sessionHandle,
            ref providerGuid,
            EventControlCodeEnableProvider,
            TraceLevelVerbose,
            matchAnyKeyword: ulong.MaxValue,
            matchAllKeyword: 0,
            timeout: 0,
            enableParameters: IntPtr.Zero);
        if (rv == ErrorAccessDenied)
        {
            throw new EtwPrivilegeException(
                $"Access denied enabling ETW provider {providerGuid:D} (Win32 error 5). " +
                "Run from an elevated prompt or add your user account to the 'Performance Log Users' group.");
        }
        if (rv != ErrorSuccess && rv != ErrorWmiInstanceNotFound)
            throw new InvalidOperationException($"EnableTraceEx2 failed for provider {providerGuid:D} (Win32 error {rv}).");
    }

    private static void StopSessionBestEffort(string name)
    {
        IntPtr mem = IntPtr.Zero;
        try
        {
            mem = AllocateTraceProperties(name, out _);
            _ = ControlTraceW(0, name, mem, EventTraceControlStop);
        }
        catch { }
        finally
        {
            if (mem != IntPtr.Zero) Marshal.FreeHGlobal(mem);
        }
    }

    private static unsafe IntPtr GetEventRecordCallbackPtr() =>
        (IntPtr)(delegate* unmanaged[Stdcall]<EventRecord*, void>)&OnEventRecord;

    private static unsafe void InvokeProcessTrace(ulong traceHandle)
    {
        ulong h = traceHandle;
        _ = ProcessTrace(&h, 1, IntPtr.Zero, IntPtr.Zero);
    }

    private static unsafe IntPtr AllocateTraceProperties(string sessionName, out int totalSize)
    {
        int structSize = Marshal.SizeOf<EventTraceProperties>();
        int nameBytes = (sessionName.Length + 1) * 2;
        totalSize = structSize + nameBytes + 512;
        IntPtr mem = Marshal.AllocHGlobal(totalSize);
        new Span<byte>((void*)mem, totalSize).Clear();

        var props = (EventTraceProperties*)mem;
        props->Wnode.BufferSize = (uint)totalSize;
        props->Wnode.Guid = Guid.NewGuid();
        props->Wnode.Flags = WnodeFlagTracedGuid;
        props->Wnode.ClientContext = 1; // QPC clock
        props->LogFileMode = EventTraceRealTimeMode;
        props->BufferSize = 64; // 64 KiB buffers
        props->MinimumBuffers = 4;
        props->MaximumBuffers = 16;
        props->FlushTimer = 1; // 1 s real-time flush
        props->LoggerNameOffset = (uint)structSize;

        byte* nameDst = (byte*)mem + structSize;
        Encoding.Unicode.GetBytes(sessionName + "\0").CopyTo(new Span<byte>(nameDst, nameBytes));
        return mem;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnEventRecord(EventRecord* record)
    {
        // Never allow a managed exception to cross an unmanaged ETW callback boundary.
        try
        {
            if (record is null || record->UserContext == IntPtr.Zero) return;
            var handle = GCHandle.FromIntPtr(record->UserContext);
            if (handle.Target is not LiveTraceState state) return;

            var ev = DecodeEventRecord(record, state);
            if (ev is not null)
                state.Record(ev);
        }
        catch { }
    }

    private static unsafe TlsTraceEvent? DecodeEventRecord(EventRecord* record, LiveTraceState state)
    {
        Guid providerId = record->EventHeader.ProviderId;
        string providerName = providerId == SchannelProviderGuid ? "Schannel"
            : providerId == SchannelEventsProviderGuid ? "Schannel-Events"
            : providerId == DotNetSecurityProviderGuid ? "System.Net.Security"
            : providerId == Capi2ProviderGuid ? "CAPI2"
            : providerId.ToString("D");

        int eventId = record->EventHeader.EventDescriptor.Id;
        int headerPid = (int)record->EventHeader.ProcessId;
        string level = record->EventHeader.EventDescriptor.Level switch
        {
            1 => "Critical",
            2 => "Error",
            3 => "Warning",
            4 => "Informational",
            5 => "Verbose",
            _ => "LogAlways"
        };
        DateTime tsUtc;
        try { tsUtc = DateTime.FromFileTimeUtc(record->EventHeader.TimeStamp); }
        catch { tsUtc = DateTime.UtcNow; }

        (string eventName, bool isKnownName) = DescribeKnownEventName(providerName, eventId);
        var props = ExtractTdhProperties(record, ref eventName, isKnownName);

        // SChannel emits from lsass.exe with the real client PID/image in CallerProcessId / CallerProcessImageName.
        var (effectivePid, procName) = ResolveEffectiveProcess(headerPid, props, state.ResolveProcessName);

        string? targetHost = FirstProp(props, "TargetName", "ServerName", "TargetHost", "HostName", "Host");
        string? tlsVersion = FirstProp(props, "ProtocolVersion", "Protocol", "TlsVersion", "SslProtocol");
        string? cipher = FirstProp(props, "CipherSuite", "Cipher", "NegotiatedCipherSuite");
        string? errCode = FirstProp(props, "ErrorState", "ErrorCode", "AlertDesc", "Status", "ErrorMessage", "ExceptionMessage");
        string? msg = FirstProp(props, "Message", "ErrorMessage", "ExceptionMessage", "Reason");

        if (string.IsNullOrEmpty(msg))
        {
            msg = props.Count > 0
                ? string.Join(", ", props.Take(5).Select(kv => $"{kv.Key}={kv.Value}"))
                : $"eventId={eventId} userData={record->UserDataLength}B";
        }

        return new TlsTraceEvent(
            tsUtc,
            providerName,
            eventId,
            eventName,
            effectivePid,
            procName,
            level,
            targetHost,
            tlsVersion,
            cipher,
            errCode,
            msg,
            props.Count > 0 ? props : null);
    }

    private static (string Name, bool Known) DescribeKnownEventName(string provider, int eventId)
    {
        if (provider == "Schannel")
        {
            return eventId switch
            {
                36864 or 36880 => ("HandshakeComplete", true),
                36870 or 36871 => ("CredentialError", true),
                36874 => ("CipherMismatch", true),
                36887 => ("FatalAlertReceived", true),
                36888 => ("FatalAlertGenerated", true),
                _ => ($"SchannelEvent_{eventId}", false)
            };
        }
        if (provider == "System.Net.Security")
        {
            return eventId switch
            {
                1 => ("HandshakeStart", true),
                2 => ("HandshakeStop", true),
                3 => ("HandshakeFailed", true),
                _ => ($"NetSecurityEvent_{eventId}", false)
            };
        }
        return ($"{provider}_{eventId}", false);
    }

    private static string? FirstProp(Dictionary<string, string> props, params string[] keys)
    {
        foreach (string k in keys)
            if (props.TryGetValue(k, out string? v) && !string.IsNullOrWhiteSpace(v))
                return v;
        return null;
    }

    private static unsafe Dictionary<string, string> ExtractTdhProperties(EventRecord* record, ref string eventName, bool keepKnownName)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        uint bufSize = 0;
        uint rv = TdhGetEventInformation(record, 0, IntPtr.Zero, IntPtr.Zero, ref bufSize);
        if (rv != ErrorInsufficientBuffer || bufSize < (uint)Marshal.SizeOf<TraceEventInfo>() || bufSize > 256 * 1024)
            return dict;

        IntPtr infoMem = Marshal.AllocHGlobal((int)bufSize);
        try
        {
            rv = TdhGetEventInformation(record, 0, IntPtr.Zero, infoMem, ref bufSize);
            if (rv != ErrorSuccess || bufSize < (uint)Marshal.SizeOf<TraceEventInfo>())
                return dict;

            var info = (TraceEventInfo*)infoMem;
            if (!keepKnownName)
            {
                // Prefer EventNameOffset (ActivityIDNameOffset slot for XMLFile/Tlg) or TaskNameOffset only when unknown.
                string? tdhName = null;
                if (info->TaskNameOffset > 0 && info->TaskNameOffset < bufSize)
                    tdhName = Marshal.PtrToStringUni(infoMem + (int)info->TaskNameOffset)?.Trim();
                if (!string.IsNullOrEmpty(tdhName) && !tdhName.Equals("None", StringComparison.OrdinalIgnoreCase))
                    eventName = tdhName;
            }

            if (record->UserData == IntPtr.Zero || record->UserDataLength == 0)
                return dict;

            int headerSize = Marshal.SizeOf<TraceEventInfo>();
            int propEntrySize = Marshal.SizeOf<EventPropertyInfo>();
            long maxEntries = Math.Max(0, ((long)bufSize - headerSize) / propEntrySize);
            uint propCount = (uint)Math.Min(Math.Min(info->TopLevelPropertyCount, 32u), (uint)maxEntries);
            byte* userDataPtr = (byte*)record->UserData;
            int remaining = record->UserDataLength;
            uint pointerSize = (record->EventHeader.Flags & 0x0020) != 0 ? 4u : 8u;
            var propArray = (EventPropertyInfo*)((byte*)infoMem + headerSize);

            char* fmtBuf = stackalloc char[512];
            for (uint i = 0; i < propCount && remaining > 0; i++)
            {
                EventPropertyInfo prop = propArray[i];
                // Stop flat walk on nested structs (0x01) or variable-length/array parameter references (0x02/0x04).
                if ((prop.Flags & 0x07) != 0 || prop.Count > 1) break;
                string? propName = prop.NameOffset > 0 && prop.NameOffset < bufSize
                    ? Marshal.PtrToStringUni(infoMem + (int)prop.NameOffset)
                    : null;
                if (string.IsNullOrEmpty(propName)) break;

                ushort propLen = prop.Length;
                fmtBuf[0] = '\0';
                // TdhFormatProperty BufferSize is in BYTES (not characters).
                uint fmtBytes = 512 * sizeof(char);
                ushort consumed = 0;
                uint fmtRv = TdhFormatProperty(
                    infoMem,
                    IntPtr.Zero,
                    pointerSize,
                    prop.InType,
                    prop.OutType,
                    propLen,
                    (ushort)remaining,
                    (IntPtr)userDataPtr,
                    ref fmtBytes,
                    (IntPtr)fmtBuf,
                    out consumed);

                string? val = null;
                if (fmtRv == ErrorSuccess && consumed > 0 && consumed <= remaining)
                {
                    int maxChars = (int)Math.Min(fmtBytes / sizeof(char), 512u);
                    val = ReadNullTerminated(fmtBuf, maxChars);
                }
                else if (fmtRv == ErrorInsufficientBuffer && fmtBytes > 0 && fmtBytes <= 32 * 1024)
                {
                    // Retry once with a heap buffer for long properties (e.g. ExceptionMessage > 511 chars).
                    IntPtr heapBuf = Marshal.AllocHGlobal((int)fmtBytes);
                    try
                    {
                        uint retryBytes = fmtBytes;
                        fmtRv = TdhFormatProperty(
                            infoMem, IntPtr.Zero, pointerSize, prop.InType, prop.OutType, propLen,
                            (ushort)remaining, (IntPtr)userDataPtr, ref retryBytes, heapBuf, out consumed);
                        if (fmtRv != ErrorSuccess || consumed == 0 || consumed > remaining) break;
                        int maxChars = (int)(retryBytes / sizeof(char));
                        val = ReadNullTerminated((char*)heapBuf, maxChars);
                    }
                    finally { Marshal.FreeHGlobal(heapBuf); }
                }
                else
                {
                    break;
                }

                if (!string.IsNullOrEmpty(val))
                {
                    dict[propName] = SecretHeaders.IsSecret(propName) || MarkdownSecrets.IsSecretField(propName)
                        ? "[REDACTED]"
                        : MarkdownSecrets.RedactUrl(val, includeSecrets: false);
                }

                userDataPtr += consumed;
                remaining -= consumed;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(infoMem);
        }
        return dict;
    }

    private static unsafe string ReadNullTerminated(char* ptr, int maxChars)
    {
        int len = 0;
        while (len < maxChars && ptr[len] != '\0') len++;
        return new string(ptr, 0, len).TrimEnd(' ');
    }

    private sealed class LiveTraceState
    {
        private readonly EtwTraceFilter _filter;
        private readonly Action<TlsTraceEvent>? _onEvent;
        private readonly ConcurrentDictionary<int, string> _procNames = new();
        private readonly ConcurrentQueue<TlsTraceEvent> _events = new();
        private long _total;
        private long _matched;
        private long _errors;

        public LiveTraceState(EtwTraceFilter filter, Action<TlsTraceEvent>? onEvent)
        {
            _filter = filter;
            _onEvent = onEvent;
        }

        public string? ResolveProcessName(int pid)
        {
            if (pid <= 0) return null;
            if (_procNames.Count > 2048) _procNames.Clear();
            return _procNames.GetOrAdd(pid, static p =>
            {
                try
                {
                    using var proc = Process.GetProcessById(p);
                    return proc.ProcessName;
                }
                catch { return ""; }
            }) is { Length: > 0 } name ? name : null;
        }

        public void Record(TlsTraceEvent ev)
        {
            Interlocked.Increment(ref _total);
            if (!Matches(ev, _filter)) return;
            Interlocked.Increment(ref _matched);
            if (IsErrorEvent(ev)) Interlocked.Increment(ref _errors);
            if (_events.Count < MaxStoredEvents) _events.Enqueue(ev);
            try { _onEvent?.Invoke(ev); } catch { }
        }

        public EtwTraceSummary ToSummary(double elapsedMs) =>
            new(Interlocked.Read(ref _total),
                Interlocked.Read(ref _matched),
                Interlocked.Read(ref _errors),
                Math.Round(elapsedMs, 2),
                _events.ToArray());
    }

    // ---- Native ETW / TDH P/Invokes and Struct Layouts (Windows x64/x86) ----

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint StartTraceW(out ulong sessionHandle, string sessionName, IntPtr properties);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint ControlTraceW(ulong sessionHandle, string sessionName, IntPtr properties, uint controlCode);

    [DllImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint EnableTraceEx2(
        ulong traceHandle,
        ref Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        IntPtr enableParameters);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern ulong OpenTraceW(ref EventTraceLogfileW logfile);

    [DllImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern unsafe uint ProcessTrace(ulong* handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

    [DllImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint CloseTrace(ulong traceHandle);

    [DllImport("tdh.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern unsafe uint TdhGetEventInformation(
        EventRecord* pEvent,
        uint tdhContextCount,
        IntPtr pTdhContext,
        IntPtr pBuffer,
        ref uint pBufferSize);

    [DllImport("tdh.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint TdhFormatProperty(
        IntPtr eventInfo,
        IntPtr mapInfo,
        uint pointerSize,
        ushort propertyInType,
        ushort propertyOutType,
        ushort propertyLength,
        ushort userDataLength,
        IntPtr userData,
        ref uint bufferSize,
        IntPtr buffer,
        out ushort userDataConsumed);

    [StructLayout(LayoutKind.Sequential)]
    internal struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SystemTime
    {
        public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TimeZoneInformation
    {
        public int Bias;
        public fixed ushort StandardName[32];
        public SystemTime StandardDate;
        public int StandardBias;
        public fixed ushort DaylightName[32];
        public SystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceHeader
    {
        public ushort Size;
        public byte HeaderType;
        public byte MarkerFlags;
        public byte Type;
        public byte Level;
        public ushort Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public uint KernelTime;
        public uint UserTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTrace
    {
        public EventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public IntPtr MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public uint StartBuffers;
        public uint PointerSize;
        public uint EventsLost;
        public uint CpuSpeedInMHz;
        public IntPtr LoggerName;
        public IntPtr LogFileName;
        public TimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceLogfileW
    {
        public IntPtr LogFileName;
        public IntPtr LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EventTrace CurrentEvent;
        public TraceLogfileHeader LogfileHeader;
        public IntPtr BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public IntPtr EventRecordCallback;
        public uint IsKernelTrace;
        public IntPtr Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor EventDescriptor;
        public uint KernelTime;
        public uint UserTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwBufferContext
    {
        public byte ProcessorNumber;
        public byte Alignment;
        public ushort LoggerId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventRecord
    {
        public EventHeader EventHeader;
        public EtwBufferContext BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public IntPtr ExtendedData;
        public IntPtr UserData;
        public IntPtr UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TraceEventInfo
    {
        public Guid ProviderGuid;
        public Guid EventGuid;
        public EventDescriptor EventDescriptor;
        public uint DecodingSource;
        public uint ProviderNameOffset;
        public uint LevelNameOffset;
        public uint ChannelNameOffset;
        public uint KeywordsNameOffset;
        public uint TaskNameOffset;
        public uint OpcodeNameOffset;
        public uint EventMessageOffset;
        public uint ProviderMessageOffset;
        public uint BinaryXMLOffset;
        public uint BinaryXMLSize;
        public uint ActivityIDNameOffset;
        public uint RelatedActivityIDNameOffset;
        public uint PropertyCount;
        public uint TopLevelPropertyCount;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventPropertyInfo
    {
        public uint Flags;
        public uint NameOffset;
        public ushort InType;
        public ushort OutType;
        public uint MapNameOffset;
        public ushort Count;
        public ushort Length;
        public uint Tags;
    }
}
