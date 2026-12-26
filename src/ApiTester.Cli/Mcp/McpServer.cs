using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using ApiTester.Core;

namespace ApiTester.Cli.Mcp;

/// <summary>The JSON text a tool returns and whether it represents an error.</summary>
public sealed record ToolResult(string Json, bool IsError)
{
    /// <summary>The redaction was done where the meaning of each field is known, and is not done again.</summary>
    internal bool IsRedacted { get; init; }
}

/// <summary>The behavioral hints the 2025-03-26 protocol revision added to a tool listing. Every
/// hint is optional and advisory — a host uses them for permission decisions, so a tool that
/// reaches the network must never claim <c>ReadOnlyHint</c>, however read-only its intent.</summary>
public sealed record ToolAnnotations(
    bool? ReadOnlyHint = null, bool? DestructiveHint = null,
    bool? IdempotentHint = null, bool? OpenWorldHint = null);

/// <summary>One MCP tool: its name, description, JSON-Schema for arguments, and handler.
/// The handler receives the call's <c>arguments</c> object (JsonElement; Undefined when absent).
/// Arguments are checked against <see cref="InputSchema"/> before the handler runs.</summary>
public sealed record ToolDef(string Name, string Description, JsonNode InputSchema, Func<JsonElement, ToolResult> Handler)
{
    /// <summary>Behavioral hints for the host's permission model; omitted from the listing when null.</summary>
    public ToolAnnotations? Annotations { get; init; }
    /// <summary>JSON-Schema for the tool's result, when its shape is stable enough to promise.</summary>
    public JsonNode? OutputSchema { get; init; }
    /// <summary>Answers a call whose arguments do not fit <paramref name="InputSchema"/>, given what is
    /// wrong with them; null for the plain error.</summary>
    public Func<JsonElement, string, ToolResult>? InvalidArguments { get; init; }
}

/// <summary>One MCP resource: an addressable, read-only piece of the session's workspace.
/// <paramref name="Read"/> runs on every resources/read, so the text reflects what the session
/// state says at that moment (captures included), not a snapshot from listing time.</summary>
public sealed record ResourceDef(string Uri, string Name, string Description, string MimeType, Func<string> Read);

/// <summary>A parameterized MCP resource URI template (e.g. <c>certapi://wiki/{slug}</c>).</summary>
public sealed record ResourceTemplateDef(
    string UriTemplate,
    string Name,
    string Description,
    string MimeType,
    Func<string, (bool Matched, string? Content)> Resolve);

/// <summary>One named argument of an MCP prompt template.</summary>
public sealed record PromptArg(string Name, string Description, bool Required = false);

/// <summary>One message emitted by <c>prompts/get</c>.</summary>
public sealed record PromptMessage(string Role, string Text);

/// <summary>One built-in MCP prompt runbook advertised via <c>prompts/list</c> and <c>prompts/get</c>.</summary>
public sealed record PromptDef(
    string Name,
    string Description,
    IReadOnlyList<PromptArg> Arguments,
    Func<IReadOnlyDictionary<string, string>, IReadOnlyList<PromptMessage>> Render);

/// <summary>Supplies autocomplete suggestions for <c>completion/complete</c>.</summary>
public delegate IReadOnlyList<string> McpCompletionProvider(
    string refType, string refTarget, string argumentName, string currentValue);

/// <summary>A progress update waiting to be sent.</summary>
internal sealed class ProgressNote(double progress, double? total, string? message)
{
    public double Progress => progress;
    public double? Total => total;
    public string? Message => message;
}

/// <summary>The server-to-client log channel. Tools push lines here as they work. While the server
/// is handling a request, lines go to that request's own sink and are sent, filtered, just before
/// its response — so one request never receives another's notes, and a request on the 2026-07-28
/// revision receives none unless it asked. Every line is also written to stderr, the channel the
/// current revision recommends. Outside a request (unit tests, older callers) lines queue for
/// <see cref="Drain"/>, filtered by the connection-wide minimum.</summary>
public sealed class McpNotifier
{
    internal static readonly string[] Ladder =
        { "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency" };

    private readonly Queue<(string Level, string Message)> _pending = new();
    private readonly AsyncLocal<Action<string, string>?> _sink = new();
    private readonly AsyncLocal<Action<ProgressNote>?> _progress = new();
    private int _minimum = Array.IndexOf(Ladder, "info");

    /// <summary>Where every line is also written; null writes nowhere.</summary>
    public TextWriter? Log { get; set; }

    /// <summary>The minimum level a request on a handshake-era revision receives.</summary>
    internal int Minimum => _minimum;

    /// <summary>The position of <paramref name="level"/> on the ladder, or -1 when the protocol does
    /// not name it.</summary>
    internal static int LevelIndex(string? level) =>
        level is null ? -1 : Array.IndexOf(Ladder, level.ToLowerInvariant());

    /// <summary>True when <paramref name="level"/> is a level the protocol names.</summary>
    public bool TrySetMinimum(string level)
    {
        int index = LevelIndex(level);
        if (index < 0) return false;
        _minimum = index;
        return true;
    }

    public void Info(string message) => Push("info", message);
    public void Debug(string message) => Push("debug", message);
    public void Warning(string message) => Push("warning", message);

    /// <summary>Emits a <c>notifications/progress</c> update when the active request supplied
    /// <c>_meta.progressToken</c>. A no-op when no progress token was requested.</summary>
    public void Progress(double progress, double? total = null, string? message = null)
    {
        if (Log is { } log && !string.IsNullOrWhiteSpace(message))
            lock (log) { log.WriteLine($"mcp [progress] {progress}{(total is { } t ? $"/{t}" : "")}: {message}"); log.Flush(); }
        _progress.Value?.Invoke(new(progress, total, message));
    }

    private void Push(string level, string message)
    {
        if (Log is { } log)
            lock (log) { log.WriteLine($"mcp [{level}] {message}"); log.Flush(); }
        if (_sink.Value is { } sink) { sink(level, message); return; }
        if (LevelIndex(level) >= _minimum) _pending.Enqueue((level, message));
    }

    /// <summary>Routes lines pushed on this async flow into <paramref name="sink"/> until disposed.</summary>
    internal IDisposable Capture(Action<string, string> sink)
    {
        var previous = _sink.Value;
        _sink.Value = sink;
        return new Restore(() => _sink.Value = previous);
    }

    /// <summary>Routes progress on this async flow into <paramref name="sink"/> until disposed; null drops it.</summary>
    internal IDisposable CaptureProgress(Action<ProgressNote>? sink)
    {
        var previous = _progress.Value;
        _progress.Value = sink;
        return new Restore(() => _progress.Value = previous);
    }

    internal static string FormatProgress(JsonNode token, double progress, double? total, string? message)
    {
        var p = new JsonObject
        {
            ["progressToken"] = token.DeepClone(),
            ["progress"] = progress
        };
        if (total is { } t) p["total"] = t;
        if (!string.IsNullOrEmpty(message)) p["message"] = message;
        return new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["method"] = "notifications/progress",
            ["params"] = p
        }.ToJsonString();
    }

    private sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    internal static string Format(string level, string message) => new JsonObject
    {
        ["jsonrpc"] = "2.0",
        ["method"] = "notifications/message",
        ["params"] = new JsonObject { ["level"] = level, ["logger"] = "certapi", ["data"] = message }
    }.ToJsonString();

    /// <summary>Everything pushed outside a request since the last drain, as ready-to-write
    /// notification lines.</summary>
    public IReadOnlyList<string> Drain()
    {
        if (_pending.Count == 0) return Array.Empty<string>();
        var lines = new List<string>(_pending.Count);
        while (_pending.Count > 0)
        {
            var (level, message) = _pending.Dequeue();
            lines.Add(Format(level, message));
        }
        return lines;
    }
}

/// <summary>A Model Context Protocol server over stdio: JSON-RPC 2.0, one compact JSON object per
/// line. Dual-era: a client that opens with <c>initialize</c> is served by the handshake-era rules
/// (2024-11-05 through 2025-11-25), and a request that carries its protocol version in
/// <c>_meta</c> is served statelessly by the 2026-07-28 rules — <c>server/discover</c>,
/// <c>resultType</c>, caching hints and the newer error codes. Both may arrive on one process.
/// <para>A reader thread keeps reading while a tool runs, so <c>notifications/cancelled</c>, a
/// listing or the end of input are acted on at once. Tool calls and resource reads run one at a
/// time, in arrival order, because they share the session's captured state.</para></summary>
public sealed class McpServer
{
    /// <summary>The handshake-era revisions, newest first. Initialize echoes the client's version
    /// only when it is one of these; anything else is answered with the newest, per the
    /// specification's negotiation rule.</summary>
    internal static readonly string[] SupportedProtocolVersions = { "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05" };

    /// <summary>The revisions served per request from <c>_meta</c>, newest first.</summary>
    internal static readonly string[] ModernProtocolVersions = { "2026-07-28" };

    internal const string MetaVersion = "io.modelcontextprotocol/protocolVersion";
    internal const string MetaCapabilities = "io.modelcontextprotocol/clientCapabilities";
    internal const string MetaLogLevel = "io.modelcontextprotocol/logLevel";
    internal const string MetaServerInfo = "io.modelcontextprotocol/serverInfo";

    private const int InvalidRequest = -32600, MethodNotFound = -32601, InvalidParams = -32602,
                      InternalError = -32603, ParseError = -32700, UnsupportedVersion = -32022,
                      RequestCancelled = -32800,
                      LegacyResourceNotFound = -32002;

    private static readonly AsyncLocal<CancellationToken?> CallToken = new();

    /// <summary>The cancellation token of the request now being served on this async flow: it fires
    /// on <c>notifications/cancelled</c> for that request, on the end of input, and on Ctrl+C. Null
    /// outside <see cref="Run"/>.</summary>
    public static CancellationToken? CurrentCallCancellation => CallToken.Value;

    private readonly Dictionary<string, ToolDef> _tools;
    private readonly IReadOnlyList<ToolDef> _order;
    private readonly Dictionary<string, ResourceDef> _resources;
    private readonly IReadOnlyList<ResourceDef> _resourceOrder;
    private readonly IReadOnlyList<ResourceTemplateDef> _templateOrder;
    private readonly Dictionary<string, PromptDef> _prompts;
    private readonly IReadOnlyList<PromptDef> _promptOrder;
    private readonly McpCompletionProvider? _completionProvider;
    private readonly McpNotifier? _notifier;
    private readonly string _version;
    private readonly Func<string, string>? _outputTransform;

    /// <summary>How long a shut-down server waits for the call in flight to stop after it was
    /// cancelled, before giving up on it.</summary>
    internal TimeSpan ShutdownGrace { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>How long queued work may run on after the end of input before it is cancelled.</summary>
    internal TimeSpan DrainGrace { get; init; } = TimeSpan.FromSeconds(2);

    public McpServer(IReadOnlyList<ToolDef> tools, string version,
                     IReadOnlyList<ResourceDef>? resources = null, McpNotifier? notifier = null,
                     Func<string, string>? outputTransform = null,
                     IReadOnlyList<ResourceTemplateDef>? resourceTemplates = null,
                     IReadOnlyList<PromptDef>? prompts = null,
                     McpCompletionProvider? completionProvider = null)
    {
        _order = tools;
        _tools = tools.ToDictionary(t => t.Name, StringComparer.Ordinal);
        _resourceOrder = resources ?? Array.Empty<ResourceDef>();
        _resources = _resourceOrder.ToDictionary(r => r.Uri, StringComparer.Ordinal);
        _templateOrder = resourceTemplates ?? Array.Empty<ResourceTemplateDef>();
        _promptOrder = prompts ?? Array.Empty<PromptDef>();
        _prompts = _promptOrder.ToDictionary(p => p.Name, StringComparer.Ordinal);
        _completionProvider = completionProvider;
        _notifier = notifier;
        _version = version;
        _outputTransform = outputTransform;
    }

    // ------------------------------------------------------------------ the loop

    public void Run(TextReader input, TextWriter output, TextWriter log, CancellationToken ct)
    {
        output.NewLine = "\n";
        var writeLock = new object();
        void Write(IEnumerable<string> lines)
        {
            lock (writeLock)
            {
                foreach (var l in lines) output.WriteLine(l);
                output.Flush();
            }
        }

        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var inFlight = new Dictionary<string, CancellationTokenSource>(StringComparer.Ordinal);
        var queue = Channel.CreateUnbounded<QueuedCall>(
            new UnboundedChannelOptions { SingleReader = true });

        // One worker: calls share the session's state, so they run in arrival order.
        var worker = Task.Run(async () =>
        {
            await foreach (var call in queue.Reader.ReadAllAsync())
            {
                var (root, key, cts) = (call.Root, call.Key, call.Cts);
                try
                {
                    if (cts.IsCancellationRequested) continue;   // cancelled before it started
                    var lines = Serve(root, cts.Token, line => Write([line]));
                    if (!cts.IsCancellationRequested) Write(lines);
                }
                catch (Exception ex)
                {
                    WriteLog(log, "mcp: " + ex.Message);
                    if (!cts.IsCancellationRequested) Write(new[] { Error(null, InternalError, "Internal error") });
                }
                finally
                {
                    if (key is not null) lock (inFlight) inFlight.Remove(key);
                    cts.Dispose();
                }
            }
        });

        bool first = true;
        try
        {
            string? line;
            while (!shutdown.IsCancellationRequested && (line = input.ReadLine()) is not null)
            {
                if (first) { line = line.TrimStart('﻿'); first = false; }
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    if (line.Contains(InputText.BadByte)) { Write(new[] { Error(null, ParseError, "Parse error: the message is not UTF-8") }); continue; }
                    JsonElement root;
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        root = doc.RootElement.Clone();
                    }
                    catch (JsonException) { Write(new[] { Error(null, ParseError, "Parse error") }); continue; }

                    if (root.ValueKind == JsonValueKind.Object && IsCancellation(root, out var cancelled))
                    {
                        lock (inFlight)
                            if (inFlight.TryGetValue(cancelled!, out var target)) target.Cancel();
                        continue;
                    }

                    if (NeedsWorker(root))
                    {
                        var cts = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
                        string? key = root.ValueKind == JsonValueKind.Object ? KeyOf(root) : null;
                        if (key is not null) lock (inFlight) inFlight[key] = cts;
                        queue.Writer.TryWrite(new QueuedCall(root, key, cts));
                    }
                    else
                    {
                        Write(Serve(root, shutdown.Token));
                    }
                }
                catch (Exception ex)
                {
                    // One bad message must never end the session.
                    WriteLog(log, "mcp: " + ex.Message);
                    Write(new[] { Error(null, InternalError, "Internal error") });
                }
            }
        }
        finally
        {
            // End of input: what is already queued gets a short grace to finish (a client that pipes
            // a request and closes stdin still gets its answer), then everything still running is
            // cancelled and answers nothing. Ctrl+C cancels at once.
            queue.Writer.TryComplete();
            bool finished = false;
            try { finished = worker.Wait(ct.IsCancellationRequested ? TimeSpan.Zero : DrainGrace); }
            catch (AggregateException) { finished = true; }
            if (!finished)
            {
                shutdown.Cancel();
                try { worker.Wait(ShutdownGrace); } catch (AggregateException) { }
            }
        }
    }

    private static void WriteLog(TextWriter log, string message)
    {
        try { lock (log) { log.WriteLine(message); log.Flush(); } } catch (ObjectDisposedException) { }
    }

    /// <summary>True for a <c>notifications/cancelled</c> object; <paramref name="requestKey"/> is the
    /// id it names, in the form <see cref="KeyOf"/> gives.</summary>
    internal static bool IsCancellation(JsonElement root, out string? requestKey)
    {
        requestKey = null;
        if (root.TryGetProperty("id", out _)) return false;
        if (!root.TryGetProperty("method", out var m) || m.ValueKind != JsonValueKind.String) return false;
        try { if (m.GetString() != "notifications/cancelled") return false; }
        catch (InvalidOperationException) { return false; }
        if (root.TryGetProperty("params", out var p) && p.ValueKind == JsonValueKind.Object &&
            p.TryGetProperty("requestId", out var rid) && rid.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            requestKey = rid.GetRawText();
        return true;   // a malformed cancellation is ignored, as the specification says
    }

    internal static string? KeyOf(JsonElement root) =>
        root.TryGetProperty("id", out var id) && id.ValueKind is JsonValueKind.String or JsonValueKind.Number
            ? id.GetRawText() : null;

    /// <summary>True for messages that run a tool or read workspace state: they go to the worker.</summary>
    internal static bool NeedsWorker(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array) return true;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("id", out _)) return false;
        if (!root.TryGetProperty("method", out var m) || m.ValueKind != JsonValueKind.String) return false;
        try { return m.GetString() is "tools/call" or "resources/read" or "prompts/get"; }
        catch (InvalidOperationException) { return false; }
    }

    /// <summary>The lines to write for one message: its response, after its notifications unless
    /// <paramref name="notify"/> has taken those the moment they came.</summary>
    private List<string> Serve(JsonElement root, CancellationToken ct, Action<string>? notify = null)
    {
        var lines = new List<string>();
        if (root.ValueKind == JsonValueKind.Array)
        {
            if (root.GetArrayLength() == 0) { lines.Add(Error(null, InvalidRequest, "Invalid request: empty batch")); return lines; }
            var responses = new JsonArray();
            foreach (var element in root.EnumerateArray())
            {
                if (ct.IsCancellationRequested) break;
                var (notes, response) = HandleWithNotes(element, ct, notify);
                lines.AddRange(notes);
                if (response is not null) responses.Add(JsonNode.Parse(response));
            }
            if (responses.Count > 0) lines.Add(responses.ToJsonString());
            return lines;
        }
        var (n, r) = HandleWithNotes(root, ct, notify);
        lines.AddRange(n);
        if (r is not null) lines.Add(r);
        return lines;
    }

    /// <summary>A message waiting for the worker.</summary>
    private sealed class QueuedCall(JsonElement root, string? key, CancellationTokenSource cts)
    {
        public JsonElement Root => root;
        public string? Key => key;
        public CancellationTokenSource Cts => cts;
    }

    /// <summary>Handles one message. Its notifications go to <paramref name="notify"/> as they come, so
    /// that a host sees how far a long call is and can wait longer for it, or without one into the list.</summary>
    private (List<string> Notes, string? Response) HandleWithNotes(JsonElement root, CancellationToken ct, Action<string>? notify)
    {
        var notes = new List<string>();
        JsonNode? progressToken = ExtractProgressToken(root);
        var request = new RequestInfo();
        bool answered = false;
        void Note(string line)
        {
            lock (notes)
            {
                // Nothing may follow the response, nor come for a request that was cancelled.
                if (answered || ct.IsCancellationRequested) return;
                if (notify is null) notes.Add(line); else notify(line);
            }
        }
        string Safe(string message) => _outputTransform is null ? message : _outputTransform(message);

        var previous = CallToken.Value;
        CallToken.Value = ct;
        try
        {
            using (_notifier?.Capture((level, message) =>
            {
                // Handshake era: the connection-wide minimum. 2026-07-28: only what this request asked for.
                int minimum = request.Modern ? request.LogLevel ?? int.MaxValue : _notifier.Minimum;
                if (McpNotifier.LevelIndex(level) >= minimum) Note(McpNotifier.Format(level, Safe(message)));
            }))
            using (_notifier?.CaptureProgress(progressToken is null ? null : note =>
                Note(McpNotifier.FormatProgress(progressToken, note.Progress, note.Total, note.Message is null ? null : Safe(note.Message)))))
                return (notes, Handle(root, request));
        }
        finally
        {
            lock (notes) answered = true;
            CallToken.Value = previous;
        }
    }

    private static JsonNode? ExtractProgressToken(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (!root.TryGetProperty("params", out var p) || p.ValueKind != JsonValueKind.Object) return null;
        if (!p.TryGetProperty("_meta", out var meta) || meta.ValueKind != JsonValueKind.Object) return null;
        if (!meta.TryGetProperty("progressToken", out var tok)) return null;
        if (tok.ValueKind == JsonValueKind.String && SafeString(tok, out var s)) return JsonValue.Create(s);
        if (tok.ValueKind == JsonValueKind.Number && tok.TryGetInt64(out long n)) return JsonValue.Create(n);
        return null;
    }

    /// <summary>Processes a single JSON-RPC line (or batch) for HTTP transport, separating any
    /// emitted progress/log notifications from the final JSON-RPC response payload.</summary>
    internal (IReadOnlyList<string> Notifications, string? Response) ServeSingleLine(string line, CancellationToken ct) =>
        Parse(line, out string? problem) is { } root
            ? ServeSingle(root, ct)
            : (Array.Empty<string>(), problem);

    /// <summary>The message in <paramref name="line"/>, or null and the reply that says it is not JSON.</summary>
    internal static JsonElement? Parse(string line, out string? problem)
    {
        problem = null;
        try
        {
            using var doc = JsonDocument.Parse(line.TrimStart('\uFEFF'));
            return doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            problem = Error(null, ParseError, "Parse error");
            return null;
        }
    }

    /// <summary>The reply to a request that was cancelled. Over stdio there is none, but an HTTP
    /// request has to be answered. A client that cancelled ignores it.</summary>
    internal static string CancelledReply(JsonElement root, bool started) =>
        Error(root.ValueKind == JsonValueKind.Object && KeyOf(root) is not null ? root.GetProperty("id") : null, RequestCancelled,
            started ? "Request cancelled while it was running; it may have taken effect" : "Request cancelled before it started");

    /// <summary>Processes one parsed message (or batch) for the HTTP transport.</summary>
    internal (IReadOnlyList<string> Notifications, string? Response) ServeSingle(
        JsonElement root, CancellationToken ct, Action<string>? notify = null)
    {
        try
        {
            if (root.ValueKind == JsonValueKind.Array)
            {
                if (root.GetArrayLength() == 0)
                    return (Array.Empty<string>(), Error(null, InvalidRequest, "Invalid request: empty batch"));
                var notes = new List<string>();
                var responses = new JsonArray();
                foreach (var el in root.EnumerateArray())
                {
                    if (ct.IsCancellationRequested) break;
                    var (n, r) = HandleWithNotes(el, ct, notify);
                    notes.AddRange(n);
                    if (r is not null) responses.Add(JsonNode.Parse(r));
                }
                return (notes, responses.Count > 0 ? responses.ToJsonString() : null);
            }
            var (singleNotes, singleResp) = HandleWithNotes(root, ct, notify);
            return (singleNotes, singleResp);
        }
        catch (Exception)
        {
            return (Array.Empty<string>(), Error(null, InternalError, "Internal error"));
        }
    }

    // ------------------------------------------------------------------ one message

    private sealed class RequestInfo
    {
        public bool Modern;
        public int? LogLevel;
    }

    /// <summary>Process one request line; returns the response line, or null for a notification.
    /// Tools run inline here; <see cref="Run"/> is the entry point that also handles cancellation.</summary>
    public string? HandleLine(string line)
    {
        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(line.TrimStart('﻿'));
            root = doc.RootElement.Clone();
        }
        catch (JsonException) { return Error(null, ParseError, "Parse error"); }

        try
        {
            if (root.ValueKind == JsonValueKind.Array)
            {
                var lines = Serve(root, CancellationToken.None);
                return lines.Count == 0 ? null : lines[^1];
            }
            return Handle(root, new RequestInfo());
        }
        catch (Exception) { return Error(null, InternalError, "Internal error"); }
    }

    private string? Handle(JsonElement root, RequestInfo info)
    {
        if (root.ValueKind != JsonValueKind.Object)
            return Error(null, InvalidRequest, "Invalid request: a message must be a JSON object");

        bool isNotification = !root.TryGetProperty("id", out var idEl);
        JsonElement? id = null;
        if (!isNotification)
        {
            if (idEl.ValueKind == JsonValueKind.String || (idEl.ValueKind == JsonValueKind.Number && idEl.TryGetInt64(out _)))
                id = idEl.Clone();
            else
                return Error(null, InvalidRequest, "Invalid request: id must be a string or an integer");
        }

        if (!root.TryGetProperty("jsonrpc", out var rpc) || rpc.ValueKind != JsonValueKind.String || !SafeString(rpc, out var rpcText) || rpcText != "2.0")
            return isNotification ? null : Error(id, InvalidRequest, "Invalid request: jsonrpc must be \"2.0\"");

        if (!root.TryGetProperty("method", out var methodEl) || methodEl.ValueKind != JsonValueKind.String ||
            !SafeString(methodEl, out var method))
            return isNotification ? null : Error(id, InvalidRequest, "Invalid request: method must be a string");

        // A notification never gets a reply, and a call sent as one is not run: JSON-RPC gives it no
        // way to report its result, so running a tool for it would act with nobody to tell.
        if (isNotification) return null;
        if (method.StartsWith("notifications/", StringComparison.Ordinal))
            return Error(id, MethodNotFound, $"Method not found: {method} is a notification and takes no id");

        JsonElement p = default;
        bool hasParams = root.TryGetProperty("params", out p);
        if (hasParams && p.ValueKind is not (JsonValueKind.Object or JsonValueKind.Null))
            return Error(id, InvalidParams, "Invalid params: params must be an object");
        if (hasParams && p.ValueKind == JsonValueKind.Null) hasParams = false;

        // The 2026-07-28 revision: the version, capabilities and log level travel on each request.
        if (hasParams && p.TryGetProperty("_meta", out var meta) && meta.ValueKind == JsonValueKind.Object &&
            meta.TryGetProperty(MetaVersion, out var ver))
        {
            info.Modern = true;
            if (ver.ValueKind != JsonValueKind.String || !SafeString(ver, out var requested))
                return Error(id, InvalidParams, $"Invalid params: {MetaVersion} must be a string");
            if (!ModernProtocolVersions.Contains(requested))
                return Error(id, UnsupportedVersion, "Unsupported protocol version", new JsonObject
                {
                    ["supported"] = new JsonArray(ModernProtocolVersions.Concat(SupportedProtocolVersions).Select(v => (JsonNode)v).ToArray()),
                    ["requested"] = requested
                });
            if (!meta.TryGetProperty(MetaCapabilities, out var caps) || caps.ValueKind != JsonValueKind.Object)
                return Error(id, InvalidParams, $"Invalid params: {MetaCapabilities} is required");
            if (meta.TryGetProperty(MetaLogLevel, out var lvl))
            {
                if (lvl.ValueKind != JsonValueKind.String || !SafeString(lvl, out var level) || McpNotifier.LevelIndex(level) < 0)
                    return Error(id, InvalidParams, $"Invalid params: {MetaLogLevel} is not a log level");
                info.LogLevel = McpNotifier.LevelIndex(level);
            }
        }

        bool modern = info.Modern;
        switch (method)
        {
            case "server/discover":
                if (!modern) return Error(id, InvalidParams, $"Invalid params: server/discover needs {MetaVersion} in _meta");
                return Result(id, Modern(DiscoverResult(), ttlMs: 300_000));
            case "initialize":
                if (modern) return Error(id, MethodNotFound, "Method not found: initialize is not part of revision " + ModernProtocolVersions[0]);
                return Result(id, InitializeResult(hasParams ? p : default));
            case "ping":
                if (modern) return Error(id, MethodNotFound, "Method not found: ping was removed in revision " + ModernProtocolVersions[0]);
                return Result(id, new JsonObject());
            case "logging/setLevel":
                if (modern) return Error(id, MethodNotFound, $"Method not found: use {MetaLogLevel} in _meta");
                return LoggingSetLevelResponse(id, hasParams ? p : default);
            case "tools/list":
                return Result(id, modern ? Modern(ToolsListResult(), ttlMs: 300_000) : ToolsListResult());
            case "tools/call":
                return ToolsCallResponse(id, hasParams ? p : default, modern);
            case "resources/list":
                return Result(id, modern ? Modern(ResourcesListResult(), ttlMs: 60_000) : ResourcesListResult());
            case "resources/templates/list":
                var templates = ResourceTemplatesListResult();
                return Result(id, modern ? Modern(templates, ttlMs: 300_000) : templates);
            case "resources/read":
                return ResourcesReadResponse(id, hasParams ? p : default, modern);
            case "prompts/list":
                var plist = PromptsListResult();
                return Result(id, modern ? Modern(plist, ttlMs: 300_000) : plist);
            case "prompts/get":
                return PromptsGetResponse(id, hasParams ? p : default, modern);
            case "completion/complete":
                return CompletionCompleteResponse(id, hasParams ? p : default, modern);
            default:
                return Error(id, MethodNotFound, "Method not found");
        }
    }

    /// <summary>Reads a JSON string without throwing on an unpaired surrogate escape.</summary>
    private static bool SafeString(JsonElement e, out string value)
    {
        try { value = e.GetString() ?? ""; return true; }
        catch (InvalidOperationException) { value = ""; return false; }
    }

    // ------------------------------------------------------------------ results

    private JsonObject Capabilities()
    {
        var capabilities = new JsonObject { ["tools"] = new JsonObject() };
        if (_resourceOrder.Count > 0 || _templateOrder.Count > 0) capabilities["resources"] = new JsonObject();
        if (_promptOrder.Count > 0) capabilities["prompts"] = new JsonObject();
        if (_completionProvider is not null) capabilities["completions"] = new JsonObject();
        if (_notifier is not null) capabilities["logging"] = new JsonObject();
        return capabilities;
    }

    private JsonObject ServerInfo() => new() { ["name"] = "certapi", ["version"] = _version };

    /// <summary>A 2026-07-28 result: <c>resultType</c>, the server's identity, and — for the
    /// cacheable operations — the caching hints. Everything the server lists comes from this one
    /// operator's workspace, so it is private to the caller.</summary>
    private JsonObject Modern(JsonObject result, int? ttlMs = null)
    {
        result["resultType"] = "complete";
        result["_meta"] = new JsonObject { [MetaServerInfo] = ServerInfo() };
        if (ttlMs is { } ttl)
        {
            result["ttlMs"] = ttl;
            result["cacheScope"] = "private";
        }
        return result;
    }

    private JsonObject DiscoverResult() => new()
    {
        ["supportedVersions"] = new JsonArray(ModernProtocolVersions.Concat(SupportedProtocolVersions).Select(v => (JsonNode)v).ToArray()),
        ["capabilities"] = Capabilities()
    };

    private JsonObject InitializeResult(JsonElement p)
    {
        string requested = "";
        if (p.ValueKind == JsonValueKind.Object &&
            p.TryGetProperty("protocolVersion", out var pv) && pv.ValueKind == JsonValueKind.String)
            SafeString(pv, out requested);
        string protocol = SupportedProtocolVersions.Contains(requested)
            ? requested
            : SupportedProtocolVersions[0];

        return new JsonObject
        {
            ["protocolVersion"] = protocol,
            ["capabilities"] = Capabilities(),
            ["serverInfo"] = ServerInfo()
        };
    }

    private JsonObject ToolsListResult()
    {
        var arr = new JsonArray();
        foreach (var t in _order)
        {
            var tool = new JsonObject
            {
                ["name"] = t.Name,
                ["description"] = t.Description,
                ["inputSchema"] = t.InputSchema.DeepClone()
            };
            if (t.OutputSchema is not null) tool["outputSchema"] = t.OutputSchema.DeepClone();
            if (t.Annotations is { } a)
            {
                var hints = new JsonObject();
                if (a.ReadOnlyHint is { } ro) hints["readOnlyHint"] = ro;
                if (a.DestructiveHint is { } de) hints["destructiveHint"] = de;
                if (a.IdempotentHint is { } idem) hints["idempotentHint"] = idem;
                if (a.OpenWorldHint is { } ow) hints["openWorldHint"] = ow;
                tool["annotations"] = hints;
            }
            arr.Add((JsonNode)tool);
        }
        return new JsonObject { ["tools"] = arr };
    }

    private string ToolsCallResponse(JsonElement? id, JsonElement p, bool modern)
    {
        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("name", out var n) ||
            n.ValueKind != JsonValueKind.String || !SafeString(n, out var name))
            return Error(id, InvalidParams, "Invalid params: name is required");
        if (!_tools.TryGetValue(name, out var tool))
            return Error(id, InvalidParams, $"Unknown tool: {name}");

        JsonElement args;
        if (!p.TryGetProperty("arguments", out args) || args.ValueKind == JsonValueKind.Null)
        {
            using var empty = JsonDocument.Parse("{}");
            args = empty.RootElement.Clone();
        }
        else if (args.ValueKind != JsonValueKind.Object)
            return Error(id, InvalidParams, "Invalid params: arguments must be an object");

        ToolResult tr;
        // Wrong or unknown arguments are reported as a tool error, so the model can correct itself.
        if (ArgumentCheck.Problem(tool.InputSchema, args, "") is { } problem)
        {
            try { tr = tool.InvalidArguments?.Invoke(args, problem) ?? new ToolResult(CliJson.Error(problem), IsError: true); }
            catch (Exception ex) { tr = new ToolResult(CliJson.Error(ex.Message), IsError: true); }
        }
        else
        {
            try { tr = tool.Handler(args); }
            catch (OperationCanceledException) { tr = new ToolResult(CliJson.Error("cancelled"), IsError: true); }
            catch (Exception ex) { tr = new ToolResult(CliJson.Error(ex.Message), IsError: true); }
        }

        string outJson = _outputTransform is not null && !tr.IsRedacted ? _outputTransform(tr.Json) : tr.Json;
        var result = new JsonObject
        {
            ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = outJson }),
            ["isError"] = tr.IsError
        };
        // Every tool here returns a JSON object as its text, so the structured form is the same
        // bytes parsed — a host on an older revision simply ignores the extra field.
        if (ParseObject(outJson) is { } structured) result["structuredContent"] = structured;
        return Result(id, modern ? Modern(result) : result);
    }

    private static JsonNode? ParseObject(string json)
    {
        try
        {
            var node = JsonNode.Parse(json);
            return node is JsonObject ? node : null;
        }
        catch (JsonException) { return null; }
    }

    private JsonObject ResourcesListResult()
    {
        var arr = new JsonArray();
        foreach (var r in _resourceOrder)
            arr.Add((JsonNode)new JsonObject
            {
                ["uri"] = r.Uri,
                ["name"] = _outputTransform is not null ? _outputTransform(r.Name) : r.Name,
                ["description"] = _outputTransform is not null ? _outputTransform(r.Description) : r.Description,
                ["mimeType"] = r.MimeType
            });
        return new JsonObject { ["resources"] = arr };
    }

    private JsonObject ResourceTemplatesListResult()
    {
        var arr = new JsonArray();
        foreach (var t in _templateOrder)
            arr.Add((JsonNode)new JsonObject
            {
                ["uriTemplate"] = t.UriTemplate,
                ["name"] = _outputTransform is not null ? _outputTransform(t.Name) : t.Name,
                ["description"] = _outputTransform is not null ? _outputTransform(t.Description) : t.Description,
                ["mimeType"] = t.MimeType
            });
        return new JsonObject { ["resourceTemplates"] = arr };
    }

    private string ResourcesReadResponse(JsonElement? id, JsonElement p, bool modern)
    {
        string? uri = null;
        if (p.ValueKind == JsonValueKind.Object &&
            p.TryGetProperty("uri", out var u) && u.ValueKind == JsonValueKind.String && SafeString(u, out var text0))
            uri = text0;

        if (uri is null)
            return Error(id, modern ? InvalidParams : LegacyResourceNotFound, "Resource not found: (no uri given)");

        string mimeType;
        string text;
        if (_resources.TryGetValue(uri, out var resource))
        {
            mimeType = resource.MimeType;
            try { text = resource.Read(); }
            catch (Exception ex) { return Error(id, InternalError, _outputTransform is not null ? _outputTransform(ex.Message) : ex.Message); }
        }
        else
        {
            string? resolved = null;
            string? resolvedMime = null;
            foreach (var tmpl in _templateOrder)
            {
                try
                {
                    var (matched, content) = tmpl.Resolve(uri);
                    if (matched && content is not null)
                    {
                        resolved = content;
                        resolvedMime = tmpl.MimeType;
                        break;
                    }
                }
                catch (Exception ex)
                {
                    return Error(id, InternalError, _outputTransform is not null ? _outputTransform(ex.Message) : ex.Message);
                }
            }
            if (resolved is null)
                return Error(id, modern ? InvalidParams : LegacyResourceNotFound,
                    $"Resource not found: {uri}",
                    new JsonObject { ["uri"] = uri });
            mimeType = resolvedMime!;
            text = resolved;
        }

        string outText = _outputTransform is not null ? _outputTransform(text) : text;
        var result = new JsonObject
        {
            ["contents"] = new JsonArray(new JsonObject
            {
                ["uri"] = uri,
                ["mimeType"] = mimeType,
                ["text"] = outText
            })
        };
        // Captures change what a resource says, so a read is stale at once.
        return Result(id, modern ? Modern(result, ttlMs: 0) : result);
    }

    private JsonObject PromptsListResult()
    {
        var arr = new JsonArray();
        foreach (var pr in _promptOrder)
        {
            var argsArr = new JsonArray();
            foreach (var arg in pr.Arguments)
                argsArr.Add((JsonNode)new JsonObject
                {
                    ["name"] = arg.Name,
                    ["description"] = arg.Description,
                    ["required"] = arg.Required
                });
            arr.Add((JsonNode)new JsonObject
            {
                ["name"] = pr.Name,
                ["description"] = pr.Description,
                ["arguments"] = argsArr
            });
        }
        return new JsonObject { ["prompts"] = arr };
    }

    private string PromptsGetResponse(JsonElement? id, JsonElement p, bool modern)
    {
        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("name", out var n) ||
            n.ValueKind != JsonValueKind.String || !SafeString(n, out var name))
            return Error(id, InvalidParams, "Invalid params: name is required");
        if (!_prompts.TryGetValue(name, out var prompt))
            return Error(id, InvalidParams, $"Unknown prompt: {name}");

        var argMap = new Dictionary<string, string>(StringComparer.Ordinal);
        if (p.TryGetProperty("arguments", out var argsEl) && argsEl.ValueKind != JsonValueKind.Null)
        {
            if (argsEl.ValueKind != JsonValueKind.Object)
                return Error(id, InvalidParams, "Invalid params: arguments must be an object");
            foreach (var prop in argsEl.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String && SafeString(prop.Value, out var s))
                    argMap[prop.Name] = s;
                else if (prop.Value.ValueKind != JsonValueKind.Null)
                    argMap[prop.Name] = prop.Value.GetRawText();
            }
        }

        foreach (var reqArg in prompt.Arguments)
        {
            if (reqArg.Required && (!argMap.TryGetValue(reqArg.Name, out var v) || string.IsNullOrWhiteSpace(v)))
                return Error(id, InvalidParams, $"Invalid params: required prompt argument '{reqArg.Name}' is missing");
        }

        IReadOnlyList<PromptMessage> messages;
        try { messages = prompt.Render(argMap); }
        catch (Exception ex) { return Error(id, InternalError, _outputTransform is not null ? _outputTransform(ex.Message) : ex.Message); }

        var msgArr = new JsonArray();
        foreach (var m in messages)
        {
            string safeText = _outputTransform is not null ? _outputTransform(m.Text) : m.Text;
            msgArr.Add((JsonNode)new JsonObject
            {
                ["role"] = m.Role,
                ["content"] = new JsonObject
                {
                    ["type"] = "text",
                    ["text"] = safeText
                }
            });
        }

        var result = new JsonObject
        {
            ["description"] = prompt.Description,
            ["messages"] = msgArr
        };
        return Result(id, modern ? Modern(result, ttlMs: 0) : result);
    }

    private string CompletionCompleteResponse(JsonElement? id, JsonElement p, bool modern)
    {
        if (p.ValueKind != JsonValueKind.Object ||
            !p.TryGetProperty("ref", out var refEl) || refEl.ValueKind != JsonValueKind.Object ||
            !p.TryGetProperty("argument", out var argEl) || argEl.ValueKind != JsonValueKind.Object)
            return Error(id, InvalidParams, "Invalid params: ref and argument objects are required");

        if (!refEl.TryGetProperty("type", out var typeEl) || typeEl.ValueKind != JsonValueKind.String || !SafeString(typeEl, out var refType))
            return Error(id, InvalidParams, "Invalid params: ref.type is required");

        string refTarget = "";
        if (refType == "ref/prompt" && refEl.TryGetProperty("name", out var pn) && pn.ValueKind == JsonValueKind.String && SafeString(pn, out var pName))
            refTarget = pName;
        else if (refType == "ref/resource" && refEl.TryGetProperty("uri", out var ru) && ru.ValueKind == JsonValueKind.String && SafeString(ru, out var rUri))
            refTarget = rUri;
        else
            return Error(id, InvalidParams, "Invalid params: ref must specify name (for ref/prompt) or uri (for ref/resource)");

        if (!argEl.TryGetProperty("name", out var an) || an.ValueKind != JsonValueKind.String || !SafeString(an, out var argName))
            return Error(id, InvalidParams, "Invalid params: argument.name is required");
        string argVal = argEl.TryGetProperty("value", out var av) && av.ValueKind == JsonValueKind.String && SafeString(av, out var vStr) ? vStr : "";

        var rawValues = _completionProvider?.Invoke(refType, refTarget, argName, argVal) ?? Array.Empty<string>();
        bool hasMore = rawValues.Count > 100;
        var capped = new JsonArray();
        int count = Math.Min(rawValues.Count, 100);
        for (int i = 0; i < count; i++)
        {
            string val = _outputTransform is not null ? _outputTransform(rawValues[i]) : rawValues[i];
            capped.Add((JsonNode)val);
        }

        var result = new JsonObject
        {
            ["completion"] = new JsonObject
            {
                ["values"] = capped,
                ["total"] = rawValues.Count,
                ["hasMore"] = hasMore
            }
        };
        return Result(id, modern ? Modern(result, ttlMs: 30_000) : result);
    }

    private string LoggingSetLevelResponse(JsonElement? id, JsonElement p)
    {
        string? level = null;
        if (p.ValueKind == JsonValueKind.Object &&
            p.TryGetProperty("level", out var l) && l.ValueKind == JsonValueKind.String && SafeString(l, out var t))
            level = t;

        if (_notifier is null) return Error(id, MethodNotFound, "Logging is not enabled on this server");
        if (level is null || !_notifier.TrySetMinimum(level))
            return Error(id, InvalidParams, $"Unknown log level '{level ?? "(none)"}'");
        return Result(id, new JsonObject());
    }

    private static string Result(JsonElement? id, JsonNode result)
    {
        var env = new JsonObject { ["jsonrpc"] = "2.0", ["id"] = IdNode(id), ["result"] = result };
        return env.ToJsonString();
    }

    private static string Error(JsonElement? id, int code, string message, JsonNode? data = null)
    {
        var error = new JsonObject { ["code"] = code, ["message"] = message };
        if (data is not null) error["data"] = data;
        var env = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = IdNode(id),
            ["error"] = error
        };
        return env.ToJsonString();
    }

    private static JsonNode? IdNode(JsonElement? id) =>
        id is null ? null : JsonNode.Parse(id.Value.GetRawText());
}

/// <summary>Checks tool arguments against the subset of JSON Schema the tools here use: type,
/// properties, required, additionalProperties (false or a schema) and items. A schema with no type
/// accepts anything. The message names the field so a model can correct the call.</summary>
internal static class ArgumentCheck
{
    public static string? Problem(JsonNode? schema, JsonElement value, string path)
    {
        if (schema is not JsonObject s) return null;
        string where = path.Length == 0 ? "arguments" : $"'{path}'";

        if (s["type"] is JsonValue tv && tv.TryGetValue<string>(out var type))
        {
            bool ok = type switch
            {
                "object" => value.ValueKind == JsonValueKind.Object,
                "array" => value.ValueKind == JsonValueKind.Array,
                "string" => value.ValueKind == JsonValueKind.String,
                "boolean" => value.ValueKind is JsonValueKind.True or JsonValueKind.False,
                "integer" => value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out _),
                "number" => value.ValueKind == JsonValueKind.Number,
                "null" => value.ValueKind == JsonValueKind.Null,
                _ => true
            };
            if (!ok) return $"{where} must be {(type is "object" or "array" or "integer" ? "an " : "a ")}{type}";
        }

        if (value.ValueKind == JsonValueKind.String)
        {
            try { value.GetString(); }
            catch (InvalidOperationException) { return $"{where} is not valid text (an unpaired surrogate)"; }
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            var properties = s["properties"] as JsonObject;
            if (s["required"] is JsonArray required)
                foreach (var r in required)
                    if (r?.GetValue<string>() is { } name && !value.TryGetProperty(name, out _))
                        return $"{Join(path, name)} is required";
            foreach (var prop in value.EnumerateObject())
            {
                string child = Join(path, prop.Name);
                if (properties is not null && properties.TryGetPropertyValue(prop.Name, out var propSchema))
                {
                    if (Problem(propSchema, prop.Value, child.Trim('\'')) is { } p) return p;
                }
                else if (s["additionalProperties"] is JsonValue ap && ap.TryGetValue<bool>(out var allowed))
                {
                    if (!allowed) return $"{child} is not an argument this tool takes";
                }
                else if (s["additionalProperties"] is JsonObject apSchema)
                {
                    if (Problem(apSchema, prop.Value, child.Trim('\'')) is { } p) return p;
                }
            }
        }

        if (value.ValueKind == JsonValueKind.Array && s["items"] is JsonObject items)
        {
            int i = 0;
            foreach (var item in value.EnumerateArray())
            {
                if (Problem(items, item, $"{path}[{i}]") is { } p) return p;
                i++;
            }
        }
        return null;
    }

    private static string Join(string path, string name) => path.Length == 0 ? $"'{name}'" : $"'{path}.{name}'";
}
