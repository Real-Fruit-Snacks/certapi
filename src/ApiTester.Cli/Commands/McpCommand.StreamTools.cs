using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static partial class McpCommand
{
    /// <summary>WebSocket and server-sent event streams.</summary>
    private sealed partial class Session
    {
        // ---- ws_exchange / sse_read ----
        // A stream is bounded twice — by a count and by a time — so a tool call always returns,
        // and its total text by --max-body, so a chatty socket cannot flood the agent's context.
        // The allowlist judges the stream's http(s) form (ws:// is not a scheme HostAllowlist passes),
        // while dlp.CheckPath inspects the RAW url BEFORE UriBuilder can collapse dot-segments (`..`).
        private string? StreamGate(string url)
        {
            string httpForm = McpStreamTools.HttpForm(url);
            if (!allow.IsAllowed(httpForm))
                return $"host '{RequestGuards.DescribeHost(httpForm)}' is not allowed";
            return dlp.CheckPath(url);
        }

        private string? TrackedStreamGate(string url)
        {
            var r = StreamGate(url);
            if (r is not null) MarkPolicyBlock(r);
            return r;
        }

        private ToolDef WsExchangeTool() => new("ws_exchange",
            "Open a WebSocket to an allowed host with the pinned client certificate, send the given text messages, and return what the server sends back until `maxMessages` arrive, `seconds` pass, or it closes.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"ws:// or wss:// URL on an allowed host"},
                  "messages":{"type":"array","items":{"type":"string"},"description":"Text messages to send, in order, once connected"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "maxMessages":{"type":"integer","description":"Stop after this many messages arrive (default 20; 0 sends only)"},
                  "seconds":{"type":"number","description":"Stop listening after this long (default 10, at most the --timeout)"}}}
                """u8)!,
            a =>
            {
                if (services.SafeMode || dlp.ReadOnly)
                {
                    if (a.TryGetProperty("messages", out var msgEl) &&
                        msgEl.ValueKind == JsonValueKind.Array && msgEl.GetArrayLength() > 0)
                        return PolicyErr(services.SafeMode
                            ? SafeModePolicy.DescribeBlockedAction("ws_exchange outbound messages")
                            : dlp.CheckAction("ws_exchange outbound messages")!);
                    if (a.TryGetProperty("maxMessages", out var maxEl) &&
                        maxEl.ValueKind == JsonValueKind.Number && maxEl.TryGetInt32(out int mm) && mm == 0)
                        return PolicyErr(services.SafeMode
                            ? SafeModePolicy.DescribeBlockedAction("ws_exchange send-only mode (maxMessages=0)")
                            : dlp.CheckAction("ws_exchange send-only mode (maxMessages=0)")!);
                }
                if (dlp.CheckMethodOverride(ObjPairs(a, "headers")) is { } overrideBlock) return PolicyErr(overrideBlock);
                if (budget.DryRun)
                {
                    string? wsUrl = Str(a, "url");
                    if (string.IsNullOrWhiteSpace(wsUrl)) return Err("url is required");
                    if (StreamGate(wsUrl!) is { } refused) return PolicyErr(refused);
                    return DryRunResult("ws_exchange", "WEBSOCKET", wsUrl!, ObjPairs(a, "headers"), null, cert);
                }
                notifier?.Progress(0, 1, "Connecting WebSocket");
                var wsRes = McpStreamTools.WebSocket(a, cert, TrackedStreamGate, McpTransport(new TransportOptions()), predicates, state,
                                           noAutoToken, timeout, maxBody, CallCt());
                notifier?.Progress(1, 1, "WebSocket exchange complete");
                return wsRes;
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        private ToolDef SseReadTool() => new("sse_read",
            "Subscribe to a Server-Sent Events stream on an allowed host with the pinned client certificate and return the events that arrive until `maxEvents` arrive, `seconds` pass, or the stream ends.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"http(s):// event-stream URL on an allowed host"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "lastEventId":{"type":"string","description":"Resume after this event id (sent as Last-Event-ID)"},
                  "maxEvents":{"type":"integer","description":"Stop after this many events (default 20)"},
                  "seconds":{"type":"number","description":"Stop listening after this long (default 10, at most the --timeout)"}}}
                """u8)!,
            a =>
            {
                if (dlp.CheckMethodOverride(ObjPairs(a, "headers")) is { } overrideBlock) return PolicyErr(overrideBlock);
                if (budget.DryRun)
                {
                    string? sseUrl = Str(a, "url");
                    if (string.IsNullOrWhiteSpace(sseUrl)) return Err("url is required");
                    if (StreamGate(sseUrl!) is { } refused) return PolicyErr(refused);
                    return DryRunResult("sse_read", "GET", sseUrl!, ObjPairs(a, "headers"), null, cert);
                }
                notifier?.Progress(0, 1, "Subscribing to SSE stream");
                var sseRes = McpStreamTools.EventStream(a, cert, TrackedStreamGate, McpTransport(new TransportOptions()), predicates, state,
                                         noAutoToken, timeout, maxBody, CallCt(), recordCassettePath is null ? null : Record);
                notifier?.Progress(1, 1, "SSE read complete");
                return sseRes;
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: true) };
    }
}
