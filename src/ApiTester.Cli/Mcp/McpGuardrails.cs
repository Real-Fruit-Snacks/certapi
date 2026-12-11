using System.Text.Json.Nodes;
using ApiTester.Core;

namespace ApiTester.Cli.Mcp;

/// <summary>Session-level blast-radius circuit breakers and dry-run switch for <c>certapi mcp</c>.</summary>
public sealed class McpBudgetOptions
{
    public static McpBudgetOptions None { get; } = new();

    public int? MaxCalls { get; init; }
    public int? RateLimitPerMinute { get; init; }
    public long? BudgetBytes { get; init; }
    public bool DryRun { get; init; }
}

/// <summary>Tracks per-session MCP calls, DLP redactions, policy blocks, audit-chain head, and
/// enforces <c>--max-calls</c>, <c>--rate-limit</c>, and <c>--budget-bytes</c> circuit breakers.</summary>
public sealed class McpSessionTracker
{
    private const int MaxRecentBlocks = 20;
    private readonly object _sync = new();
    private readonly McpBudgetOptions _budget;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Queue<DateTimeOffset> _windowCalls = new();
    private readonly Queue<JsonObject> _recentBlocks = new();

    private int _totalCalls;
    private int _countedCalls;
    private int _blockedCalls;
    private int _errorCalls;
    private int _dryRunCalls;
    private int _redactedOutputs;
    private long _totalOutputBytes;
    private int _recordedCassetteEntries;
    private int _auditEntriesWritten;
    private string? _auditHeadHash;

    public McpSessionTracker(McpBudgetOptions? budget = null, Func<DateTimeOffset>? utcNow = null)
    {
        _budget = budget ?? McpBudgetOptions.None;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public McpBudgetOptions Budget => _budget;

    /// <summary>Checks session circuit breakers before running <paramref name="toolName"/>.
    /// Returns an error description if blocked, or <c>null</c> if permitted (reserving the rate-limit slot).</summary>
    public string? CheckBeforeCall(string toolName)
    {
        // Always let the agent inspect why a session was throttled.
        if (string.Equals(toolName, "session_summary", StringComparison.Ordinal))
            return null;

        lock (_sync)
        {
            if (_budget.MaxCalls is { } max && _countedCalls >= max)
            {
                string msg = $"Session call limit reached (--max-calls {max}). Start a new MCP session or inspect session_summary.";
                RecordBlockLocked(toolName, msg);
                return msg;
            }

            if (_budget.BudgetBytes is { } byteCap && _totalOutputBytes >= byteCap)
            {
                string msg = $"Session output byte budget reached (--budget-bytes {byteCap}; used {_totalOutputBytes} bytes).";
                RecordBlockLocked(toolName, msg);
                return msg;
            }

            if (_budget.RateLimitPerMinute is { } rpm)
            {
                var now = _utcNow();
                var cutoff = now.AddMinutes(-1);
                while (_windowCalls.Count > 0 && _windowCalls.Peek() <= cutoff)
                    _windowCalls.Dequeue();

                if (_windowCalls.Count >= rpm)
                {
                    var retryAfter = Math.Max(1, (int)Math.Ceiling((_windowCalls.Peek().AddMinutes(1) - now).TotalSeconds));
                    string msg = $"Session rate limit exceeded (--rate-limit {rpm}/min). Retry in approximately {retryAfter}s.";
                    RecordBlockLocked(toolName, msg);
                    return msg;
                }
                _windowCalls.Enqueue(now);
            }

            _countedCalls++;
            return null;
        }
    }

    public void RecordCompletion(
        string toolName,
        bool isError,
        bool dryRun,
        long outputBytes,
        bool redacted,
        string? blockReason = null)
    {
        lock (_sync)
        {
            _totalCalls++;
            if (isError) _errorCalls++;
            if (dryRun) _dryRunCalls++;
            if (redacted) _redactedOutputs++;
            if (outputBytes > 0) _totalOutputBytes += outputBytes;
            if (!string.IsNullOrWhiteSpace(blockReason))
                RecordBlockLocked(toolName, blockReason);
        }
    }

    public void RecordCassetteEntry()
    {
        lock (_sync) _recordedCassetteEntries++;
    }

    public void RecordAuditEntry(int seq, string entryHash)
    {
        lock (_sync)
        {
            _auditEntriesWritten = seq;
            _auditHeadHash = entryHash;
        }
    }

    private void RecordBlockLocked(string toolName, string reason)
    {
        _blockedCalls++;
        if (_recentBlocks.Count >= MaxRecentBlocks) _recentBlocks.Dequeue();
        _recentBlocks.Enqueue(new JsonObject
        {
            ["timestampUtc"] = _utcNow().ToString("O"),
            ["tool"] = toolName,
            ["reason"] = reason
        });
    }

    public JsonObject BuildStatsJson(AppState state, McpResponseCache responseCache)
    {
        lock (_sync)
        {
            var now = _utcNow();
            var cutoff = now.AddMinutes(-1);
            while (_windowCalls.Count > 0 && _windowCalls.Peek() <= cutoff)
                _windowCalls.Dequeue();

            var blocks = new JsonArray();
            foreach (var b in _recentBlocks) blocks.Add(b.DeepClone());

            var tokenHosts = new JsonArray();
            foreach (var origin in state.SessionTokens.Select(t => t.Origin).Distinct(StringComparer.OrdinalIgnoreCase))
                tokenHosts.Add((JsonNode)origin);

            var obj = new JsonObject
            {
                ["totalCalls"] = _totalCalls,
                ["countedCalls"] = _countedCalls,
                ["blockedCalls"] = _blockedCalls,
                ["errorCalls"] = _errorCalls,
                ["dryRunCalls"] = _dryRunCalls,
                ["redactedOutputs"] = _redactedOutputs,
                ["totalOutputBytes"] = _totalOutputBytes,
                ["remainingCalls"] = _budget.MaxCalls is { } max ? Math.Max(0, max - _countedCalls) : null,
                ["remainingBudgetBytes"] = _budget.BudgetBytes is { } cap ? Math.Max(0L, cap - _totalOutputBytes) : null,
                ["callsInLastMinute"] = _windowCalls.Count,
                ["rateLimitPerMinute"] = _budget.RateLimitPerMinute,
                ["cachedResponseHandles"] = responseCache.Count,
                ["cachedResponseBytes"] = responseCache.TotalBytes,
                ["activeTokenOrigins"] = tokenHosts,
                ["recordedCassetteEntries"] = _recordedCassetteEntries,
                ["auditEntriesWritten"] = _auditEntriesWritten,
                ["auditHeadHash"] = _auditHeadHash,
                ["recentBlocks"] = blocks
            };
            return obj;
        }
    }

    public JsonObject BuildPolicyJson(
        string? certSubject,
        string? certThumbprint,
        HostAllowlist allow,
        bool allowAny,
        bool safeMode,
        McpDlpPolicy dlp,
        long maxBody,
        int timeoutSeconds,
        bool noAutoToken,
        bool insecure,
        bool hasPinnedCassette,
        bool hasPinnedOpenApi,
        bool hasProtoset,
        bool auditLogActive,
        bool recordCassetteActive,
        string transportMode)
    {
        return new JsonObject
        {
            ["transport"] = transportMode,
            ["certificate"] = new JsonObject
            {
                ["pinned"] = certThumbprint is not null,
                ["subject"] = certSubject,
                ["thumbprint"] = certThumbprint
            },
            ["hosts"] = new JsonObject
            {
                ["allowAny"] = allow.Count == 0,
                ["explicitAllowAny"] = allowAny,
                ["allowlist"] = new JsonArray(allow.Entries.Select(e => (JsonNode)e).ToArray())
            },
            ["readOnly"] = dlp.ReadOnly || safeMode,
            ["safeMode"] = safeMode,
            ["dryRun"] = _budget.DryRun,
            ["allowPaths"] = new JsonArray(dlp.AllowPaths.Select(p => (JsonNode)p).ToArray()),
            ["denyPaths"] = new JsonArray(dlp.DenyPaths.Select(p => (JsonNode)p).ToArray()),
            ["redactPii"] = dlp.RedactPii,
            ["customRedactRegexCount"] = dlp.CustomRegexCount,
            ["summarizeAboveBytes"] = dlp.SummarizeAboveBytes,
            ["maxBodyBytes"] = maxBody,
            ["timeoutSeconds"] = timeoutSeconds,
            ["autoTokenEnabled"] = !noAutoToken,
            ["insecureTls"] = insecure,
            ["budget"] = new JsonObject
            {
                ["maxCalls"] = _budget.MaxCalls,
                ["rateLimitPerMinute"] = _budget.RateLimitPerMinute,
                ["budgetBytes"] = _budget.BudgetBytes
            },
            ["pinnedSources"] = new JsonObject
            {
                ["cassette"] = hasPinnedCassette,
                ["openApi"] = hasPinnedOpenApi,
                ["protoset"] = hasProtoset
            },
            ["flightRecorder"] = new JsonObject
            {
                ["auditLogActive"] = auditLogActive,
                ["recordCassetteActive"] = recordCassetteActive
            }
        };
    }
}
