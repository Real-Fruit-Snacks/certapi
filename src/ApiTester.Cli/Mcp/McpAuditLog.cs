using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Core;

namespace ApiTester.Cli.Mcp;

public sealed record McpAuditVerification(
    bool Valid,
    int Entries,
    string HeadHash,
    int? FailedLine = null,
    string? Error = null);

/// <summary>Tamper-evident, append-only SHA-256 hash-chained JSONL audit log for <c>certapi mcp</c>.
/// Stores SHA-256 hashes of tool arguments (never raw tokens or credentials) together with policy
/// verdicts, redaction status, latency, output byte count, and certificate thumbprint.</summary>
public sealed class McpAuditLog
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly object _sync = new();
    private readonly string _path;
    private int _seq;
    private string _prevHash;
    private long _end;   // the size of the file when it ended in the entry _prevHash belongs to

    private McpAuditLog(string fullPath, int startSeq, string headHash, long end)
    {
        _path = fullPath;
        _seq = startSeq;
        _prevHash = headHash;
        _end = end;
    }

    public string Path => _path;
    public int EntriesWritten { get { lock (_sync) return _seq; } }
    public string HeadHash { get { lock (_sync) return _prevHash; } }

    /// <summary>Opens or initializes a hash-chained audit log at <paramref name="path"/>.
    /// If the file already exists and has entries, validates the existing chain first so appending
    /// to a tampered log fails closed.</summary>
    public static McpAuditLog Open(string path)
    {
        string full = System.IO.Path.GetFullPath(path);
        string? dir = System.IO.Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        if (!File.Exists(full)) return new McpAuditLog(full, 0, GenesisHash, 0);
        using var file = OpenAlone(full);
        using var reader = new StreamReader(file, Encoding.UTF8);
        var verify = Verify(reader, GenesisHash, 1);
        if (!verify.Valid)
            throw new InvalidDataException($"Existing audit log '{full}' failed integrity check at line {verify.FailedLine}: {verify.Error}");
        return new McpAuditLog(full, verify.Entries, verify.HeadHash, file.Length);
    }

    /// <summary>The log, with nobody else writing to it. Another server that shares it has it open only
    /// for the moment of an entry, so that is waited for.</summary>
    private static FileStream OpenAlone(string path)
    {
        FileStream? file = null;
        // Outside Windows only FileShare.None keeps other writers out.
        AppState.Retry(() => file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite,
            OperatingSystem.IsWindows() ? FileShare.Read : FileShare.None), () => true);
        return file!;
    }

    /// <summary>Takes in what other servers have added to the log since this one's last entry.</summary>
    private void CatchUp(FileStream file)
    {
        if (file.Length == _end) return;
        if (file.Length == 0) (_seq, _prevHash, _end) = (0, GenesisHash, 0);   // moved away: a new log begins
        else if (file.Length < _end) throw new InvalidDataException($"The audit log '{_path}' was cut short while this server was running.");
        else
        {
            file.Position = _end;
            using var reader = new StreamReader(file, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            var added = Verify(reader, _prevHash, _seq + 1);
            if (!added.Valid)
                throw new InvalidDataException($"The audit log '{_path}' was changed while this server was running: {added.Error}");
            (_seq, _prevHash, _end) = (added.Entries, added.HeadHash, file.Length);
        }
    }

    /// <summary>Throws when an entry could not be written now. Asked before a call is made: a call that
    /// leaves no entry must not be made at all.</summary>
    public void CheckWritable()
    {
        lock (_sync)
        {
            using var file = OpenAlone(_path);
            CatchUp(file);
        }
    }

    /// <summary>Appends one tamper-evident entry and returns its sequence number and hash.</summary>
    public (int Seq, string EntryHash) Append(
        string tool,
        string canonicalArgsJson,
        bool allowed,
        bool isError,
        bool dryRun,
        int elapsedMs,
        long outputBytes,
        bool redacted,
        string? certThumbprint,
        DateTimeOffset? timestampUtc = null)
    {
        string argsSha256 = Sha256Hex(canonicalArgsJson ?? "{}");
        string ts = (timestampUtc ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        string thumb = certThumbprint ?? "";

        lock (_sync)
        {
            using var file = OpenAlone(_path);
            CatchUp(file);
            int nextSeq = _seq + 1;
            string prev = _prevHash;
            string hash = ComputeEntryHash(prev, nextSeq, ts, tool, argsSha256, allowed, isError, dryRun, elapsedMs, outputBytes, redacted, thumb);

            var obj = new JsonObject
            {
                ["seq"] = nextSeq,
                ["timestampUtc"] = ts,
                ["tool"] = tool,
                ["argsSha256"] = argsSha256,
                ["allowed"] = allowed,
                ["isError"] = isError,
                ["dryRun"] = dryRun,
                ["elapsedMs"] = elapsedMs,
                ["outputBytes"] = outputBytes,
                ["redacted"] = redacted,
                ["certThumbprint"] = string.IsNullOrEmpty(thumb) ? null : thumb,
                ["prevHash"] = prev,
                ["entryHash"] = hash
            };

            file.Seek(0, SeekOrigin.End);
            file.Write(Utf8NoBom.GetBytes(obj.ToJsonString() + "\n"));
            file.Flush();
            _end = file.Length;
            _seq = nextSeq;
            _prevHash = hash;
            return (nextSeq, hash);
        }
    }

    /// <summary>Verifies an entire JSONL audit log offline: sequence continuity, prevHash linkage,
    /// and SHA-256 recomputation on every line.</summary>
    public static McpAuditVerification VerifyFile(string path)
    {
        if (!File.Exists(path))
            return new McpAuditVerification(false, 0, GenesisHash, 0, $"Audit log file not found: {path}");
        using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite), Encoding.UTF8);
        return Verify(reader, GenesisHash, 1);
    }

    /// <summary>Checks the entries that follow the one with this hash.</summary>
    private static McpAuditVerification Verify(StreamReader reader, string expectedPrev, int expectedSeq)
    {
        int lineNo = 0;

        while (reader.ReadLine() is { } rawLine)
        {
            lineNo++;
            if (string.IsNullOrWhiteSpace(rawLine)) continue;

            JsonDocument doc;
            try { doc = JsonDocument.Parse(rawLine); }
            catch (JsonException ex)
            {
                return new McpAuditVerification(false, expectedSeq - 1, expectedPrev, lineNo, $"Malformed JSON: {ex.Message}");
            }

            using (doc)
            {
                var r = doc.RootElement;
                if (r.ValueKind != JsonValueKind.Object)
                    return new McpAuditVerification(false, expectedSeq - 1, expectedPrev, lineNo, "Entry must be a JSON object.");

                if (!TryGetInt(r, "seq", out int seq) || seq != expectedSeq)
                    return new McpAuditVerification(false, expectedSeq - 1, expectedPrev, lineNo, $"Expected seq {expectedSeq}, found {(r.TryGetProperty("seq", out var sq) ? sq.GetRawText() : "missing")}.");

                if (!TryGetString(r, "timestampUtc", out string ts) ||
                    !TryGetString(r, "tool", out string tool) ||
                    !TryGetString(r, "argsSha256", out string argsSha) ||
                    !TryGetBool(r, "allowed", out bool allowed) ||
                    !TryGetBool(r, "isError", out bool isError) ||
                    !TryGetBool(r, "dryRun", out bool dryRun) ||
                    !TryGetInt(r, "elapsedMs", out int elapsedMs) ||
                    !TryGetLong(r, "outputBytes", out long outputBytes) ||
                    !TryGetBool(r, "redacted", out bool redacted) ||
                    !TryGetString(r, "prevHash", out string prevHash) ||
                    !TryGetString(r, "entryHash", out string entryHash))
                {
                    return new McpAuditVerification(false, expectedSeq - 1, expectedPrev, lineNo, "Missing or invalid required audit fields.");
                }

                string thumb = "";
                if (r.TryGetProperty("certThumbprint", out var thEl) && thEl.ValueKind == JsonValueKind.String)
                    thumb = thEl.GetString() ?? "";

                if (!string.Equals(prevHash, expectedPrev, StringComparison.OrdinalIgnoreCase))
                    return new McpAuditVerification(false, expectedSeq - 1, expectedPrev, lineNo, $"Broken hash chain: prevHash '{prevHash}' does not match expected '{expectedPrev}'.");

                string computed = ComputeEntryHash(prevHash, seq, ts, tool, argsSha, allowed, isError, dryRun, elapsedMs, outputBytes, redacted, thumb);
                if (!string.Equals(entryHash, computed, StringComparison.OrdinalIgnoreCase))
                    return new McpAuditVerification(false, expectedSeq - 1, expectedPrev, lineNo, $"Entry hash mismatch: expected '{computed}', found '{entryHash}'.");

                expectedPrev = computed;
                expectedSeq++;
            }
        }

        return new McpAuditVerification(true, expectedSeq - 1, expectedPrev);
    }

    internal static string ComputeEntryHash(
        string prevHash, int seq, string timestampUtc, string tool, string argsSha256,
        bool allowed, bool isError, bool dryRun, int elapsedMs, long outputBytes, bool redacted, string certThumbprint)
    {
        string canonical = string.Create(CultureInfo.InvariantCulture,
            $"{prevHash}|{seq}|{timestampUtc}|{tool}|{argsSha256}|{(allowed ? 1 : 0)}|{(isError ? 1 : 0)}|{(dryRun ? 1 : 0)}|{elapsedMs}|{outputBytes}|{(redacted ? 1 : 0)}|{certThumbprint}");
        return Sha256Hex(canonical);
    }

    public static string Sha256Hex(string text)
    {
        byte[] hash = SHA256.HashData(Utf8NoBom.GetBytes(text));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool TryGetString(JsonElement o, string name, out string value)
    {
        value = "";
        if (!o.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String) return false;
        value = el.GetString() ?? "";
        return true;
    }

    private static bool TryGetInt(JsonElement o, string name, out int value)
    {
        value = 0;
        return o.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out value);
    }

    private static bool TryGetLong(JsonElement o, string name, out long value)
    {
        value = 0;
        return o.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out value);
    }

    private static bool TryGetBool(JsonElement o, string name, out bool value)
    {
        value = false;
        if (!o.TryGetProperty(name, out var el)) return false;
        if (el.ValueKind == JsonValueKind.True) { value = true; return true; }
        if (el.ValueKind == JsonValueKind.False) { value = false; return true; }
        return false;
    }
}
