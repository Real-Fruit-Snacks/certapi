using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

/// <summary>Compact fixed-metadata index entry for one history record in the append-only WAL,
/// allowing sub-millisecond search and O(1) paginated seeks across 100,000+ entries.</summary>
public sealed record WalIndexEntry(
    long WalOffset,
    int WalLength,
    DateTime TimestampUtc,
    string Method,
    string Url,
    int? StatusCode,
    long ElapsedMs);

[JsonSerializable(typeof(HistoryEntry))]
[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal sealed partial class WalJsonContext : JsonSerializerContext { }

/// <summary>Zero-dependency append-only write-ahead log (WAL) + compact binary index for workspace
/// history (<c>&lt;state&gt;.history.wal</c> and <c>&lt;state&gt;.history.idx</c>). Enables O(1)
/// appends, O(1) paginated reads, fast substring search, crash-safe tail recovery, and atomic
/// compaction — fully Native-AOT compatible with no native SQLite dependency.</summary>
public sealed class WorkspaceWal
{
    private const uint Magic = 0x4357414C; // "CWAL"
    private const ushort Version = 1;
    private const int MaxFramePayloadBytes = 64 * 1024 * 1024;
    private const int MaxIndexStringBytes = 65_536;
    private const int MinIndexRecordBytes = 42; // 2+8+4+8+4+8+4+4 fixed header/length bytes per record
    public const int AutoCompactThreshold = 2500;
    public const int AutoCompactKeepLatest = 2000;

    // Share one lock per canonical WAL path so multiple WorkspaceWal instances in the same process
    // serialize appends, reads, and compactions cleanly; paired with a cross-process named Mutex.
    private static readonly ConcurrentDictionary<string, object> PathLocks = new(StringComparer.OrdinalIgnoreCase);

    public string WalPath { get; }
    public string IndexPath { get; }
    private readonly object _sync;

    public WorkspaceWal(string workspacePath)
    {
        string basePath = workspacePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
            ? workspacePath[..^5]
            : workspacePath;
        WalPath = basePath + ".history.wal";
        IndexPath = basePath + ".history.idx";
        _sync = PathLocks.GetOrAdd(Path.GetFullPath(WalPath), _ => new object());
    }

    public static WorkspaceWal ForWorkspace(string workspacePath) => new(workspacePath);

    /// <summary>Deterministic per-WAL cross-process named mutex identifier.</summary>
    internal static string WalLockMutexName(string walPath)
    {
        string fullPath = Path.GetFullPath(walPath);
        byte[] pathHash = SHA256.HashData(Encoding.UTF8.GetBytes(fullPath.ToLowerInvariant()));
        return @"Local\CertApiTester.WalLock." + Convert.ToHexString(pathHash.AsSpan(0, 8));
    }

    /// <summary>Executes <paramref name="action"/> while holding both the in-process path lock
    /// and the cross-process <c>WalLock</c> mutex. Lock hierarchy: always acquire <c>StateLock</c>
    /// before <c>WalLock</c> when both are needed.</summary>
    internal T RunWithWalLock<T>(Func<T> action, TimeSpan? timeout = null)
    {
        lock (_sync)
        {
            using var mutex = new Mutex(initiallyOwned: false, name: WalLockMutexName(WalPath));
            bool acquired = false;
            try
            {
                var wait = timeout ?? TimeSpan.FromSeconds(10);
                try { acquired = mutex.WaitOne(wait); }
                catch (AbandonedMutexException) { acquired = true; }
                if (!acquired)
                    throw new TimeoutException($"Timed out waiting for WAL lock on '{Path.GetFullPath(WalPath)}'.");
                return action();
            }
            finally
            {
                if (acquired)
                {
                    try { mutex.ReleaseMutex(); } catch { }
                }
            }
        }
    }

    /// <summary>Append a single history entry to the WAL and index in O(1) time without rewriting
    /// prior entries. Protects response bodies with DPAPI when available.</summary>
    public WalIndexEntry Append(HistoryEntry entry, ISecretProtector? protector = null) =>
        RunWithWalLock(() => AppendLocked(entry, protector ?? SecretProtection.Default));

    /// <summary>Append a single history entry in O(1) time and trigger atomic hysteresis compaction
    /// only when the index exceeds <paramref name="compactThreshold"/> entries.</summary>
    public WalIndexEntry AppendAndMaintain(
        HistoryEntry entry,
        ISecretProtector? protector = null,
        int compactThreshold = AutoCompactThreshold,
        int keepLatest = AutoCompactKeepLatest) =>
        RunWithWalLock(() =>
        {
            var idxEntry = AppendLocked(entry, protector ?? SecretProtection.Default);
            if (compactThreshold > 0 && File.Exists(IndexPath))
            {
                long idxBytes = new FileInfo(IndexPath).Length;
                if (idxBytes > (long)compactThreshold * MinIndexRecordBytes)
                {
                    var index = ReadIndexLocked();
                    if (index.Count > compactThreshold)
                        CompactLocked(Math.Clamp(keepLatest, 0, compactThreshold));
                }
            }
            return idxEntry;
        });

    private WalIndexEntry AppendLocked(HistoryEntry entry, ISecretProtector protector)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(WalPath)) ?? ".");
        var toStore = ProtectEntry(entry, protector);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(toStore, WalJsonContext.Default.HistoryEntry);

        long offset;
        using (var wal = new FileStream(WalPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
        {
            offset = wal.Position;
            Span<byte> frame = stackalloc byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(frame, Magic);
            BinaryPrimitives.WriteInt32LittleEndian(frame[4..], payload.Length);
            wal.Write(frame);
            wal.Write(payload);
            wal.Flush(flushToDisk: false);
        }

        var idxEntry = new WalIndexEntry(
            offset, payload.Length + 8,
            NormalizeUtc(entry.Timestamp), entry.Method, RedactedUrlOf(entry), entry.StatusCode, (long)(entry.Response?.ElapsedMs ?? 0));
        AppendIndexRecord(idxEntry);
        return idxEntry;
    }

    /// <summary>Append a batch of entries (e.g. migrating legacy <c>state.json</c> history).</summary>
    public int AppendBatch(IEnumerable<HistoryEntry> entries, ISecretProtector? protector = null) =>
        RunWithWalLock(() =>
        {
            var prot = protector ?? SecretProtection.Default;
            int count = 0;
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(WalPath)) ?? ".");
            using var wal = new FileStream(WalPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            using var idx = new FileStream(IndexPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            using var idxWriter = new BinaryWriter(idx, Encoding.UTF8, leaveOpen: true);

            Span<byte> frame = stackalloc byte[8];
            foreach (var entry in entries)
            {
                var toStore = ProtectEntry(entry, prot);
                byte[] payload = JsonSerializer.SerializeToUtf8Bytes(toStore, WalJsonContext.Default.HistoryEntry);
                long offset = wal.Position;
                BinaryPrimitives.WriteUInt32LittleEndian(frame, Magic);
                BinaryPrimitives.WriteInt32LittleEndian(frame[4..], payload.Length);
                wal.Write(frame);
                wal.Write(payload);
                WriteIndexRecord(idxWriter, new WalIndexEntry(
                    offset, payload.Length + 8,
                    NormalizeUtc(entry.Timestamp), entry.Method, RedactedUrlOf(entry), entry.StatusCode, (long)(entry.Response?.ElapsedMs ?? 0)));
                count++;
            }
            wal.Flush(flushToDisk: false);
            idxWriter.Flush();
            return count;
        });

    /// <summary>Load all compact index records in chronological order (newest last). If the index
    /// is missing, corrupt, truncated, or behind the WAL tail (e.g. crash between WAL and index
    /// writes), rebuilds or catches up automatically from the WAL.</summary>
    public List<WalIndexEntry> ReadIndex() =>
        RunWithWalLock(ReadIndexLocked);

    /// <summary>Read only the most recent <paramref name="take"/> compact index records (newest first),
    /// skipping <paramref name="skip"/> newest entries, without reading WAL frames or invoking LSASS DPAPI.</summary>
    public List<WalIndexEntry> ReadRecentIndex(int take, int skip = 0) =>
        RunWithWalLock(() =>
        {
            var result = new List<WalIndexEntry>();
            if (take <= 0) return result;
            var index = ReadIndexLocked();
            if (index.Count == 0) return result;
            int start = index.Count - 1 - Math.Max(0, skip);
            for (int i = start; i >= 0 && result.Count < take; i--)
                result.Add(index[i]);
            return result;
        });

    /// <summary>Atomically clear WAL history by deleting the index file first, then the WAL file.</summary>
    public void Clear() =>
        RunWithWalLock(() =>
        {
            if (File.Exists(IndexPath)) File.Delete(IndexPath);
            if (File.Exists(WalPath)) File.Delete(WalPath);
            return 0;
        });

    private List<WalIndexEntry> ReadIndexLocked()
    {
        if (!File.Exists(WalPath)) return new List<WalIndexEntry>();
        long walLength = new FileInfo(WalPath).Length;
        if (walLength == 0) return new List<WalIndexEntry>();

        if (!File.Exists(IndexPath))
            return RebuildIndexLocked();

        var list = new List<WalIndexEntry>();
        bool needsRebuild = false;
        try
        {
            using var fs = new FileStream(IndexPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new BinaryReader(fs, Encoding.UTF8, leaveOpen: false);
            long prevEnd = 0;
            while (fs.Position < fs.Length)
            {
                ushort ver = r.ReadUInt16();
                if (ver != Version) { needsRebuild = true; break; }
                long offset = r.ReadInt64();
                int len = r.ReadInt32();
                long ticks = r.ReadInt64();
                int status = r.ReadInt32();
                long elapsed = r.ReadInt64();
                string method = ReadBoundedString(r, fs);
                string url = MarkdownSecrets.RedactUrl(ReadBoundedString(r, fs));

                if (offset < prevEnd || len <= 8 || offset > walLength - len)
                {
                    needsRebuild = true;
                    break;
                }
                if (ticks < DateTime.MinValue.Ticks || ticks > DateTime.MaxValue.Ticks)
                {
                    needsRebuild = true;
                    break;
                }

                prevEnd = offset + len;
                list.Add(new WalIndexEntry(
                    offset, len,
                    new DateTime(ticks, DateTimeKind.Utc),
                    method, url, status < 0 ? null : status, elapsed));
            }

            // Detect unindexed WAL tail (e.g. crash between WAL append and index append) only if
            // the tail actually contains a CWAL frame header (ignoring torn trailing garbage).
            if (!needsRebuild && (list.Count == 0 || (prevEnd < walLength && HasRecoverableFrameAfter(prevEnd))))
                needsRebuild = true;
        }
        catch (Exception ex) when (ex is EndOfStreamException or IOException or FormatException
                                       or ArgumentOutOfRangeException or InvalidDataException)
        {
            needsRebuild = true;
        }

        // Rebuild strictly AFTER the FileStream on IndexPath is closed so Windows File.Move succeeds.
        return needsRebuild ? RebuildIndexLocked() : list;
    }

    private bool HasRecoverableFrameAfter(long offset)
    {
        try
        {
            using var wal = new FileStream(WalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (offset < 0 || offset > wal.Length - 8) return false;
            wal.Seek(offset, SeekOrigin.Begin);
            Span<byte> hdr = stackalloc byte[8];
            while (wal.Position <= wal.Length - 8)
            {
                long pos = wal.Position;
                if (!ReadExact(wal, hdr)) return false;
                uint magic = BinaryPrimitives.ReadUInt32LittleEndian(hdr);
                int len = BinaryPrimitives.ReadInt32LittleEndian(hdr[4..]);
                if (magic == Magic && len > 0 && len <= MaxFramePayloadBytes && pos <= wal.Length - 8 - len)
                {
                    byte[] payload = new byte[len];
                    if (ReadExact(wal, payload))
                    {
                        try
                        {
                            if (JsonSerializer.Deserialize(payload, WalJsonContext.Default.HistoryEntry) is not null)
                                return true;
                        }
                        catch (JsonException) { /* header happened to match torn/zeroed payload; keep scanning */ }
                    }
                }
                wal.Seek(pos + 1, SeekOrigin.Begin);
            }
            return false;
        }
        catch (IOException) { return false; }
    }

    /// <summary>Read one history entry directly by its WAL byte offset in O(1) disk seek. Returns
    /// null cleanly if the offset or frame is missing or corrupt.</summary>
    public HistoryEntry? ReadAt(long offset, ISecretProtector? protector = null) =>
        RunWithWalLock(() => ReadAtLocked(offset, protector ?? SecretProtection.Default));

    private HistoryEntry? ReadAtLocked(long offset, ISecretProtector protector)
    {
        if (!File.Exists(WalPath) || offset < 0) return null;
        try
        {
            using var fs = new FileStream(WalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (offset > fs.Length - 8) return null;
            fs.Seek(offset, SeekOrigin.Begin);
            Span<byte> header = stackalloc byte[8];
            if (!ReadExact(fs, header)) return null;
            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != Magic) return null;
            int payloadLen = BinaryPrimitives.ReadInt32LittleEndian(header[4..]);
            if (payloadLen <= 0 || payloadLen > MaxFramePayloadBytes || offset > fs.Length - 8 - payloadLen) return null;
            byte[] payload = new byte[payloadLen];
            if (!ReadExact(fs, payload)) return null;
            var entry = JsonSerializer.Deserialize(payload, WalJsonContext.Default.HistoryEntry);
            return entry is null ? null : UnprotectEntry(entry, protector);
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            return null;
        }
    }

    /// <summary>Read the most recent <paramref name="take"/> history entries (newest first),
    /// skipping <paramref name="skip"/> newest entries, in O(<paramref name="take"/>) seeks.</summary>
    public List<HistoryEntry> ReadRecent(int take, int skip = 0, ISecretProtector? protector = null) =>
        RunWithWalLock(() =>
        {
            var index = ReadIndexLocked();
            var result = new List<HistoryEntry>();
            if (index.Count == 0 || take <= 0) return result;
            int start = index.Count - 1 - Math.Max(0, skip);
            var prot = protector ?? SecretProtection.Default;
            for (int i = start; i >= 0 && result.Count < take; i--)
            {
                if (ReadAtLocked(index[i].WalOffset, prot) is { } e)
                    result.Add(e);
            }
            return result;
        });

    /// <summary>Fast metadata search across the entire index (newest first), without deserializing
    /// any WAL response bodies.</summary>
    public List<WalIndexEntry> Search(string query, int maxResults = 100) =>
        RunWithWalLock(() =>
        {
            var index = ReadIndexLocked();
            var matches = new List<WalIndexEntry>();
            if (index.Count == 0 || maxResults <= 0) return matches;
            bool all = string.IsNullOrWhiteSpace(query);
            for (int i = index.Count - 1; i >= 0 && matches.Count < maxResults; i--)
            {
                var e = index[i];
                if (all ||
                    e.Url.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    e.Method.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    (e.StatusCode?.ToString().Contains(query, StringComparison.Ordinal) ?? false))
                {
                    matches.Add(e);
                }
            }
            return matches;
        });

    /// <summary>Compact the WAL atomically, keeping only the most recent <paramref name="keepLatest"/> entries.</summary>
    public int Compact(int keepLatest, ISecretProtector? protector = null) =>
        RunWithWalLock(() => CompactLocked(keepLatest));

    private int CompactLocked(int keepLatest)
    {
        var index = ReadIndexLocked();
        if (index.Count <= keepLatest) return index.Count;
        int drop = index.Count - Math.Max(0, keepLatest);
        string suffix = "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        string tmpWal = WalPath + suffix;
        string tmpIdx = IndexPath + suffix;
        int kept = 0;

        try
        {
            using (var src = new FileStream(WalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var dstWal = new FileStream(tmpWal, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var dstIdx = new FileStream(tmpIdx, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var w = new BinaryWriter(dstIdx, Encoding.UTF8, leaveOpen: true))
            {
                byte[] copyBuf = new byte[65_536];
                for (int i = drop; i < index.Count; i++)
                {
                    var e = index[i];
                    if (e.WalOffset < 0 || e.WalLength <= 8 || e.WalOffset + e.WalLength > src.Length) continue;
                    src.Seek(e.WalOffset, SeekOrigin.Begin);
                    long newOffset = dstWal.Position;
                    int rem = e.WalLength;
                    while (rem > 0)
                    {
                        int n = src.Read(copyBuf, 0, Math.Min(rem, copyBuf.Length));
                        if (n == 0) break;
                        dstWal.Write(copyBuf, 0, n);
                        rem -= n;
                    }
                    if (rem == 0)
                    {
                        WriteIndexRecord(w, e with { WalOffset = newOffset });
                        kept++;
                    }
                }
                dstWal.Flush(flushToDisk: false);
                w.Flush();
            }

            // Remove the old index BEFORE swapping the WAL so a crash between moves triggers an
            // automatic RebuildIndex() instead of leaving stale byte offsets pointing into the
            // compacted WAL.
            if (File.Exists(IndexPath)) File.Delete(IndexPath);
            File.Move(tmpWal, WalPath, overwrite: true);
            File.Move(tmpIdx, IndexPath, overwrite: true);
            return kept;
        }
        catch
        {
            try { if (File.Exists(tmpWal)) File.Delete(tmpWal); } catch { }
            try { if (File.Exists(tmpIdx)) File.Delete(tmpIdx); } catch { }
            throw;
        }
    }

    private List<WalIndexEntry> RebuildIndexLocked()
    {
        var list = new List<WalIndexEntry>();
        if (!File.Exists(WalPath)) return list;
        string tmpIdx = IndexPath + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            using (var wal = new FileStream(WalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var idx = new FileStream(tmpIdx, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var w = new BinaryWriter(idx, Encoding.UTF8, leaveOpen: true))
            {
                Span<byte> hdr = stackalloc byte[8];
                while (wal.Position + 8 <= wal.Length)
                {
                    long offset = wal.Position;
                    if (!ReadExact(wal, hdr)) break;
                    uint magic = BinaryPrimitives.ReadUInt32LittleEndian(hdr);
                    int len = BinaryPrimitives.ReadInt32LittleEndian(hdr[4..]);

                    if (magic != Magic || len <= 0 || len > MaxFramePayloadBytes || offset + 8 + len > wal.Length)
                    {
                        // Torn/corrupt frame: advance 1 byte and scan forward for the next valid CWAL
                        // magic header so subsequent intact records are recovered instead of lost.
                        wal.Seek(offset + 1, SeekOrigin.Begin);
                        continue;
                    }

                    byte[] payload = new byte[len];
                    if (!ReadExact(wal, payload)) break;
                    try
                    {
                        var entry = JsonSerializer.Deserialize(payload, WalJsonContext.Default.HistoryEntry);
                        if (entry is not null)
                        {
                            var rec = new WalIndexEntry(
                                offset, len + 8,
                                NormalizeUtc(entry.Timestamp),
                                entry.Method,
                                RedactedUrlOf(entry),
                                entry.StatusCode,
                                (long)(entry.Response?.ElapsedMs ?? 0));
                            list.Add(rec);
                            WriteIndexRecord(w, rec);
                            continue;
                        }
                    }
                    catch (JsonException) { }

                    // Payload was not valid JSON (possible false magic inside corrupt region): scan forward.
                    wal.Seek(offset + 1, SeekOrigin.Begin);
                }
                w.Flush();
            }
            File.Move(tmpIdx, IndexPath, overwrite: true);
            return list;
        }
        catch
        {
            try { if (File.Exists(tmpIdx)) File.Delete(tmpIdx); } catch { }
            throw;
        }
    }

    private void AppendIndexRecord(WalIndexEntry e)
    {
        using var fs = new FileStream(IndexPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        using var w = new BinaryWriter(fs, Encoding.UTF8, leaveOpen: true);
        WriteIndexRecord(w, e);
        w.Flush();
    }

    private static void WriteIndexRecord(BinaryWriter w, WalIndexEntry e)
    {
        w.Write(Version);
        w.Write(e.WalOffset);
        w.Write(e.WalLength);
        w.Write(NormalizeUtc(e.TimestampUtc).Ticks);
        w.Write(e.StatusCode ?? -1);
        w.Write(e.ElapsedMs);
        WriteBoundedString(w, e.Method ?? "");
        WriteBoundedString(w, e.Url ?? "");
    }

    private static void WriteBoundedString(BinaryWriter w, string value)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(value);
        if (utf8.Length > MaxIndexStringBytes)
        {
            int len = MaxIndexStringBytes;
            while (len > 0 && (utf8[len] & 0xC0) == 0x80) len--;
            w.Write(len);
            w.Write(utf8, 0, len);
            return;
        }
        w.Write(utf8.Length);
        w.Write(utf8);
    }

    private static string ReadBoundedString(BinaryReader r, Stream fs)
    {
        int byteLen = r.ReadInt32();
        if (byteLen < 0 || byteLen > MaxIndexStringBytes || fs.Position + byteLen > fs.Length)
            throw new InvalidDataException($"Invalid index string length: {byteLen}");
        if (byteLen == 0) return "";
        byte[] buf = r.ReadBytes(byteLen);
        if (buf.Length != byteLen) throw new EndOfStreamException();
        return Encoding.UTF8.GetString(buf);
    }

    private static bool ReadExact(Stream s, Span<byte> target)
    {
        int total = 0;
        while (total < target.Length)
        {
            int n = s.Read(target[total..]);
            if (n == 0) return false;
            total += n;
        }
        return true;
    }

    private static DateTime NormalizeUtc(DateTime dt) => dt.Kind switch
    {
        DateTimeKind.Utc => dt,
        DateTimeKind.Local => dt.ToUniversalTime(),
        _ => DateTime.SpecifyKind(dt, DateTimeKind.Utc)
    };

    private static string RedactedUrlOf(HistoryEntry entry) =>
        MarkdownSecrets.RedactUrl(EffectiveUrlOf(entry));

    private static string EffectiveUrlOf(HistoryEntry entry) =>
        string.IsNullOrEmpty(entry.BaseUrl) || entry.Url.Contains("://", StringComparison.Ordinal)
            ? entry.Url
            : entry.BaseUrl.TrimEnd('/') + (entry.Url.StartsWith('/') ? entry.Url : "/" + entry.Url);

    private static HistoryEntry ProtectEntry(HistoryEntry entry, ISecretProtector protector)
    {
        var wrap = new AppState { History = new List<HistoryEntry> { entry } };
        var clone = wrap.SnapshotForSave();
        StateSecrets.Protect(clone, protector);
        return clone.History[0];
    }

    private static HistoryEntry UnprotectEntry(HistoryEntry entry, ISecretProtector protector)
    {
        var wrap = new AppState { SchemaVersion = AppState.CurrentSchemaVersion, History = new List<HistoryEntry> { entry } };
        StateSecrets.Unprotect(wrap, protector, new List<string>());
        return wrap.History[0];
    }
}
