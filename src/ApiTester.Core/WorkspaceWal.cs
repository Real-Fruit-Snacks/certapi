using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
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

    private sealed class WalPathState
    {
        public readonly object Sync = new();
        public long KnownIdxBytes = -1;
        public int KnownCount = -1;
    }

    // Share one lock + O(1) index watermark per canonical WAL path so multiple WorkspaceWal instances
    // in the same process serialize cleanly; paired with a cross-process named Mutex.
    private static readonly ConcurrentDictionary<string, WalPathState> PathLocks = new(StringComparer.OrdinalIgnoreCase);

    public string WalPath { get; }
    public string IndexPath { get; }
    private readonly WalPathState _pathState;

    public WorkspaceWal(string workspacePath)
    {
        if (WorkspaceStore.IsFolder(workspacePath))
        {
            string dir = Path.GetFullPath(workspacePath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            WalPath = Path.Combine(dir, ".certapi.history.wal");
            IndexPath = Path.Combine(dir, ".certapi.history.idx");
        }
        else
        {
            string basePath = workspacePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
                ? workspacePath[..^5]
                : workspacePath;
            WalPath = basePath + ".history.wal";
            IndexPath = basePath + ".history.idx";
        }
        _pathState = PathLocks.GetOrAdd(Path.GetFullPath(WalPath), _ => new WalPathState());
    }

    public static WorkspaceWal ForWorkspace(string workspacePath) => new(workspacePath);

    /// <summary>Deterministic per-WAL cross-process named mutex identifier.</summary>
    internal static string WalLockMutexName(string walPath)
    {
        string fullPath = Path.GetFullPath(walPath);
        string canonical = OperatingSystem.IsWindows() ? fullPath.ToLowerInvariant() : fullPath;
        byte[] pathHash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        string hex = Convert.ToHexString(pathHash.AsSpan(0, 8));
        return OperatingSystem.IsWindows()
            ? @"Local\CertApiTester.WalLock." + hex
            : "CertApiTester.WalLock." + hex;
    }

    /// <summary>Executes <paramref name="action"/> while holding both the in-process path lock
    /// and the cross-process <c>WalLock</c> mutex under a single combined timeout budget.
    /// Lock hierarchy: always acquire <c>StateLock</c> before <c>WalLock</c> when both are needed.</summary>
    internal T RunWithWalLock<T>(Func<T> action, TimeSpan? timeout = null)
    {
        var wait = timeout ?? TimeSpan.FromSeconds(10);
        var sw = Stopwatch.StartNew();
        bool syncTaken = false;
        try
        {
            Monitor.TryEnter(_pathState.Sync, wait, ref syncTaken);
            if (!syncTaken)
                throw new TimeoutException($"Timed out waiting for WAL lock on '{Path.GetFullPath(WalPath)}'.");

            TimeSpan remaining = wait - sw.Elapsed;
            if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;

            return AppState.RunWithCrossProcessLock(WalPath, WalLockMutexName(WalPath), action, remaining, "WAL");
        }
        finally
        {
            if (syncTaken)
                Monitor.Exit(_pathState.Sync);
        }
    }

    /// <summary>Append a single history entry to the WAL and index in O(1) time without rewriting
    /// prior entries. Protects response bodies with DPAPI when available.</summary>
    public WalIndexEntry Append(HistoryEntry entry, ISecretProtector? protector = null) =>
        RunWithWalLock(() => AppendLocked(entry, protector ?? SecretProtection.Default));

    /// <summary>Append a single history entry in O(1) time and trigger atomic hysteresis compaction
    /// only when the index exceeds <paramref name="compactThreshold"/> entries. Returns the
    /// post-compaction <see cref="WalIndexEntry"/> (with relocated <c>WalOffset</c>) if compaction
    /// ran.</summary>
    public WalIndexEntry AppendAndMaintain(
        HistoryEntry entry,
        ISecretProtector? protector = null,
        int compactThreshold = AutoCompactThreshold,
        int keepLatest = AutoCompactKeepLatest) =>
        RunWithWalLock(() =>
        {
            var idxEntry = AppendLocked(entry, protector ?? SecretProtection.Default);
            if (compactThreshold <= 0) return idxEntry;

            // Fast path: when our in-process index watermark matches the on-disk index length,
            // we know the exact entry count in O(1) with zero index reads across the entire hysteresis window.
            if (_pathState.KnownCount >= 0 && _pathState.KnownIdxBytes >= 0)
            {
                if (_pathState.KnownCount <= compactThreshold)
                    return idxEntry;

                var index = ReadIndexLocked();
                if (index.Count > compactThreshold)
                {
                    int keep = Math.Clamp(keepLatest, 0, compactThreshold);
                    CompactLocked(index, keep, out var lastKept);
                    return keep > 0 && lastKept is not null
                        ? lastKept
                        : idxEntry with { WalOffset = -1, WalLength = 0 };
                }
                return idxEntry;
            }

            if (File.Exists(IndexPath))
            {
                long idxBytes = new FileInfo(IndexPath).Length;
                if (idxBytes > (long)compactThreshold * MinIndexRecordBytes)
                {
                    var index = ReadIndexLocked();
                    if (index.Count > compactThreshold)
                    {
                        int keep = Math.Clamp(keepLatest, 0, compactThreshold);
                        CompactLocked(index, keep, out var lastKept);
                        return keep > 0 && lastKept is not null
                            ? lastKept
                            : idxEntry with { WalOffset = -1, WalLength = 0 };
                    }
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
            NormalizeUtc(entry.Timestamp), entry.Method ?? "", RedactedUrlOf(entry), entry.StatusCode, (long)(entry.Response?.ElapsedMs ?? 0));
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

            bool watermarkAligned = _pathState.KnownCount >= 0 && idx.Position == _pathState.KnownIdxBytes;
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
                    NormalizeUtc(entry.Timestamp), entry.Method ?? "", RedactedUrlOf(entry), entry.StatusCode, (long)(entry.Response?.ElapsedMs ?? 0)));
                count++;
            }
            wal.Flush(flushToDisk: false);
            idxWriter.Flush();
            if (watermarkAligned)
            {
                _pathState.KnownIdxBytes = idx.Position;
                _pathState.KnownCount += count;
            }
            else
            {
                _pathState.KnownIdxBytes = -1;
                _pathState.KnownCount = -1;
            }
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
            _pathState.KnownIdxBytes = 0;
            _pathState.KnownCount = 0;
            return 0;
        });

    private List<WalIndexEntry> ReadIndexLocked()
    {
        if (!File.Exists(WalPath))
        {
            _pathState.KnownIdxBytes = 0;
            _pathState.KnownCount = 0;
            return new List<WalIndexEntry>();
        }
        long walLength = new FileInfo(WalPath).Length;
        if (walLength == 0)
        {
            _pathState.KnownIdxBytes = 0;
            _pathState.KnownCount = 0;
            return new List<WalIndexEntry>();
        }

        if (!File.Exists(IndexPath))
            return RebuildIndexLocked();

        var list = new List<WalIndexEntry>();
        bool needsRebuild = false;
        long idxFileLength = 0;
        try
        {
            using var fs = new FileStream(IndexPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            idxFileLength = fs.Length;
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
                // A frame orphaned by a crash (written to the WAL, never indexed) and then followed
                // by a later append leaves a gap between two index records, not an unindexed tail.
                if (offset > prevEnd && HasRecoverableFrameAfter(prevEnd, offset))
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
        if (needsRebuild)
            return RebuildIndexLocked();

        _pathState.KnownIdxBytes = idxFileLength;
        _pathState.KnownCount = list.Count;
        return list;
    }

    private bool HasRecoverableFrameAfter(long offset, long end = long.MaxValue)
    {
        try
        {
            using var wal = new FileStream(WalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            // A frame found here must also end here: before the next indexed frame, and in the file.
            long limit = Math.Min(wal.Length, end);
            if (offset < 0 || offset > limit - 8) return false;

            // Torn bytes that are not a frame stay in the file until it is compacted, so this scan
            // runs on every index read. It looks for the frame's magic a chunk at a time, rather
            // than seeking and reading a header at every byte, and only checks a frame where the
            // magic is. Chunks overlap by three bytes so a magic split between two is still found.
            Span<byte> magic = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(magic, Magic);
            byte[] chunk = new byte[64 * 1024];
            long chunkStart = offset;
            while (chunkStart <= limit - 8)
            {
                int length = (int)Math.Min(chunk.Length, limit - chunkStart);
                wal.Seek(chunkStart, SeekOrigin.Begin);
                if (!ReadExact(wal, chunk.AsSpan(0, length))) return false;
                int from = 0;
                while (from < length)
                {
                    int found = chunk.AsSpan(from, length - from).IndexOf(magic);
                    if (found < 0) break;
                    long pos = chunkStart + from + found;
                    if (pos > limit - 8) return false;
                    if (IsFrameAt(wal, pos, limit)) return true;
                    from += found + 1;
                }
                if (chunkStart + length >= limit) break;
                chunkStart += length - 3;
            }
            return false;
        }
        catch (IOException) { return false; }
    }

    /// <summary>True when a whole, readable frame starts at <paramref name="pos"/> and ends by
    /// <paramref name="limit"/>.</summary>
    private static bool IsFrameAt(FileStream wal, long pos, long limit)
    {
        Span<byte> hdr = stackalloc byte[8];
        wal.Seek(pos, SeekOrigin.Begin);
        if (!ReadExact(wal, hdr)) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(hdr) != Magic) return false;
        int len = BinaryPrimitives.ReadInt32LittleEndian(hdr[4..]);
        if (len <= 0 || len > MaxFramePayloadBytes || pos + 8 + len > limit) return false;
        byte[] payload = new byte[len];
        if (!ReadExact(wal, payload)) return false;
        try
        {
            return JsonSerializer.Deserialize(payload, WalJsonContext.Default.HistoryEntry) is not null;
        }
        catch (JsonException) { return false; /* the magic happened to appear in torn or zeroed bytes */ }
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
        SearchIndex(query, offset: 0, limit: maxResults).Items;

    /// <summary>Paginated metadata search across the binary history index (newest first) without
    /// reading WAL response bodies or invoking LSASS DPAPI. Returns the requested page plus total
    /// matched count so Studio can paginate cleanly.</summary>
    public (List<WalIndexEntry> Items, int TotalMatched) SearchIndex(string? query, int offset = 0, int limit = 50) =>
        RunWithWalLock(() =>
        {
            var index = ReadIndexLocked();
            var matches = new List<WalIndexEntry>();
            if (index.Count == 0) return (matches, 0);
            int skip = Math.Max(0, offset);
            int take = limit <= 0 ? 0 : Math.Clamp(limit, 1, 500);
            string q = (query ?? "").Trim();
            bool all = q.Length == 0;
            int total = 0;
            for (int i = index.Count - 1; i >= 0; i--)
            {
                var e = index[i];
                if (all ||
                    e.Url.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    e.Method.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    (e.StatusCode?.ToString(System.Globalization.CultureInfo.InvariantCulture).Contains(q, StringComparison.Ordinal) ?? false))
                {
                    if (total >= skip && matches.Count < take)
                        matches.Add(e);
                    total++;
                }
            }
            return (matches, total);
        });

    /// <summary>Compact the WAL atomically, keeping only the most recent <paramref name="keepLatest"/> entries.</summary>
    public int Compact(int keepLatest, ISecretProtector? protector = null) =>
        RunWithWalLock(() => CompactLocked(ReadIndexLocked(), keepLatest, out _));

    private int CompactLocked(List<WalIndexEntry> index, int keepLatest, out WalIndexEntry? lastKept)
    {
        lastKept = null;
        int keep = Math.Max(0, keepLatest);
        if (index.Count <= keep)
        {
            if (index.Count > 0) lastKept = index[^1];
            return index.Count;
        }
        int drop = index.Count - keep;
        string suffix = "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        string tmpWal = WalPath + suffix;
        string tmpIdx = IndexPath + suffix;
        int kept = 0;
        long newIdxBytes = 0;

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
                        var relocated = e with { WalOffset = newOffset };
                        WriteIndexRecord(w, relocated);
                        lastKept = relocated;
                        kept++;
                    }
                }
                dstWal.Flush(flushToDisk: false);
                w.Flush();
                newIdxBytes = dstIdx.Position;
            }

            // Remove the old index BEFORE swapping the WAL so a crash between moves triggers an
            // automatic RebuildIndex() instead of leaving stale byte offsets pointing into the
            // compacted WAL.
            if (File.Exists(IndexPath)) File.Delete(IndexPath);
            File.Move(tmpWal, WalPath, overwrite: true);
            File.Move(tmpIdx, IndexPath, overwrite: true);
            _pathState.KnownIdxBytes = newIdxBytes;
            _pathState.KnownCount = kept;
            return kept;
        }
        catch
        {
            _pathState.KnownIdxBytes = -1;
            _pathState.KnownCount = -1;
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
                                entry.Method ?? "",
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
                _pathState.KnownIdxBytes = idx.Position;
            }
            File.Move(tmpIdx, IndexPath, overwrite: true);
            _pathState.KnownCount = list.Count;
            return list;
        }
        catch
        {
            _pathState.KnownIdxBytes = -1;
            _pathState.KnownCount = -1;
            try { if (File.Exists(tmpIdx)) File.Delete(tmpIdx); } catch { }
            throw;
        }
    }

    private void AppendIndexRecord(WalIndexEntry e)
    {
        using var fs = new FileStream(IndexPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        bool aligned = _pathState.KnownCount >= 0 && fs.Position == _pathState.KnownIdxBytes;
        using var w = new BinaryWriter(fs, Encoding.UTF8, leaveOpen: true);
        WriteIndexRecord(w, e);
        w.Flush();
        if (aligned)
        {
            _pathState.KnownIdxBytes = fs.Position;
            _pathState.KnownCount++;
        }
        else
        {
            _pathState.KnownIdxBytes = -1;
            _pathState.KnownCount = -1;
        }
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
        MarkdownSecrets.RedactUrl(UrlHelper.Combine(entry.BaseUrl, entry.Url));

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
