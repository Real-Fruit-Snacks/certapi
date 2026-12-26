using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Text.Unicode;

namespace ApiTester.Core;

/// <summary>How an incoming request matched the recorded session.</summary>
public enum ReplayMatch { None, Exact, Path }

public sealed record RecordedResponse(
    int Status, string? StatusText,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    byte[] Body, string? ContentType);

public sealed record HarReplayOptions
{
    /// <summary>Match the query string too, not just method+path. Default true; falling back to a
    /// path-only match when no query match exists.</summary>
    public bool MatchQuery { get; init; } = true;
    /// <summary>Serve repeated calls to the same route in recorded order, then repeat the last one.
    /// Default true — a session that polled an endpoint replays its sequence.</summary>
    public bool SequentialRepeats { get; init; } = true;
    /// <summary>Status for a request that matches nothing. Default 404.</summary>
    public int NoMatchStatus { get; init; } = 404;
}

/// <summary>Serves a captured HAR back as recorded responses. Pure logic — no sockets; thread-safe,
/// because MockServer calls Match from concurrent connection handlers.</summary>
public sealed class HarReplaySource
{
    private sealed class Bucket
    {
        public readonly List<RecordedResponse> Items = new();
        public int Cursor;
    }

    private readonly object _lock = new();
    private readonly Dictionary<(string Method, string Path, string Query), Bucket> _exact = new();
    private readonly Dictionary<(string Method, string Path), Bucket> _byPath = new();

    public int Count { get; }
    public HarReplayOptions Options { get; }

    public HarReplaySource(Har har, HarReplayOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(har);
        Options = options ?? new HarReplayOptions();

        int count = 0;
        foreach (var entry in har.Log.Entries)
        {
            // A request that was blocked or cancelled is recorded with status 0: it has no answer to give.
            if (entry.Response.Status < 100) continue;
            var (path, rawQuery) = SplitUrl(entry.Request.Url);
            string method = NormalizeMethod(entry.Request.Method);
            // The address first: some recordings list the query's values decoded, others as they were sent.
            string normalizedQuery = NormalizeQuery(rawQuery.Length > 0
                ? QueryString.Parse(rawQuery)
                : entry.Request.QueryString.Select(q => new KeyValuePair<string, string>(q.Name, q.Value)));

            var recorded = BuildRecordedResponse(entry.Response);

            GetOrAdd(_exact, (method, path, normalizedQuery)).Items.Add(recorded);
            GetOrAdd(_byPath, (method, path)).Items.Add(recorded);
            count++;
        }
        Count = count;
    }

    /// <summary>The recorded response for this request, or null when nothing matches.</summary>
    public RecordedResponse? Match(string method, string pathAndQuery) => Match(method, pathAndQuery, out _);

    /// <summary>As <see cref="Match(string,string)"/>, also reporting how it matched — the mock's
    /// per-request log line says exact-match, path-match, or miss.</summary>
    public RecordedResponse? Match(string method, string pathAndQuery, out ReplayMatch kind)
    {
        string normalizedMethod = NormalizeMethod(method);
        var (path, rawQuery) = SplitUrl(pathAndQuery ?? "");
        string normalizedQuery = NormalizeQuery(QueryString.Parse(rawQuery));

        if (Options.MatchQuery && _exact.TryGetValue((normalizedMethod, path, normalizedQuery), out var exactBucket))
        {
            kind = ReplayMatch.Exact;
            return Serve(exactBucket);
        }

        if (_byPath.TryGetValue((normalizedMethod, path), out var pathBucket))
        {
            kind = ReplayMatch.Path;
            return Serve(pathBucket);
        }

        kind = ReplayMatch.None;
        return null;
    }

    private RecordedResponse Serve(Bucket bucket)
    {
        lock (_lock)
        {
            if (!Options.SequentialRepeats) return bucket.Items[0];
            var item = bucket.Items[bucket.Cursor];
            if (bucket.Cursor < bucket.Items.Count - 1) bucket.Cursor++;
            return item;
        }
    }

    private static TBucket GetOrAdd<TKey, TBucket>(Dictionary<TKey, TBucket> dict, TKey key) where TKey : notnull where TBucket : new()
    {
        if (!dict.TryGetValue(key, out var bucket))
        {
            bucket = new TBucket();
            dict[key] = bucket;
        }
        return bucket;
    }

    /// <summary>The recorded address and the one asked for both go through <see cref="Uri"/>, which writes
    /// a path in one way only (<c>%7E</c> as <c>~</c>, no dot segments), so the same request matches itself.</summary>
    private static (string Path, string RawQuery) SplitUrl(string url)
    {
        url ??= "";
        if (url.StartsWith('/')) url = "http://localhost" + url;
        string path, rawQuery;
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && !uri.IsFile)
        {
            path = uri.AbsolutePath;
            rawQuery = uri.Query.StartsWith('?') ? uri.Query[1..] : uri.Query;
        }
        else
        {
            (path, rawQuery) = QueryString.Split(url);
        }
        return (string.IsNullOrEmpty(path) ? "/" : path, rawQuery);
    }

    private static string NormalizeMethod(string? method) =>
        string.IsNullOrWhiteSpace(method) ? "GET" : method.ToUpperInvariant();

    private static string NormalizeQuery(IEnumerable<KeyValuePair<string, string>> pairs)
    {
        var ordered = pairs
            .OrderBy(p => p.Key, StringComparer.Ordinal)
            .ThenBy(p => p.Value, StringComparer.Ordinal)
            .Select(p => $"{p.Key}={p.Value}");
        return string.Join("&", ordered);
    }

    private static readonly string[] ExcludedHeaders = { "Transfer-Encoding", "Connection", "Content-Length" };

    private static RecordedResponse BuildRecordedResponse(HarResponse response)
    {
        var headers = response.Headers
            .Where(h => !h.Name.StartsWith(':') &&
                        !ExcludedHeaders.Any(e => string.Equals(e, h.Name, StringComparison.OrdinalIgnoreCase)))
            .Select(h => new KeyValuePair<string, string>(h.Name, h.Value))
            .ToList();

        byte[] body;
        if (string.Equals(response.Content.Encoding, "base64", StringComparison.OrdinalIgnoreCase))
        {
            try { body = string.IsNullOrEmpty(response.Content.Text) ? Array.Empty<byte>() : Convert.FromBase64String(response.Content.Text); }
            catch (FormatException) { body = Array.Empty<byte>(); }
        }
        else
        {
            // Read with the charset of the header that is sent beside it.
            body = string.IsNullOrEmpty(response.Content.Text) ? Array.Empty<byte>() : ResponseCharset.FromText(response.Content.Text,
                headers.FirstOrDefault(h => string.Equals(h.Key, "Content-Type", StringComparison.OrdinalIgnoreCase)).Value ?? response.Content.MimeType);
        }
        // The header stays only with bytes that are in that encoding. Text is a decoded body, and so is
        // some base64: browsers save a picture or a font that way. A body left out (too large to keep)
        // has nothing to decode either.
        bool text = !string.Equals(response.Content.Encoding, "base64", StringComparison.OrdinalIgnoreCase);
        if (text || RecordedBody.EncodingOf(headers) is not { } encoding || !RecordedBody.IsEncoded(body, encoding))
            headers.RemoveAll(h => string.Equals(h.Key, "Content-Encoding", StringComparison.OrdinalIgnoreCase));

        string? contentType = !string.IsNullOrEmpty(response.Content.MimeType)
            ? response.Content.MimeType
            : headers.FirstOrDefault(h => string.Equals(h.Key, "Content-Type", StringComparison.OrdinalIgnoreCase)).Value;

        return new RecordedResponse(
            response.Status,
            string.IsNullOrEmpty(response.StatusText) ? null : response.StatusText,
            headers,
            body,
            string.IsNullOrEmpty(contentType) ? null : contentType);
    }
}

/// <summary>The bytes of a recorded body next to its Content-Encoding header. Some recordings hold them
/// as they were sent, others decoded, and both keep the header, so only the bytes can tell.</summary>
internal static class RecordedBody
{
    private const int MaxDecodedBytes = 64 * 1024 * 1024;

    /// <summary>The encodings of a body in the order they were applied, by all of its Content-Encoding headers,
    /// or null when there is none. <c>identity</c> is the name for none.</summary>
    public static string? EncodingOf(IEnumerable<KeyValuePair<string, string>> headers)
    {
        string all = string.Join(", ", headers.Where(h => string.Equals(h.Key, "Content-Encoding", StringComparison.OrdinalIgnoreCase))
            .SelectMany(h => (h.Value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            .Where(c => !c.Equals("identity", StringComparison.OrdinalIgnoreCase)));
        return all.Length == 0 ? null : all;
    }

    /// <summary>Whether the bytes are in the encoding the header names.</summary>
    public static bool IsEncoded(byte[] body, string contentEncoding)
    {
        // With several, the last one named is the outermost.
        string outer = contentEncoding[(contentEncoding.LastIndexOf(',') + 1)..].Trim().ToLowerInvariant();
        // Zstandard is not decoded here, but its first four bytes are always the same.
        if (outer == "zstd") return body is [0x28, 0xB5, 0x2F, 0xFD, ..];
        return body.Length > 0 && Read(body, outer, null, MaxDecodedBytes, out _);
    }

    /// <summary>The bytes without that encoding, or null when they are not in it, when it is one that is
    /// not decoded here, or when they decode to more than is kept.</summary>
    public static byte[]? Decode(byte[] body, string contentEncoding) => Decode(body, contentEncoding, MaxDecodedBytes, out _);

    /// <param name="whole">Whether every byte was decoded: the data has its end, and nothing comes after it.</param>
    private static byte[]? Decode(byte[] body, string contentEncoding, long most, out bool whole)
    {
        whole = true;
        string[] codings = contentEncoding.Split(',');
        for (int i = codings.Length - 1; i >= 0; i--)
        {
            using var decoded = new MemoryStream();
            if (body.Length == 0 || !Read(body, codings[i].Trim().ToLowerInvariant(), decoded, most, out bool all)) return null;
            whole &= all;
            body = decoded.ToArray();
        }
        return body;
    }

    /// <summary>The body as it can be searched for credentials, for a recording that leaves them out: without
    /// its compression when there is one in it, and otherwise as it was sent.</summary>
    /// <param name="Plain">Whether the compression is off, and the header that names it no longer true.</param>
    /// <param name="Unread">The encoding, when it is not read here and the body may hold credentials.</param>
    public readonly record struct Searchable(byte[] Body, bool Plain, string? Unread);

    /// <summary>Takes the compression off a body.</summary>
    /// <param name="keep">Whether a body without a credential keeps its compression.</param>
    /// <param name="most">How many bytes it may have without it.</param>
    public static Searchable Uncover(byte[] body, string? contentEncoding, string? contentType, bool keep = true, long most = MaxDecodedBytes)
    {
        if (body.Length == 0 || contentEncoding is not { } encoding) return new(body, false, null);
        if (Decode(body, encoding, Math.Min(most, MaxDecodedBytes), out bool whole) is { } decoded && whole)
            return keep && ReferenceEquals(HarWriter.RedactBytes(decoded, contentType), decoded) ? new(body, false, null) : new(decoded, true, null);
        // Text after all, whatever the header says: it is redacted as such.
        return new(body, false, Utf8.IsValid(body) || IsMedia(contentType) ? null : encoding);
    }

    /// <summary>Whether a body of this type is a picture or the like, which holds no credentials.</summary>
    public static bool IsMedia(string? contentType) =>
        contentType?.TrimStart() is { } type && Array.Exists(MediaTypes, t => type.StartsWith(t, StringComparison.OrdinalIgnoreCase));

    private static readonly string[] MediaTypes = ["image/", "audio/", "video/", "font/", "application/font", "application/pdf", "application/zip"];

    private static bool Read(byte[] body, string coding, MemoryStream? decoded, long most, out bool whole)
    {
        whole = true;
        switch (coding)
        {
            case "gzip" or "x-gzip":
                if (!ReadStream(new GZipStream(new MemoryStream(body), CompressionMode.Decompress), decoded, most)) return false;
                // It ends with the length of what is in it. A stream that is cut off is no error in .NET.
                whole = body.Length >= 18 && BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(^4)) == decoded?.Length;
                return true;
            case "deflate":
                // Some servers send bare deflate data under this name, without the zlib header it calls for.
                var fed = new Fed(body);
                if (!ReadStream(new ZLibStream(fed, CompressionMode.Decompress, leaveOpen: true), decoded, most) &&
                    !ReadStream(new DeflateStream(fed = new Fed(body), CompressionMode.Decompress, leaveOpen: true), decoded, most)) return false;
                whole = fed.Position == body.Length && !fed.Short;
                return true;
            case "br": return ReadBrotli(body, decoded, most);
            default: return false;
        }
    }

    /// <summary>Gives the end of a body byte by byte, so that its position says where the data in it ends.</summary>
    private sealed class Fed(byte[] body) : MemoryStream(body)
    {
        /// <summary>Whether more was asked for than there is.</summary>
        public bool Short;

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = base.Read(buffer, offset, Length - Position > count ? count : Math.Min(count, 1));
            Short |= read == 0 && count > 0;
            return read;
        }
    }

    private static bool ReadStream(Stream decoder, MemoryStream? decoded, long most)
    {
        decoded?.SetLength(0);
        using (decoder)
        {
            var chunk = new byte[81920];
            long total = 0;
            try
            {
                for (int read; (read = decoder.Read(chunk, 0, chunk.Length)) > 0;)
                {
                    decoded?.Write(chunk, 0, read);
                    // Enough to know the encoding, and too much to keep.
                    if ((total += read) > most) return decoded is null;
                }
                return true;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException) { return false; }
        }
    }

    /// <summary>Brotli data has no signature, and one body in eight of any other kind starts like it, so
    /// it counts only when it is complete to the last byte.</summary>
    private static bool ReadBrotli(byte[] body, MemoryStream? decoded, long most)
    {
        var decoder = new BrotliDecoder();
        try
        {
            var chunk = new byte[81920];
            int at = 0;
            long total = 0;
            while (true)
            {
                var status = decoder.Decompress(body.AsSpan(at), chunk, out int consumed, out int written);
                at += consumed;
                decoded?.Write(chunk, 0, written);
                if (status == OperationStatus.Done ? at != body.Length : status != OperationStatus.DestinationTooSmall) return false;
                if ((total += written) > most) return decoded is null;
                if (status == OperationStatus.Done) return true;
            }
        }
        finally { decoder.Dispose(); }
    }
}
