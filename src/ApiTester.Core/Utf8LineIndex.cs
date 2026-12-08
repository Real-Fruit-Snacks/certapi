using System.Text;

namespace ApiTester.Core;

/// <summary>Compact line-start byte offset index over a UTF-8 buffer, enabling O(1) viewport
/// slicing and full-buffer search over 100+ MB responses without materializing a single multi-MB
/// string or WPF FlowDocument.</summary>
public sealed class Utf8LineIndex
{
    private readonly byte[] _bytes;
    private readonly int[] _lineStarts;
    private readonly int _maxLineChars;

    public int LineCount => _lineStarts.Length;
    public int ByteLength => _bytes.Length;
    public int MaxLineChars => _maxLineChars;
    public ReadOnlyMemory<byte> Bytes => _bytes;

    private Utf8LineIndex(byte[] bytes, int[] lineStarts, int maxLineChars)
    {
        _bytes = bytes;
        _lineStarts = lineStarts;
        _maxLineChars = maxLineChars;
    }

    /// <summary>Build a line-offset index from raw UTF-8 bytes using SIMD-accelerated
    /// <see cref="ReadOnlySpan{T}.IndexOf"/> scanning.</summary>
    public static Utf8LineIndex Build(byte[] utf8Bytes)
    {
        if (utf8Bytes.Length == 0)
            return new Utf8LineIndex(Array.Empty<byte>(), new[] { 0 }, 0);

        var starts = new List<int>(Math.Min(utf8Bytes.Length / 32 + 16, 1_000_000)) { 0 };
        var span = utf8Bytes.AsSpan();
        int offset = 0;
        int maxLine = 0;
        while (offset < span.Length)
        {
            int rel = span.Slice(offset).IndexOf((byte)'\n');
            if (rel < 0)
            {
                int rem = span.Length - offset;
                if (rem > maxLine) maxLine = rem;
                break;
            }
            int lineLen = rel;
            if (lineLen > 0 && span[offset + rel - 1] == (byte)'\r') lineLen--;
            if (lineLen > maxLine) maxLine = lineLen;
            offset += rel + 1;
            if (offset < span.Length) starts.Add(offset);
        }
        return new Utf8LineIndex(utf8Bytes, starts.ToArray(), maxLine);
    }

    /// <summary>Build a line-offset index from a string (encoded to UTF-8 once).</summary>
    public static Utf8LineIndex FromString(string text) =>
        Build(string.IsNullOrEmpty(text) ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(text));

    /// <summary>Decode a single 0-based line (without trailing CR/LF), capping pathological single-line
    /// minified payloads so viewport rendering stays O(1). Never splits a UTF-8 sequence or UTF-16
    /// surrogate pair.</summary>
    public string GetLine(int lineIndex, int maxChars = 4096)
    {
        if ((uint)lineIndex >= (uint)_lineStarts.Length) return "";
        int start = _lineStarts[lineIndex];
        int end = lineIndex + 1 < _lineStarts.Length ? _lineStarts[lineIndex + 1] : _bytes.Length;
        if (end > start && _bytes[end - 1] == (byte)'\n') end--;
        if (end > start && _bytes[end - 1] == (byte)'\r') end--;
        int len = end - start;
        if (len <= 0) return "";
        bool truncatedByBytes = false;
        if (maxChars > 0)
        {
            long byteCapLong = (long)maxChars * 4;
            if (len > byteCapLong)
            {
                len = (int)byteCapLong;
                // Walk back over any trailing UTF-8 continuation bytes (10xxxxxx) so we end on a code point boundary.
                while (len > 0 && (_bytes[start + len] & 0xC0) == 0x80) len--;
                truncatedByBytes = true;
            }
        }
        string decoded = Encoding.UTF8.GetString(_bytes, start, len);
        if (maxChars > 0 && (decoded.Length > maxChars || truncatedByBytes))
        {
            int cut = Math.Min(decoded.Length, maxChars);
            if (cut > 0 && char.IsHighSurrogate(decoded[cut - 1])) cut--;
            return string.Concat(decoded.AsSpan(0, cut), " …");
        }
        return decoded;
    }

    /// <summary>Decode the full untruncated text of a single 0-based line.</summary>
    public string GetFullLine(int lineIndex) => GetLine(lineIndex, maxChars: 0);

    /// <summary>Extract a contiguous range of lines as a single string (for copy-to-clipboard).</summary>
    public string GetRange(int firstLine, int lastLineInclusive)
    {
        if (_lineStarts.Length == 0) return "";
        firstLine = Math.Clamp(firstLine, 0, _lineStarts.Length - 1);
        lastLineInclusive = Math.Clamp(lastLineInclusive, firstLine, _lineStarts.Length - 1);
        int start = _lineStarts[firstLine];
        int end = lastLineInclusive + 1 < _lineStarts.Length ? _lineStarts[lastLineInclusive + 1] : _bytes.Length;
        return Encoding.UTF8.GetString(_bytes, start, end - start);
    }

    /// <summary>Find the next occurrence of <paramref name="query"/> (case-insensitive) starting from
    /// <paramref name="fromLine"/> / <paramref name="fromColumn"/>, wrapping around the end of the
    /// buffer and back onto the prefix of <paramref name="fromLine"/>. Returns the 0-based line index
    /// and character column, or null when absent.</summary>
    public (int Line, int Column)? FindNext(string query, int fromLine, int fromColumn = 0)
    {
        if (string.IsNullOrEmpty(query) || _lineStarts.Length == 0) return null;
        int total = _lineStarts.Length;
        int startLine = Math.Clamp(fromLine, 0, total - 1);
        int clampedCol = Math.Max(0, fromColumn);

        for (int pass = 0; pass <= total; pass++)
        {
            int line = (startLine + pass) % total;
            string text = GetFullLine(line);
            if (text.Length == 0) continue;

            if (pass == 0)
            {
                if (clampedCol < text.Length)
                {
                    int idx = text.IndexOf(query, clampedCol, StringComparison.OrdinalIgnoreCase);
                    if (idx >= 0) return (line, idx);
                }
            }
            else if (pass == total)
            {
                // Wrap around back onto the starting line before clampedCol.
                if (clampedCol > 0)
                {
                    int prefixEnd = (int)Math.Min(text.Length, (long)clampedCol + query.Length - 1);
                    int idx = text.IndexOf(query, 0, prefixEnd, StringComparison.OrdinalIgnoreCase);
                    if (idx >= 0 && idx < clampedCol) return (line, idx);
                }
            }
            else
            {
                int idx = text.IndexOf(query, 0, StringComparison.OrdinalIgnoreCase);
                if (idx >= 0) return (line, idx);
            }
        }
        return null;
    }
}
