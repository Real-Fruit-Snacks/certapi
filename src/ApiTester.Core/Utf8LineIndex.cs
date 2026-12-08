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
    /// minified payloads so viewport rendering stays O(1).</summary>
    public string GetLine(int lineIndex, int maxChars = 4096)
    {
        if ((uint)lineIndex >= (uint)_lineStarts.Length) return "";
        int start = _lineStarts[lineIndex];
        int end = lineIndex + 1 < _lineStarts.Length ? _lineStarts[lineIndex + 1] : _bytes.Length;
        if (end > start && _bytes[end - 1] == (byte)'\n') end--;
        if (end > start && _bytes[end - 1] == (byte)'\r') end--;
        int len = end - start;
        if (len <= 0) return "";
        bool truncated = len > maxChars * 4;
        if (truncated) len = Math.Min(len, maxChars * 4);
        string decoded = Encoding.UTF8.GetString(_bytes, start, len);
        if (decoded.Length > maxChars)
            return string.Concat(decoded.AsSpan(0, maxChars), " …");
        return decoded;
    }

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
    /// <paramref name="fromLine"/>, wrapping around the end of the buffer. Returns the 0-based line
    /// index and character column, or null when absent.</summary>
    public (int Line, int Column)? FindNext(string query, int fromLine, int fromColumn = 0)
    {
        if (string.IsNullOrEmpty(query) || _lineStarts.Length == 0) return null;
        int total = _lineStarts.Length;
        int startLine = Math.Clamp(fromLine, 0, total - 1);
        for (int pass = 0; pass < total; pass++)
        {
            int line = (startLine + pass) % total;
            string text = GetLine(line, maxChars: 65_536);
            int searchFrom = pass == 0 ? Math.Clamp(fromColumn, 0, text.Length) : 0;
            int idx = text.IndexOf(query, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0) return (line, idx);
        }
        return null;
    }
}
