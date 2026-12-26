using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace ApiTester.Core;

/// <summary>Takes the credentials out of a body that is kept as bytes, whatever charset its text is in, and
/// leaves every other byte as it was. The one reader for cassettes, HAR files and the gateway's
/// recordings, so that a body hidden in one of them is not left showing in another.</summary>
internal static class BodyBytes
{
    /// <summary>The body with what <paramref name="redact"/> makes of its text, in the charset it came in;
    /// the same array when that changes nothing or the body is not text. The charset a Content-Type names is
    /// not always the one that was sent, so the bytes themselves are looked at too.</summary>
    internal static byte[] Redact(byte[] body, string? contentType, Func<string, string> redact)
    {
        if (body.Length == 0) return body;
        foreach (var encoding in WideCharsets(body, contentType))
        {
            byte[] read = As(body, encoding, redact);
            if (!ReferenceEquals(read, body)) return read;
        }
        if (Utf8.IsValid(body))
        {
            body = As(body, Encoding.UTF8, redact);
            // A file in a form can be UTF-16 with letters that make UTF-8 as well, though others.
            if (!body.AsSpan().Contains((byte)0) || Ascii.IsValid(body) ||
                contentType?.TrimStart().StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) != true) return body;
        }
        else if (!IsText(body, contentType)) return body;

        // Every other charset in use has ASCII letters for ASCII letters, and so for names and tokens.
        // In some that take two bytes a character the second can be a backslash, which is no escape there.
        int[] readings = [OneByte];
        if (HasPairWithBackslash(body))
        {
            int[] all = [OneByte, ShiftJis, Chinese];
            int json = Array.FindIndex(all, r => IsJson(ToLetters(body, r)));
            readings = json < 0 ? all : [all[json]];
        }
        foreach (int reading in readings)
        {
            string text = Escapes(ToLetters(body, reading), hide: true), redacted = redact(text);
            if (redacted != text) body = FromLetters(Escapes(redacted, hide: false));
        }
        return body;
    }

    /// <summary>Whether a body was looked through for credentials by <see cref="Redact"/>.</summary>
    internal static bool IsRead(byte[] body, string? contentType) =>
        Utf8.IsValid(body) || IsText(body, contentType) ||
        WideCharsets(body, contentType).Exists(e => !e.GetString(body).Any(c => c == '\uFFFD' || (char.IsControl(c) && !char.IsWhiteSpace(c))));

    /// <summary>Whether a body can only be text in a charset of two or four bytes a letter: it starts with the
    /// mark of one or has a NUL.</summary>
    internal static bool IsWide(byte[] body) => body is [0xFE, 0xFF, ..] or [0xFF, 0xFE, ..] || body.AsSpan().Contains((byte)0);

    /// <summary>The body as text, when all of it can be read, and how to write such text again; null otherwise.
    /// The bytes go before the charset that the type names, which is often a wrong one.</summary>
    /// <param name="cut">Whether the end is missing. What is left of the last character is taken off then.</param>
    /// <param name="lost">How many bytes that were.</param>
    internal static (string Text, Func<string, byte[]> Bytes)? Read(byte[] body, string? contentType, bool cut, out int lost)
    {
        bool wide = IsWide(body);
        bool named = contentType is not null && Array.Exists(["utf-16", "utf-32", "unicode", "ucs-2"], c => contentType.Contains(c, StringComparison.OrdinalIgnoreCase));
        lost = 0;
        // Small servers written in C send the NUL that ends the text along.
        int end = body.AsSpan().TrimEnd((byte)0).Length;
        if (!named && end > 0 && end < body.Length && !body.AsSpan(0, end).Contains((byte)0) && Utf8.IsValid(body.AsSpan(0, end)))
            return (Encoding.UTF8.GetString(body, 0, end), text => [.. Encoding.UTF8.GetBytes(text), .. new byte[body.Length - end]]);
        for (; lost <= (cut ? Math.Min(4, body.Length) : 0); lost++)
        {
            int length = body.Length - lost;
            if (!wide)
            {
                if (Utf8.IsValid(body.AsSpan(0, length))) return (Encoding.UTF8.GetString(body, 0, length), Encoding.UTF8.GetBytes);
                continue;
            }
            (string Text, Func<string, byte[]> Bytes)? best = null;
            int most = 0;
            foreach (var encoding in new[] { Encoding.Unicode, Encoding.BigEndianUnicode, Encoding.UTF32, BigEndianUtf32 })
            {
                string text = encoding.GetString(body, 0, length);
                if (text.Any(c => c is '\uFFFD' or '\uFFFE' || (char.IsControl(c) && !char.IsWhiteSpace(c)))) continue;
                // Bytes in the wrong order, or that are no text at all, make letters too, but few of ASCII.
                int mark = text.StartsWith('\uFEFF') ? 1 : 0, ascii = text.Count(char.IsAscii) + mark;
                if (ascii > most && (named || mark == 1 || ascii * 2 >= text.Length)) (best, most) = ((text, encoding.GetBytes), ascii);
            }
            if (best is not null) return best;
        }
        lost = 0;
        return !wide && ResponseCharset.IsOneByte(contentType)
            ? (Encoding.UTF8.GetString(ResponseCharset.ToUtf8(body, contentType)), text => ResponseCharset.FromText(text, contentType)) : null;
    }

    private static byte[] As(byte[] body, Encoding encoding, Func<string, string> redact)
    {
        int mark = body.AsSpan().StartsWith(encoding.Preamble) ? encoding.Preamble.Length : 0;
        string text = encoding.GetString(body, mark, body.Length - mark), redacted = redact(text);
        return redacted == text ? body : [.. body.AsSpan(0, mark), .. encoding.GetBytes(redacted)];
    }

    /// <summary>The charsets of two or four bytes a letter that the body may be in: by its byte order mark,
    /// by its type, or because it has ASCII letters written that way.</summary>
    private static List<Encoding> WideCharsets(byte[] body, string? contentType)
    {
        var found = new List<Encoding>(2);
        void Add(params Encoding[] encodings) { foreach (var e in encodings) if (!found.Contains(e)) found.Add(e); }

        string charset = "";
        if (contentType?.IndexOf("charset", StringComparison.OrdinalIgnoreCase) is >= 0 and int at) charset = contentType[at..].ToLowerInvariant();
        if (body is [0xFF, 0xFE, 0, 0, ..] or [0, 0, 0xFE, 0xFF, ..] or [not 0, 0, 0, 0, ..] or [0, 0, 0, not 0, ..] || charset.Contains("utf-32"))
            Add(Encoding.UTF32, BigEndianUtf32);
        if (body is [0xFF, 0xFE, ..]) Add(Encoding.Unicode);
        if (body is [0xFE, 0xFF, ..]) Add(Encoding.BigEndianUnicode);
        if (charset.Contains("utf-16") || charset.Contains("unicode") || charset.Contains("ucs-2")) Add(Encoding.Unicode, Encoding.BigEndianUnicode);
        // The lines around the parts of a form are ASCII, and a part in another charset is read by itself.
        bool form = contentType?.TrimStart().StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true && body.AsSpan().IndexOf("--"u8) is >= 0 and <= 2;
        if (form || !body.AsSpan().Contains((byte)0)) return found;

        // No name of a credential is shorter than three letters.
        int little = 0, big = 0;
        for (int i = 0; i + 1 < body.Length && (little < 3 || big < 3); i += 2)
        {
            little = little >= 3 ? 3 : body[i + 1] == 0 && char.IsAsciiLetter((char)body[i]) ? little + 1 : 0;
            big = big >= 3 ? 3 : body[i] == 0 && char.IsAsciiLetter((char)body[i + 1]) ? big + 1 : 0;
        }
        if (little == 3) Add(Encoding.Unicode);
        if (big == 3) Add(Encoding.BigEndianUnicode);
        return found;
    }

    private static readonly UTF32Encoding BigEndianUtf32 = new(bigEndian: true, byteOrderMark: true);

    private static readonly string[] TextTypes =
        ["text/", "json", "/xml", "+xml", "urlencoded", "javascript", "multipart/", "graphql", "yaml"];

    private static readonly SearchValues<byte> Controls = SearchValues.Create(
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 28, 29, 30, 31, 127]);

    /// <summary>Whether bytes that are not UTF-8 are text in another charset: their type says so, they start
    /// as a document does, or no byte among them is one that text does not have.</summary>
    internal static bool IsText(ReadOnlySpan<byte> body, string? contentType)
    {
        if (contentType is not null && Array.Exists(TextTypes, t => contentType.Contains(t, StringComparison.OrdinalIgnoreCase))) return true;
        int first = body.IndexOfAnyExcept(" \t\r\n"u8);
        return (first >= 0 && body[first] is (byte)'{' or (byte)'[' or (byte)'<') || !body.ContainsAny(Controls);
    }

    // ---- bytes past ASCII as letters, so that a redacted text still says which bytes they were ----------

    private const int OneByte = 0, ShiftJis = 1, Chinese = 2;

    /// <summary>What a byte past ASCII is added to: 256 CJK letters, which no rule for credentials names and
    /// no JSON writer escapes.</summary>
    private const int Letters = 0x4E00;

    private static bool IsLead(byte b, int reading) => reading switch
    {
        ShiftJis => b is (>= 0x81 and <= 0x9F) or (>= 0xE0 and <= 0xFC),
        Chinese => b is >= 0x81 and <= 0xFE,   // GBK, GB18030 and Big5
        _ => false
    };

    internal static string ToLetters(byte[] body, int reading = OneByte) => string.Create(body.Length, (body, reading), static (text, from) =>
    {
        bool second = false;
        for (int i = 0; i < text.Length; i++)
        {
            byte b = from.body[i];
            text[i] = (char)(b >= 0x80 || (second && b == '\\') ? Letters + b : b);
            second = !second && IsLead(b, from.reading);
        }
    });

    internal static byte[] FromLetters(string text)
    {
        var bytes = new byte[text.Length];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = text[i] is >= (char)Letters and <= (char)(Letters + 0xFF) or < (char)0x80 ? (byte)text[i] : (byte)'?';
        return bytes;
    }

    /// <summary>Whether a part of a body, one of these letters or an ASCII one to a byte, is text in UTF-16
    /// or UTF-32: it has a NUL or starts with a byte order mark.</summary>
    internal static bool IsWide(string letters) =>
        (letters.Contains('\0') || letters is [(char)(Letters + 0xFE) or (char)(Letters + 0xFF), ..]) &&
        letters.All(c => c is < (char)0x80 or (>= (char)Letters and <= (char)(Letters + 0xFF)));

    /// <summary>JSON can write any character as an escape. One past ASCII would be read as a letter that stands
    /// for a byte, or for none, so <c>\u4e00</c> becomes <c>\u0001</c> and the text "4e00", and that is put
    /// back afterwards.</summary>
    private static string Escapes(string text, bool hide)
    {
        StringBuilder? changed = null;
        int copied = 0;
        for (int i = text.IndexOf('\\'); i >= 0 && i + 6 <= text.Length; i = text.IndexOf('\\', i + 2))
        {
            if (text[i + 1] != 'u' || !ushort.TryParse(text.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort code) ||
                (hide ? code is < 0x80 and not 1 : code != 1)) continue;
            (changed ??= new StringBuilder(text.Length + 64)).Append(text, copied, i - copied).Append(hide ? "\\u0001" : "\\u");
            copied = i + (hide ? 2 : 6);
        }
        return changed is null ? text : changed.Append(text, copied, text.Length - copied).ToString();
    }

    private static bool HasPairWithBackslash(byte[] body)
    {
        for (int i = body.AsSpan().IndexOf((byte)'\\'); i >= 0; i = Array.IndexOf(body, (byte)'\\', i + 1))
            if (i > 0 && body[i - 1] >= 0x80) return true;
        return false;
    }

    private static bool IsJson(string text)
    {
        try { using var doc = JsonDocument.Parse(text); return true; }
        catch (JsonException) { return false; }
    }
}
