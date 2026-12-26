using System.Net.Http.Headers;
using System.Text;
using System.Text.Unicode;

namespace ApiTester.Core;

/// <summary>A response body as UTF-8, by the charset its Content-Type names, for everything that reads
/// a body as text. What is written to a file or to stdout as received does not pass through here.</summary>
internal static class ResponseCharset
{
    // Bytes 80 to 9F of windows-1252. The five it leaves undefined stay the control characters they are.
    private const string C1 = "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\u008D\u017D\u008F" +
                              "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\u009D\u017E\u0178";

    /// <summary>The body itself when it is UTF-8, says nothing about its charset, or names one that is
    /// not read here.</summary>
    internal static byte[] ToUtf8(byte[] body, string? contentType)
    {
        if (contentType is null || !contentType.Contains("charset", StringComparison.OrdinalIgnoreCase) ||
            !MediaTypeHeaderValue.TryParse(contentType, out var type)) return body;
        switch (type.CharSet?.Trim('"').ToLowerInvariant())
        {
            case "utf-16" or "utf-16le" or "unicode":
                return Transcoded(body.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]) ? Encoding.BigEndianUnicode : Encoding.Unicode, body);
            case "utf-16be":
                return Transcoded(Encoding.BigEndianUnicode, body);
            // One byte a character, so any bytes at all are such a text, and a server that declares its
            // default while it writes UTF-8 is common. Text in one of these is hardly ever valid UTF-8,
            // so a body that is valid UTF-8 is read as that.
            case "iso-8859-1" or "iso8859-1" or "latin1" or "windows-1252" or "cp1252" when !Utf8.IsValid(body):
                // As browsers do, ISO-8859-1 is read as windows-1252, which has characters where the
                // former has only control codes.
                return Encoding.UTF8.GetBytes(string.Create(body.Length, body, static (text, bytes) =>
                {
                    for (int i = 0; i < bytes.Length; i++)
                        text[i] = bytes[i] is >= 0x80 and < 0xA0 ? C1[bytes[i] - 0x80] : (char)bytes[i];
                }));
            default:
                return body;
        }
    }

    /// <summary>The text of an answer, whatever its charset is called: ReadAsStringAsync throws for a name .NET
    /// does not know (utf8), and what the answer brings, a token for example, would be lost.</summary>
    internal static async Task<string> ReadTextAsync(HttpContent content, CancellationToken ct)
    {
        byte[] body = await content.ReadAsByteArrayAsync(ct);
        string? contentType = content.Headers.NonValidated.TryGetValues("Content-Type", out var type) ? type.ToString() : null;
        return Encoding.UTF8.GetString(Utf8Json.Body(ToUtf8(body, contentType)).Span);
    }

    /// <summary>The other way: recorded text as the bytes its Content-Type says they are. UTF-8 for a charset
    /// not written here, and for text the named one has no bytes for.</summary>
    internal static byte[] FromText(string text, string? contentType)
    {
        if (contentType is not null && contentType.Contains("charset", StringComparison.OrdinalIgnoreCase) &&
            MediaTypeHeaderValue.TryParse(contentType, out var type))
            switch (type.CharSet?.Trim('"').ToLowerInvariant())
            {
                case "utf-16" or "utf-16le" or "unicode": return Encoding.Unicode.GetBytes(text);
                case "utf-16be": return Encoding.BigEndianUnicode.GetBytes(text);
                case "iso-8859-1" or "iso8859-1" or "latin1" or "windows-1252" or "cp1252":
                    var bytes = new byte[text.Length];
                    for (int i = 0; i < text.Length; i++)
                    {
                        int code = text[i] is < (char)0x80 or (>= (char)0xA0 and <= (char)0xFF) ? text[i] : 0x80 + C1.IndexOf(text[i]);
                        if (code == 0x7F && text[i] != 0x7F) return Encoding.UTF8.GetBytes(text);
                        bytes[i] = (byte)code;
                    }
                    return bytes;
            }
        return Encoding.UTF8.GetBytes(text);
    }

    private static byte[] Transcoded(Encoding from, byte[] body)
    {
        int mark = body.AsSpan().StartsWith(from.Preamble) ? from.Preamble.Length : 0;
        return Encoding.UTF8.GetBytes(from.GetString(body, mark, body.Length - mark));
    }
}
