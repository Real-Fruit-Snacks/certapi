using System.Text;

namespace ApiTester.Core;

/// <summary>Text from a file the user names or from a pipe: UTF-8, or UTF-16 with a byte-order mark as
/// Windows PowerShell writes it. A file in the Windows code page would lose its accents without a sign and
/// be sent like that, so a byte that is not UTF-8 stays recognisable in the text and is reported.</summary>
public static class InputText
{
    /// <summary>Stands in front of the two hex digits of a byte that is not UTF-8. It is not a character,
    /// so no text contains it.</summary>
    public const char BadByte = '\uFFFF';

    public static readonly Encoding Utf8 = Marking();

    private static Encoding Marking()
    {
        var utf8 = (Encoding)new UTF8Encoding(encoderShouldEmitUTF8Identifier: true).Clone();
        utf8.DecoderFallback = new MarkBadBytes();
        return utf8;
    }

    /// <summary>The text of a file. Throws <see cref="InvalidDataException"/>, naming the file and the line,
    /// when it is not UTF-8.</summary>
    public static string ReadFile(string path)
    {
        using var reader = new StreamReader(path, Utf8, detectEncodingFromByteOrderMarks: true);
        string text = reader.ReadToEnd();
        return Problem(text, path) is { } problem ? throw new InvalidDataException(problem + " Save it as UTF-8.") : text;
    }

    /// <summary>What to say about text with a byte in it that is not UTF-8; null when there is none.</summary>
    public static string? Problem(string text, string source)
    {
        int at = text.IndexOf(BadByte);
        return at < 0 ? null : $"{source} is not UTF-8 text (line {text.AsSpan(0, at).Count('\n') + 1}).";
    }

    /// <summary>The bytes the text was read from.</summary>
    public static byte[] ToBytes(string text)
    {
        int at = text.IndexOf(BadByte);
        if (at < 0) return Encoding.UTF8.GetBytes(text);
        using var bytes = new MemoryStream();
        int from = 0;
        for (; at >= 0 && at + 2 < text.Length; at = text.IndexOf(BadByte, from))
        {
            bytes.Write(Encoding.UTF8.GetBytes(text, from, at - from));
            bytes.WriteByte(Convert.ToByte(text.Substring(at + 1, 2), 16));
            from = at + 3;
        }
        bytes.Write(Encoding.UTF8.GetBytes(text, from, text.Length - from));
        return bytes.ToArray();
    }

    private sealed class MarkBadBytes : DecoderFallback
    {
        // Three characters for a byte, and never more than three bytes at once.
        public override int MaxCharCount => 9;
        public override DecoderFallbackBuffer CreateFallbackBuffer() => new Marks();

        private sealed class Marks : DecoderFallbackBuffer
        {
            private string _text = "";
            private int _at;

            public override int Remaining => _text.Length - _at;

            public override bool Fallback(byte[] bytesUnknown, int index)
            {
                _at = 0;
                _text = "";
                foreach (byte b in bytesUnknown) _text += BadByte + b.ToString("X2");
                return _text.Length > 0;
            }

            public override char GetNextChar() => _at < _text.Length ? _text[_at++] : '\0';

            public override bool MovePrevious()
            {
                if (_at == 0) return false;
                _at--;
                return true;
            }

            public override void Reset() { _text = ""; _at = 0; }
        }
    }
}
