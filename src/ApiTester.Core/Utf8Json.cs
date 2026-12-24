using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

internal static class Utf8Json
{
    /// <summary>A response body as JSON reads it: without the UTF-8 byte-order mark some servers (IIS,
    /// a static .json file saved by Notepad) put in front, which <see cref="JsonDocument"/> refuses
    /// outright — so assertions, captures, diffs and the pretty view all saw "not JSON".</summary>
    public static ReadOnlyMemory<byte> Body(byte[] body) =>
        body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF ? body.AsMemory(3) : body;

    /// <summary>JSON a report writes property by property. The serializer adds up to 10 KB to the exe
    /// for each type it is given.</summary>
    public static string WriteIndented(Action<Utf8JsonWriter> write)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
            write(w);
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }
}
