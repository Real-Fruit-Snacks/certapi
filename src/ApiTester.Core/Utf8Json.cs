using System.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace ApiTester.Core;

internal static class Utf8Json
{
    /// <summary>A response body as JSON reads it: without the UTF-8 byte-order mark some servers (IIS,
    /// a static .json file saved by Notepad) put in front, which <see cref="JsonDocument"/> refuses
    /// outright — so assertions, captures, diffs and the pretty view all saw "not JSON".</summary>
    public static ReadOnlyMemory<byte> Body(byte[] body) =>
        body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF ? body.AsMemory(3) : body;

    /// <summary>A response body as a document whose names and texts can all be read. A byte that is no UTF-8
    /// becomes U+FFFD: <see cref="JsonDocument"/> takes it, and throws once the name or text it is in is read.</summary>
    public static JsonDocument Parse(byte[] body) =>
        JsonDocument.Parse(Body(Utf8.IsValid(body) ? body : Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body))));

    /// <summary>JSON a report writes property by property (see <see cref="ReportWriter"/>).</summary>
    public static string WriteIndented(Action<Utf8JsonWriter> write) => ReportWriter.Text(write, indented: true);

    /// <summary>A text as a JSON string, with its quotes.</summary>
    public static string Quote(string value) => ReportWriter.Text(w => w.WriteStringValue(value), indented: false);
}
