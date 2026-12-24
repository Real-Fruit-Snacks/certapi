using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli;

internal static class CliJson
{
    public static string Error(string message) =>
        WriteCompact(w => { w.WriteStartObject(); w.WriteString("error", message); w.WriteEndObject(); });

    /// <summary>What a self-test found, for <c>selftest --json</c> and the MCP tool.</summary>
    public static string Passed(bool passed, string detail, bool indented) => ReportWriter.Text(w =>
    {
        w.WriteStartObject();
        w.WriteBoolean("passed", passed);
        w.WriteString("detail", detail);
        w.WriteEndObject();
    }, indented);

    public static string Quote(string value) => Utf8Json.Quote(value);

    public static string? Unquote(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.ValueKind is JsonValueKind.String or JsonValueKind.Null
            ? doc.RootElement.GetString() : throw new JsonException("The value is not a JSON string.");
    }

    public static string WriteCompact(Action<Utf8JsonWriter> write) => ReportWriter.Text(write, indented: false);

    public static string WriteIndented(Action<Utf8JsonWriter> write) => ReportWriter.Text(write, indented: true);

    public static byte[] WriteIndentedUtf8(Action<Utf8JsonWriter> write)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
            write(w);
        return ms.ToArray();
    }

    public static void WriteNullableString(Utf8JsonWriter w, string name, string? value)
    {
        if (value is null) w.WriteNull(name);
        else w.WriteString(name, value);
    }

    public static void WriteNullableInt(Utf8JsonWriter w, string name, int? value)
    {
        if (value is { } v) w.WriteNumber(name, v);
        else w.WriteNull(name);
    }

    public static void WriteNullableLong(Utf8JsonWriter w, string name, long? value)
    {
        if (value is { } v) w.WriteNumber(name, v);
        else w.WriteNull(name);
    }

    public static void WriteNullableBool(Utf8JsonWriter w, string name, bool? value)
    {
        if (value is { } v) w.WriteBoolean(name, v);
        else w.WriteNull(name);
    }

    public static void WriteNullableDateTime(Utf8JsonWriter w, string name, DateTime? value)
    {
        if (value is { } v) w.WriteString(name, v);
        else w.WriteNull(name);
    }

    public static void WriteStringArray(Utf8JsonWriter w, string name, IEnumerable<string>? values)
    {
        if (values is null) { w.WriteNull(name); return; }
        w.WriteStartArray(name);
        foreach (var v in values) w.WriteStringValue(v);
        w.WriteEndArray();
    }

    public static void WriteRawJson(Utf8JsonWriter w, string rawJson)
    {
        using var doc = JsonDocument.Parse(rawJson);
        doc.RootElement.WriteTo(w);
    }
}
