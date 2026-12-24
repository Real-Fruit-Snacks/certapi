using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Cli;

internal sealed record CliErrorDto(string error);
internal sealed record CliPassedDto(bool passed, string detail);

[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(CliErrorDto))]
[JsonSerializable(typeof(CliPassedDto))]
[JsonSerializable(typeof(CertificateDetails))]
[JsonSerializable(typeof(JwtInfo))]
[JsonSerializable(typeof(ResponseSnapshot))]
[JsonSerializable(typeof(AssertionRule))]
[JsonSerializable(typeof(CaptureRule))]
[JsonSerializable(typeof(CrawlCommand.Visit))]
[JsonSerializable(typeof(TlsProbeResult))]
internal sealed partial class CliJsonContext : JsonSerializerContext
{
    /// <summary>As Default, indented. The same generated code with different options, so the exe holds it once.</summary>
    internal static CliJsonContext Indented => field ??= new(new JsonSerializerOptions(Default.Options) { WriteIndented = true });
}

internal static class CliJson
{
    public static string Error(string message) =>
        JsonSerializer.Serialize(new CliErrorDto(message), CliJsonContext.Default.CliErrorDto);

    public static string Quote(string value) =>
        JsonSerializer.Serialize(value, CliJsonContext.Default.String);

    public static string? Unquote(string json) =>
        JsonSerializer.Deserialize(json, CliJsonContext.Default.String);

    public static string WriteCompact(Action<Utf8JsonWriter> write)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
            write(w);
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    public static string WriteIndented(Action<Utf8JsonWriter> write)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
            write(w);
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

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
