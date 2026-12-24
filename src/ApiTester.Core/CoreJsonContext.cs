using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(List<CookieJarFile.StoredCookie>))]
internal sealed partial class CoreJsonContext : JsonSerializerContext
{
    /// <summary>As Default, indented. The same generated code with different options, so the exe holds it once.</summary>
    internal static CoreJsonContext Indented => field ??= new(new JsonSerializerOptions(Default.Options) { WriteIndented = true });
}

[JsonSourceGenerationOptions(
    GenerationMode = JsonSourceGenerationMode.Metadata,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(HmacSettings))]
internal sealed partial class HmacSettingsJsonContext : JsonSerializerContext { }
