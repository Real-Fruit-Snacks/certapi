using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

[JsonSourceGenerationOptions]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class CoreJsonContext : JsonSerializerContext { }

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(List<CookieJarFile.StoredCookie>))]
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class CoreIndentedJsonContext : JsonSerializerContext { }

[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(HmacSettings))]
internal sealed partial class HmacSettingsJsonContext : JsonSerializerContext { }
