using System.Buffers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>The shared schemas of one OpenAPI document (<c>components/schemas</c>, or Swagger 2's
/// <c>definitions</c>), indexed once so that every operation's response schema can be written out
/// with the schemas it refers to.
/// <para>Only the keywords <see cref="JsonSchemaCheck"/> reads are kept, plus <c>format</c> and the
/// response schema's own title. Descriptions, examples and vendor extensions are most of a published
/// document, and each request that carries a schema would otherwise carry its own copy of them.</para></summary>
internal sealed class OpenApiSchemas
{
    /// <summary>The most a saved request carries, in bytes of JSON. In a document whose schemas all
    /// refer to each other, every response reaches nearly all of them: hundreds of kilobytes for each
    /// request. Past this, the schemas nearest the response are kept, and a reference to one that was
    /// left out accepts any value.</summary>
    public const int RequestLimit = 32 * 1024;

    private static readonly JsonWriterOptions Compact = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, SkipValidation = true };

    private sealed record Shared(byte[] Json, List<(int Section, string Name)> References);

    private sealed class Section(string prefix)
    {
        public readonly string Prefix = prefix;
        public readonly Dictionary<string, JsonElement> Schemas = new(StringComparer.Ordinal);
        public readonly Dictionary<string, Shared> Written = new(StringComparer.Ordinal);
    }

    private readonly Section[] _sections = [new("#/components/schemas/"), new("#/definitions/")];

    public OpenApiSchemas(JsonElement root)
    {
        if (root.TryGetProperty("components", out var components) && components.ValueKind == JsonValueKind.Object &&
            components.TryGetProperty("schemas", out var schemas)) Index(_sections[0], schemas);
        if (root.TryGetProperty("definitions", out var definitions)) Index(_sections[1], definitions);

        static void Index(Section section, JsonElement pool)
        {
            if (pool.ValueKind != JsonValueKind.Object) return;
            foreach (var p in pool.EnumerateObject()) section.Schemas[p.Name] = p.Value;
        }
    }

    /// <summary><paramref name="schema"/> as standalone JSON: itself, and every shared schema it
    /// reaches, so its <c>$ref</c>s resolve. With a <paramref name="limit"/>, a larger result is cut
    /// down to the nearest schemas, and then accepts everything the whole schema accepts.</summary>
    public string Standalone(JsonElement schema, int? limit = null)
    {
        var references = new List<(int, string)>();
        byte[] own = Write(w => WriteSchema(w, schema, references, keepOnly: null, isRoot: true));

        // Nearest first, so that a limit keeps the levels a response is made of.
        var kept = new HashSet<(int, string)>();
        var ordered = new List<(int Section, string Name)>();
        long size = own.Length;
        bool cut = false;
        var queue = new Queue<(int Section, string Name)>(references);
        while (queue.Count > 0)
        {
            var next = queue.Dequeue();
            if (kept.Contains(next) || Find(next) is not { } shared) continue;
            if (limit is { } max && ordered.Count > 0 && size + shared.Json.Length > max) { cut = true; continue; }
            size += shared.Json.Length;
            kept.Add(next);
            ordered.Add(next);
            foreach (var r in shared.References) queue.Enqueue(r);
        }

        return Encoding.UTF8.GetString(Write(w =>
        {
            w.WriteStartObject();
            WriteMembers(w, schema, references: null, cut ? kept : null, isRoot: true,
                skip: name => (name == "components" && ordered.Exists(o => o.Section == 0)) ||
                              (name == "definitions" && ordered.Exists(o => o.Section == 1)));
            WriteSection(0, "components", "schemas");
            WriteSection(1, "definitions", null);
            w.WriteEndObject();

            void WriteSection(int section, string name, string? inner)
            {
                if (!ordered.Exists(o => o.Section == section)) return;
                w.WriteStartObject(name);
                if (inner is not null) w.WriteStartObject(inner);
                foreach (var key in ordered)
                {
                    if (key.Section != section) continue;
                    w.WritePropertyName(key.Name);
                    if (cut) WriteSchema(w, _sections[section].Schemas[key.Name], references: null, kept, isRoot: false);
                    else w.WriteRawValue(Find(key)!.Json, skipInputValidation: true);
                }
                if (inner is not null) w.WriteEndObject();
                w.WriteEndObject();
            }
        }));
    }

    private Shared? Find((int Section, string Name) key)
    {
        var section = _sections[key.Section];
        if (section.Written.TryGetValue(key.Name, out var done)) return done;
        if (!section.Schemas.TryGetValue(key.Name, out var schema)) return null;
        var references = new List<(int, string)>();
        byte[] json = Write(w => WriteSchema(w, schema, references, keepOnly: null, isRoot: false));
        return section.Written[key.Name] = new Shared(json, references);
    }

    private static byte[] Write(Action<Utf8JsonWriter> write)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer, Compact)) write(w);
        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>The shared schema a <c>$ref</c> points at (or into), or null when it points elsewhere.</summary>
    private (int Section, string Name)? Target(string reference)
    {
        for (int i = 0; i < _sections.Length; i++)
            if (reference.StartsWith(_sections[i].Prefix, StringComparison.Ordinal))
                return (i, Uri.UnescapeDataString(reference[_sections[i].Prefix.Length..].Split('/')[0]).Replace("~1", "/").Replace("~0", "~"));
        return null;
    }

    /// <param name="references">Collects the shared schemas this one refers to.</param>
    /// <param name="keepOnly">When set, the shared schemas that are written out. A reference to any
    /// other is left off, and the keywords that would turn that looser schema into a stricter one
    /// (<c>oneOf</c>, <c>not</c>, <c>if</c>) are loosened or left off with it.</param>
    private void WriteSchema(Utf8JsonWriter w, JsonElement schema, List<(int, string)>? references, HashSet<(int, string)>? keepOnly, bool isRoot)
    {
        if (schema.ValueKind != JsonValueKind.Object) { schema.WriteTo(w); return; }   // true or false
        w.WriteStartObject();
        WriteMembers(w, schema, references, keepOnly, isRoot, skip: null);
        w.WriteEndObject();
    }

    private void WriteMembers(Utf8JsonWriter w, JsonElement schema, List<(int, string)>? references, HashSet<(int, string)>? keepOnly,
        bool isRoot, Func<string, bool>? skip)
    {
        foreach (var p in schema.EnumerateObject())
        {
            string name = p.Name;
            if (skip?.Invoke(name) == true) continue;
            switch (name)
            {
                case "description" or "example" or "examples" or "default" or "externalDocs" or "deprecated" or "xml"
                    or "readOnly" or "writeOnly" or "$comment":
                case "title" when !isRoot:
                case "not" or "if" or "then" or "else" when keepOnly is not null:
                    continue;

                case "$ref" when p.Value.ValueKind == JsonValueKind.String:
                    if (Target(p.Value.GetString()!) is { } target)
                    {
                        if (keepOnly is not null && !keepOnly.Contains(target)) continue;
                        references?.Add(target);
                    }
                    break;

                case "properties" or "patternProperties" or "$defs" or "definitions" or "dependentSchemas"
                    when p.Value.ValueKind == JsonValueKind.Object:
                    w.WriteStartObject(name);
                    foreach (var child in p.Value.EnumerateObject())
                    {
                        w.WritePropertyName(child.Name);
                        WriteSchema(w, child.Value, references, keepOnly, isRoot: false);
                    }
                    w.WriteEndObject();
                    continue;

                case "allOf" or "anyOf" or "oneOf" or "prefixItems" or "items" when p.Value.ValueKind == JsonValueKind.Array:
                    if (name == "oneOf" && keepOnly is not null)
                    {
                        if (schema.TryGetProperty("anyOf", out _)) continue;
                        name = "anyOf";
                    }
                    w.WriteStartArray(name);
                    foreach (var child in p.Value.EnumerateArray()) WriteSchema(w, child, references, keepOnly, isRoot: false);
                    w.WriteEndArray();
                    continue;

                case "items" or "additionalProperties" or "not" or "if" or "then" or "else" or "contains" or "propertyNames"
                    when p.Value.ValueKind == JsonValueKind.Object:
                    w.WritePropertyName(name);
                    WriteSchema(w, p.Value, references, keepOnly, isRoot: false);
                    continue;
            }
            if (name.StartsWith("x-", StringComparison.Ordinal)) continue;
            w.WritePropertyName(name);
            p.Value.WriteTo(w);
        }
    }
}
