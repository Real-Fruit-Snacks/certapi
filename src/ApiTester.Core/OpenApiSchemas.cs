using System.Buffers;
using System.Runtime.InteropServices;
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
        /// <summary>The names that a schema added by <see cref="Without"/> does not require.</summary>
        public readonly Dictionary<string, HashSet<string>> Unsent = new(StringComparer.Ordinal);
    }

    /// <summary>Stands among the references for a requirement that was left off.</summary>
    private static readonly (int Section, string Name) Loosened = (-1, "");

    private readonly Section[] _sections = [new("#/components/schemas/"), new("#/definitions/")];
    private readonly JsonElement _root;
    private readonly bool _usesWriteOnly;

    /// <summary>The references that lead nowhere in the document. A check accepts any value there.</summary>
    public List<string> Unresolved { get; } = [];

    public OpenApiSchemas(JsonElement root)
    {
        _root = root;
        _usesWriteOnly = JsonMarshal.GetRawUtf8Value(root).IndexOf("\"writeOnly\""u8) >= 0;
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
    /// down to the nearest schemas, and then accepts everything the whole schema accepts. So does one
    /// with a reference that leads nowhere, or with a required property that a response does not hold.</summary>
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
            if (kept.Contains(next)) continue;
            if (next.Section < 0)
            {
                // "#/$defs/..." can also mean the schema that is written out here.
                if (JsonSchemaCheck.Resolve(schema, next.Name) is not null) { kept.Add(next); continue; }
                cut = true;
                if (next != Loosened && !Unresolved.Contains(next.Name)) Unresolved.Add(next.Name);
                continue;
            }
            if (Find(next) is not { } shared) continue;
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
                    if (cut) WriteSchema(w, _sections[section].Schemas[key.Name], references: null, kept, isRoot: false,
                        _sections[section].Unsent.GetValueOrDefault(key.Name));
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
        byte[] json = Write(w => WriteSchema(w, schema, references, keepOnly: null, isRoot: false, section.Unsent.GetValueOrDefault(key.Name)));
        return section.Written[key.Name] = new Shared(json, references);
    }

    private static byte[] Write(Action<Utf8JsonWriter> write)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer, Compact)) write(w);
        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>The shared schema a <c>$ref</c> points at. A place elsewhere in the document becomes a
    /// shared schema named after its path. The section is -1 when the document has no such place.</summary>
    private (int Section, string Name) Target(string reference)
    {
        for (int i = 0; i < _sections.Length; i++)
            if (SharedName(i, reference) is { } name && _sections[i].Schemas.ContainsKey(name)) return (i, name);
        if (reference == "#" || JsonSchemaCheck.Resolve(_root, reference) is not { } place) return (-1, reference);
        string path = Uri.UnescapeDataString(reference[2..]);
        _sections[0].Schemas[path] = place;
        return (0, path);
    }

    /// <summary>The name in a reference of the form <c>#/components/schemas/Name</c>.</summary>
    private string? SharedName(int section, string reference)
    {
        string prefix = _sections[section].Prefix;
        return reference.StartsWith(prefix, StringComparison.Ordinal) && !reference.AsSpan(prefix.Length).Contains('/')
            ? Uri.UnescapeDataString(reference[prefix.Length..]).Replace("~1", "/").Replace("~0", "~") : null;
    }

    /// <summary>Adds the properties that are marked writeOnly in a schema or in what it is combined
    /// with by <c>allOf</c> or <c>$ref</c>. A response does not hold them, even when they are required.</summary>
    private void AddWriteOnly(JsonElement schema, HashSet<string> names, HashSet<(int, string)> seen)
    {
        if (schema.ValueKind != JsonValueKind.Object) return;
        if (schema.TryGetProperty("properties", out var properties) && properties.ValueKind == JsonValueKind.Object)
            foreach (var p in properties.EnumerateObject())
                if (IsWriteOnly(p.Value, 0)) names.Add(p.Name);
        if (Referred(schema) is { } target && seen.Add(target)) AddWriteOnly(_sections[target.Section].Schemas[target.Name], names, seen);
        if (schema.TryGetProperty("allOf", out var all) && all.ValueKind == JsonValueKind.Array)
            foreach (var part in all.EnumerateArray()) AddWriteOnly(part, names, seen);
    }

    private bool IsWriteOnly(JsonElement schema, int depth)
    {
        if (schema.ValueKind != JsonValueKind.Object || depth > 8) return false;
        if (schema.TryGetProperty("writeOnly", out var mark) && mark.ValueKind == JsonValueKind.True) return true;
        if (Referred(schema) is { } target && IsWriteOnly(_sections[target.Section].Schemas[target.Name], depth + 1)) return true;
        if (schema.TryGetProperty("allOf", out var all) && all.ValueKind == JsonValueKind.Array)
            foreach (var part in all.EnumerateArray())
                if (IsWriteOnly(part, depth + 1)) return true;
        return false;
    }

    private (int Section, string Name)? Referred(JsonElement schema) =>
        schema.TryGetProperty("$ref", out var reference) && reference.ValueKind == JsonValueKind.String &&
        Target(reference.GetString()!) is { Section: >= 0 } target ? target : null;

    private void AddRequired(JsonElement schema, List<string> names, HashSet<(int, string)> seen)
    {
        if (schema.ValueKind != JsonValueKind.Object) return;
        if (schema.TryGetProperty("required", out var required) && required.ValueKind == JsonValueKind.Array)
            foreach (var r in required.EnumerateArray())
                if (r.ValueKind == JsonValueKind.String && !names.Contains(r.GetString()!)) names.Add(r.GetString()!);
        if (Referred(schema) is { } target && seen.Add(target)) AddRequired(_sections[target.Section].Schemas[target.Name], names, seen);
        foreach (string combined in (ReadOnlySpan<string>)["allOf", "anyOf", "oneOf"])
            if (schema.TryGetProperty(combined, out var parts) && parts.ValueKind == JsonValueKind.Array)
                foreach (var part in parts.EnumerateArray()) AddRequired(part, names, seen);
    }

    /// <summary>The shared schema itself, or a copy that does not require what only the schema around
    /// the reference marks writeOnly. Elsewhere those properties are still required.</summary>
    private (int Section, string Name) Without((int Section, string Name) target, HashSet<string> unsent)
    {
        var section = _sections[target.Section];
        var schema = section.Schemas[target.Name];
        var own = new HashSet<string>(StringComparer.Ordinal);
        AddWriteOnly(schema, own, []);
        var names = new List<string>();
        AddRequired(schema, names, []);
        names.RemoveAll(name => own.Contains(name) || !unsent.Contains(name));
        if (names.Count == 0) return target;
        names.Sort(StringComparer.Ordinal);
        string copy = target.Name + " without " + string.Join(", ", names);
        section.Schemas[copy] = schema;
        section.Unsent[copy] = new(names, StringComparer.Ordinal);
        return (target.Section, copy);
    }

    /// <param name="references">Collects the shared schemas this one refers to.</param>
    /// <param name="keepOnly">When set, the shared schemas that are written out. A reference to any
    /// other is left off, and the keywords that would turn that looser schema into a stricter one
    /// (<c>oneOf</c>, <c>not</c>, <c>if</c>, <c>unevaluatedProperties</c>) are loosened or left off with it.</param>
    /// <param name="unsent">The properties that the schemas around this one, which describe the same
    /// value, mark writeOnly.</param>
    private void WriteSchema(Utf8JsonWriter w, JsonElement schema, List<(int, string)>? references, HashSet<(int, string)>? keepOnly, bool isRoot,
        HashSet<string>? unsent = null)
    {
        if (schema.ValueKind != JsonValueKind.Object) { schema.WriteTo(w); return; }   // true or false
        w.WriteStartObject();
        WriteMembers(w, schema, references, keepOnly, isRoot, skip: null, unsent);
        w.WriteEndObject();
    }

    private void WriteMembers(Utf8JsonWriter w, JsonElement schema, List<(int, string)>? references, HashSet<(int, string)>? keepOnly,
        bool isRoot, Func<string, bool>? skip, HashSet<string>? unsent = null)
    {
        if (_usesWriteOnly)
        {
            unsent = unsent is null ? new(StringComparer.Ordinal) : new(unsent, StringComparer.Ordinal);
            AddWriteOnly(schema, unsent, []);
        }
        foreach (var p in schema.EnumerateObject())
        {
            string name = p.Name;
            if (skip?.Invoke(name) == true) continue;
            switch (name)
            {
                case "description" or "example" or "examples" or "default" or "externalDocs" or "deprecated" or "xml"
                    or "readOnly" or "writeOnly" or "$comment":
                case "title" when !isRoot:
                case "not" or "if" or "then" or "else" or "unevaluatedProperties" or "unevaluatedItems" or "maxContains" when keepOnly is not null:
                    continue;
                case "dependentRequired" when unsent is { Count: > 0 }:
                    references?.Add(Loosened);
                    continue;

                case "$ref" when p.Value.ValueKind == JsonValueKind.String:
                    string reference = p.Value.GetString()!;
                    var target = Target(reference);
                    if (target.Section >= 0 && unsent is { Count: > 0 }) target = Without(target, unsent);
                    if (keepOnly is not null && !keepOnly.Contains(target)) continue;
                    references?.Add(target);
                    if (target.Section < 0 || SharedName(target.Section, reference) == target.Name) break;
                    w.WriteString(name, _sections[target.Section].Prefix + Uri.EscapeDataString(target.Name.Replace("~", "~0").Replace("/", "~1")));
                    continue;

                case "required" when p.Value.ValueKind == JsonValueKind.Array && unsent is { Count: > 0 }:
                    w.WriteStartArray(name);
                    foreach (var required in p.Value.EnumerateArray())
                        if (required.ValueKind == JsonValueKind.String && unsent.Contains(required.GetString()!)) references?.Add(Loosened);
                        else required.WriteTo(w);
                    w.WriteEndArray();
                    continue;

                case "properties" or "patternProperties" or "$defs" or "definitions" or "dependentSchemas" or "dependencies"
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
                    foreach (var child in p.Value.EnumerateArray())
                        WriteSchema(w, child, references, keepOnly, isRoot: false, name is "prefixItems" or "items" ? null : unsent);
                    w.WriteEndArray();
                    continue;

                case "items" or "additionalItems" or "unevaluatedItems" or "additionalProperties" or "unevaluatedProperties"
                    or "not" or "if" or "then" or "else" or "contains" or "propertyNames"
                    when p.Value.ValueKind == JsonValueKind.Object:
                    w.WritePropertyName(name);
                    WriteSchema(w, p.Value, references, keepOnly, isRoot: false, name is "not" or "if" or "then" or "else" ? unsent : null);
                    continue;
            }
            if (name.StartsWith("x-", StringComparison.Ordinal)) continue;
            w.WritePropertyName(name);
            p.Value.WriteTo(w);
        }
    }
}
