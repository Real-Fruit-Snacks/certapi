using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>Validates a JSON value against a JSON Schema, for the <c>matches schema</c> assertion.
/// It covers the keywords response schemas use in practice — <c>type</c>, <c>enum</c>,
/// <c>const</c>, <c>properties</c>, <c>required</c>, <c>additionalProperties</c>,
/// <c>patternProperties</c>, <c>propertyNames</c>, <c>dependentRequired</c>, <c>dependentSchemas</c>
/// (and draft-07's <c>dependencies</c>), <c>items</c>, <c>prefixItems</c>, <c>additionalItems</c>,
/// <c>minItems</c>, <c>maxItems</c>, <c>uniqueItems</c>, <c>contains</c> with <c>minContains</c> and
/// <c>maxContains</c>, <c>unevaluatedProperties</c>, <c>unevaluatedItems</c>, <c>minProperties</c>,
/// <c>maxProperties</c>, <c>minLength</c>, <c>maxLength</c>, <c>pattern</c>, <c>minimum</c>,
/// <c>maximum</c>, <c>exclusiveMinimum</c>, <c>exclusiveMaximum</c>, <c>multipleOf</c>,
/// <c>allOf</c>, <c>anyOf</c>, <c>oneOf</c>, <c>not</c>, <c>if</c>/<c>then</c>/<c>else</c>,
/// boolean schemas, and <c>$ref</c> to <c>#/$defs/…</c>, <c>#/definitions/…</c> or
/// <c>#/components/schemas/…</c> in the same document — plus OpenAPI 3.0's
/// <c>nullable: true</c>. Other keywords (<c>format</c>, annotations) are not checked.
/// Self-contained, so the product takes on no schema library.</summary>
public static class JsonSchemaCheck
{
    private const int MaxDepth = 64;

    /// <summary>The first way <paramref name="value"/> fails <paramref name="schema"/>, as
    /// "<c>at $.path: reason</c>", or null when it matches.</summary>
    public static string? FirstError(JsonElement schema, JsonElement value) => FirstError(schema, value, schema);

    /// <summary>The first way <paramref name="value"/> fails <paramref name="schema"/> while
    /// resolving JSON Pointer <c>$ref</c>s (such as <c>#/components/schemas/...</c>) against
    /// <paramref name="root"/>, or null when it matches.</summary>
    public static string? FirstError(JsonElement schema, JsonElement value, JsonElement root) =>
        schema.ValueKind == JsonValueKind.Null ? NotASchema("$", schema) : Check(schema, value, "$", root, 0);

    /// <summary>Parses <paramref name="schemaText"/> and checks <paramref name="value"/>.</summary>
    public static string? FirstError(string schemaText, JsonElement value)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(schemaText, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }); }
        catch (JsonException ex) { return "the schema is not valid JSON: " + ex.Message; }
        using (doc) return FirstError(doc.RootElement, value);
    }

    private static string NotASchema(string at, JsonElement s) =>
        $"at {at}: {Short(s)} is not a schema (an object, true or false)";

    private static string? Check(JsonElement s, JsonElement v, string at, JsonElement root, int depth)
    {
        if (depth > MaxDepth) return $"at {at}: the schema nests or refers to itself too deeply";
        if (s.ValueKind == JsonValueKind.True) return null;
        if (s.ValueKind == JsonValueKind.False) return $"at {at}: no value is allowed here";
        // An empty entry in a YAML document (properties: name:) comes as null, and asks for nothing.
        if (s.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return null;
        if (s.ValueKind != JsonValueKind.Object) return NotASchema(at, s);

        bool nullable = s.TryGetProperty("nullable", out var n) && n.ValueKind == JsonValueKind.True;
        if (nullable && v.ValueKind == JsonValueKind.Null) return null;

        if (s.TryGetProperty("$ref", out var reference) && reference.ValueKind == JsonValueKind.String)
        {
            if (Resolve(root, reference.GetString()!) is not { } target)
                return $"at {at}: $ref '{CassetteArchive.RedactUrlOrRelative(reference.GetString()!)}' does not point into this schema";
            if (Check(target, v, at, root, depth + 1) is { } refError) return refError;
        }

        if (s.TryGetProperty("type", out var type))
        {
            var types = type.ValueKind == JsonValueKind.Array
                ? type.EnumerateArray().Where(t => t.ValueKind == JsonValueKind.String).Select(t => t.GetString()!).ToList()
                : type.ValueKind == JsonValueKind.String ? new List<string> { type.GetString()! } : new List<string>();
            if (types.Count > 0 && !types.Any(t => IsType(v, t)))
                return $"at {at}: expected {string.Join(" or ", types)}, got {Kind(v)}";
        }

        if (s.TryGetProperty("const", out var constant) && !JsonEqual(constant, v))
            return $"at {at}: expected {constant.GetRawText()}";
        if (s.TryGetProperty("enum", out var options) && options.ValueKind == JsonValueKind.Array &&
            !options.EnumerateArray().Any(o => JsonEqual(o, v)))
            return $"at {at}: {Short(v)} is not one of {Short(options)}";

        switch (v.ValueKind)
        {
            case JsonValueKind.Object:
                if (CheckObject(s, v, at, root, depth) is { } objectError) return objectError;
                break;
            case JsonValueKind.Array:
                if (CheckArray(s, v, at, root, depth) is { } arrayError) return arrayError;
                break;
            case JsonValueKind.String:
                if (CheckString(s, v.GetString()!, at) is { } stringError) return stringError;
                break;
            case JsonValueKind.Number:
                if (CheckNumber(s, v, at) is { } numberError) return numberError;
                break;
        }

        if (s.TryGetProperty("allOf", out var all) && all.ValueKind == JsonValueKind.Array)
            foreach (var sub in all.EnumerateArray())
                if (Check(sub, v, at, root, depth + 1) is { } e) return e;
        if (s.TryGetProperty("anyOf", out var any) && any.ValueKind == JsonValueKind.Array &&
            !any.EnumerateArray().Any(sub => Check(sub, v, at, root, depth + 1) is null))
            return $"at {at}: matches none of the anyOf schemas";
        if (s.TryGetProperty("oneOf", out var one) && one.ValueKind == JsonValueKind.Array)
        {
            int matches = one.EnumerateArray().Count(sub => Check(sub, v, at, root, depth + 1) is null);
            if (matches != 1) return $"at {at}: matches {matches} of the oneOf schemas, not exactly one";
        }
        if (s.TryGetProperty("not", out var not) && Check(not, v, at, root, depth + 1) is null)
            return $"at {at}: matches the schema under 'not'";
        if (s.TryGetProperty("if", out var condition))
        {
            bool holds = Check(condition, v, at, root, depth + 1) is null;
            if (holds && s.TryGetProperty("then", out var then) && Check(then, v, at, root, depth + 1) is { } te) return te;
            if (!holds && s.TryGetProperty("else", out var otherwise) && Check(otherwise, v, at, root, depth + 1) is { } ee) return ee;
        }
        // Last, because they are about what everything above left alone.
        if (v.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
            s.TryGetProperty(v.ValueKind == JsonValueKind.Object ? "unevaluatedProperties" : "unevaluatedItems", out var others))
        {
            var seen = new HashSet<string>();
            Seen(s, v, root, depth, seen, nested: false);
            foreach (var (name, item) in Members(v))
            {
                if (seen.Contains(name)) continue;
                string child = v.ValueKind == JsonValueKind.Object ? $"{at}.{name}" : $"{at}[{name}]";
                if (others.ValueKind == JsonValueKind.False) return $"at {child}: is not allowed (no schema describes it)";
                if (Check(others, item, child, root, depth + 1) is { } e) return e;
            }
        }
        return null;
    }

    /// <summary>The properties of an object by name, the items of an array by place.</summary>
    private static List<(string Name, JsonElement Value)> Members(JsonElement v)
    {
        var members = new List<(string, JsonElement)>();
        if (v.ValueKind == JsonValueKind.Object)
            foreach (var p in v.EnumerateObject()) members.Add((p.Name, p.Value));
        else
            foreach (var item in v.EnumerateArray()) members.Add((members.Count.ToString(CultureInfo.InvariantCulture), item));
        return members;
    }

    /// <summary>Collects the members of <paramref name="v"/> that <paramref name="s"/> describes, itself or
    /// through a schema it applies to the same value and that holds.</summary>
    private static void Seen(JsonElement s, JsonElement v, JsonElement root, int depth, HashSet<string> seen, bool nested)
    {
        if (s.ValueKind != JsonValueKind.Object || depth > MaxDepth) return;
        bool isObject = v.ValueKind == JsonValueKind.Object;
        var members = Members(v);

        if (s.TryGetProperty(isObject ? "additionalProperties" : "additionalItems", out _) ||
            nested && s.TryGetProperty(isObject ? "unevaluatedProperties" : "unevaluatedItems", out _) ||
            !isObject && s.TryGetProperty("items", out var items) && items.ValueKind != JsonValueKind.Array)
        {
            foreach (var (name, _) in members) seen.Add(name);
        }
        else if (isObject)
        {
            s.TryGetProperty("properties", out var props);
            s.TryGetProperty("patternProperties", out var patterns);
            foreach (var (name, _) in members)
                if (props.ValueKind == JsonValueKind.Object && props.TryGetProperty(name, out _) ||
                    patterns.ValueKind == JsonValueKind.Object && patterns.EnumerateObject().Any(p => SafeMatch(p.Name, name)))
                    seen.Add(name);
        }
        else
        {
            int described = s.TryGetProperty("prefixItems", out var tuple) || s.TryGetProperty("items", out tuple) ? tuple.GetArrayLength() : 0;
            s.TryGetProperty("contains", out var contains);
            for (int i = 0; i < members.Count; i++)
                if (i < described || contains.ValueKind != JsonValueKind.Undefined && Check(contains, members[i].Value, "$", root, depth + 1) is null)
                    seen.Add(members[i].Name);
        }

        bool Holds(JsonElement sub) => Check(sub, v, "$", root, depth + 1) is null;
        void Beside(JsonElement sub) => Seen(sub, v, root, depth + 1, seen, nested: true);

        if (s.TryGetProperty("$ref", out var reference) && reference.ValueKind == JsonValueKind.String && Resolve(root, reference.GetString()!) is { } target)
            Beside(target);
        foreach (string list in (string[])["allOf", "anyOf", "oneOf"])
            if (s.TryGetProperty(list, out var subs) && subs.ValueKind == JsonValueKind.Array)
                foreach (var sub in subs.EnumerateArray())
                    if (Holds(sub)) Beside(sub);
        if (s.TryGetProperty("if", out var condition))
        {
            bool holds = Holds(condition);
            if (holds) Beside(condition);
            if (s.TryGetProperty(holds ? "then" : "else", out var branch)) Beside(branch);
        }
        if (isObject && s.TryGetProperty("dependentSchemas", out var dependent) && dependent.ValueKind == JsonValueKind.Object)
            foreach (var d in dependent.EnumerateObject())
                if (v.TryGetProperty(d.Name, out _)) Beside(d.Value);
    }

    private static string? CheckObject(JsonElement s, JsonElement v, string at, JsonElement root, int depth)
    {
        if (s.TryGetProperty("required", out var required) && required.ValueKind == JsonValueKind.Array)
            foreach (var r in required.EnumerateArray())
                if (r.ValueKind == JsonValueKind.String && !v.TryGetProperty(r.GetString()!, out _))
                    return $"at {at}: '{r.GetString()}' is required";

        int count = v.EnumerateObject().Count();
        if (Int(s, "minProperties") is { } minP && count < minP) return $"at {at}: has {count} properties, fewer than {minP}";
        if (Int(s, "maxProperties") is { } maxP && count > maxP) return $"at {at}: has {count} properties, more than {maxP}";

        // Draft-07 has one keyword for both kinds: a list of names, or a schema.
        foreach (string keyword in (string[])["dependentRequired", "dependentSchemas", "dependencies"])
            if (s.TryGetProperty(keyword, out var dependent) && dependent.ValueKind == JsonValueKind.Object)
                foreach (var d in dependent.EnumerateObject())
                {
                    if (!v.TryGetProperty(d.Name, out _)) continue;
                    if (d.Value.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var r in d.Value.EnumerateArray())
                            if (r.ValueKind == JsonValueKind.String && !v.TryGetProperty(r.GetString()!, out _))
                                return $"at {at}: '{r.GetString()}' is required beside '{d.Name}'";
                    }
                    else if (Check(d.Value, v, at, root, depth + 1) is { } e) return e;
                }

        if (s.TryGetProperty("propertyNames", out var names))
            foreach (var p in v.EnumerateObject())
            {
                using var name = JsonDocument.Parse($"\"{JsonEncodedText.Encode(p.Name)}\"");
                if (Check(names, name.RootElement, at, root, depth + 1) is { } e) return $"at {at}: the name '{p.Name}' is not allowed ({e[(e.IndexOf(": ", StringComparison.Ordinal) + 2)..]})";
            }

        s.TryGetProperty("properties", out var props);
        s.TryGetProperty("patternProperties", out var patternProps);
        s.TryGetProperty("additionalProperties", out var additional);
        foreach (var p in v.EnumerateObject())
        {
            string child = $"{at}.{p.Name}";
            bool covered = false;
            if (props.ValueKind == JsonValueKind.Object && props.TryGetProperty(p.Name, out var ps))
            {
                covered = true;
                if (Check(ps, p.Value, child, root, depth + 1) is { } e) return e;
            }
            if (patternProps.ValueKind == JsonValueKind.Object)
                foreach (var pp in patternProps.EnumerateObject())
                    if (SafeMatch(pp.Name, p.Name))
                    {
                        covered = true;
                        if (Check(pp.Value, p.Value, child, root, depth + 1) is { } e) return e;
                    }
            if (!covered && additional.ValueKind is JsonValueKind.False)
                return $"at {at}: '{p.Name}' is not allowed (additionalProperties is false)";
            if (!covered && additional.ValueKind == JsonValueKind.Object && Check(additional, p.Value, child, root, depth + 1) is { } ae)
                return ae;
        }
        return null;
    }

    private static string? CheckArray(JsonElement s, JsonElement v, string at, JsonElement root, int depth)
    {
        int length = v.GetArrayLength();
        if (Int(s, "minItems") is { } min && length < min) return $"at {at}: has {length} items, fewer than {min}";
        if (Int(s, "maxItems") is { } max && length > max) return $"at {at}: has {length} items, more than {max}";

        int prefix = 0;
        if (s.TryGetProperty("prefixItems", out var prefixItems) && prefixItems.ValueKind == JsonValueKind.Array)
        {
            var schemas = prefixItems.EnumerateArray().ToList();
            prefix = schemas.Count;
            for (int i = 0; i < Math.Min(prefix, length); i++)
                if (Check(schemas[i], v[i], $"{at}[{i}]", root, depth + 1) is { } e) return e;
        }
        if (s.TryGetProperty("items", out var items))
        {
            if (items.ValueKind == JsonValueKind.Array)   // draft-07 tuple form
            {
                var schemas = items.EnumerateArray().ToList();
                for (int i = 0; i < Math.Min(schemas.Count, length); i++)
                    if (Check(schemas[i], v[i], $"{at}[{i}]", root, depth + 1) is { } e) return e;
                if (s.TryGetProperty("additionalItems", out var more))
                    for (int i = schemas.Count; i < length; i++)
                        if (Check(more, v[i], $"{at}[{i}]", root, depth + 1) is { } e) return e;
            }
            else
                for (int i = prefix; i < length; i++)
                    if (Check(items, v[i], $"{at}[{i}]", root, depth + 1) is { } e) return e;
        }
        if (s.TryGetProperty("contains", out var contains))
        {
            int found = v.EnumerateArray().Count(item => Check(contains, item, at, root, depth + 1) is null);
            long least = Int(s, "minContains") ?? 1;
            if (found < least) return found == 0 ? $"at {at}: no item matches 'contains'" : $"at {at}: {found} items match 'contains', fewer than {least}";
            if (Int(s, "maxContains") is { } most && found > most) return $"at {at}: {found} items match 'contains', more than {most}";
        }
        if (s.TryGetProperty("uniqueItems", out var unique) && unique.ValueKind == JsonValueKind.True)
        {
            var list = v.EnumerateArray().ToList();
            for (int i = 0; i < list.Count; i++)
                for (int j = i + 1; j < list.Count; j++)
                    if (JsonEqual(list[i], list[j])) return $"at {at}: items {i} and {j} are equal (uniqueItems)";
        }
        return null;
    }

    private static string? CheckString(JsonElement s, string text, string at)
    {
        // A character is a code point here, as the specification has it: two for a letter with a separate accent.
        int length = 0;
        foreach (var _ in text.EnumerateRunes()) length++;
        if (Int(s, "minLength") is { } min && length < min) return $"at {at}: is {length} characters, fewer than {min}";
        if (Int(s, "maxLength") is { } max && length > max) return $"at {at}: is {length} characters, more than {max}";
        if (s.TryGetProperty("pattern", out var pattern) && pattern.ValueKind == JsonValueKind.String && !SafeMatch(pattern.GetString()!, text))
            return $"at {at}: does not match the pattern {pattern.GetString()}";
        return null;
    }

    private static string? CheckNumber(JsonElement s, JsonElement x, string at)
    {
        if (Num(s, "minimum") is { } min && Compare(x, min) < 0) return $"at {at}: {Text(x)} is less than {Text(min)}";
        if (Num(s, "maximum") is { } max && Compare(x, max) > 0) return $"at {at}: {Text(x)} is more than {Text(max)}";
        // Draft 2020-12 writes exclusive bounds as numbers; OpenAPI 3.0 as booleans beside minimum/maximum.
        if (s.TryGetProperty("exclusiveMinimum", out var exMin))
        {
            if (exMin.ValueKind == JsonValueKind.Number && Compare(x, exMin) <= 0) return $"at {at}: must be more than {exMin.GetRawText()}";
            if (exMin.ValueKind == JsonValueKind.True && Num(s, "minimum") is { } m && Compare(x, m) <= 0) return $"at {at}: must be more than {Text(m)}";
        }
        if (s.TryGetProperty("exclusiveMaximum", out var exMax))
        {
            if (exMax.ValueKind == JsonValueKind.Number && Compare(x, exMax) >= 0) return $"at {at}: must be less than {exMax.GetRawText()}";
            if (exMax.ValueKind == JsonValueKind.True && Num(s, "maximum") is { } m && Compare(x, m) >= 0) return $"at {at}: must be less than {Text(m)}";
        }
        if (Num(s, "multipleOf") is { } step && step.GetDouble() > 0 && !IsMultiple(x, step))
            return $"at {at}: is not a multiple of {Text(step)}";
        return null;
    }

    /// <summary>In decimal, where 294169.09 and 0.01 are exactly what the JSON says. In binary neither
    /// is, and the error of the quotient grows with it, so there the tolerance does too.</summary>
    private static bool IsMultiple(JsonElement value, JsonElement step)
    {
        if (Exact(value) is { } v && Exact(step) is { } d && d != 0) return v % d == 0;
        double quotient = value.GetDouble() / step.GetDouble();
        return Math.Abs(quotient - Math.Round(quotient)) <= Math.Abs(quotient) * 2e-15;
    }

    /// <summary>Compares two JSON numbers in decimal where both fit, because a double takes
    /// 9007199254740993 for 9007199254740992.</summary>
    private static int Compare(JsonElement a, JsonElement b) =>
        Exact(a) is { } x && Exact(b) is { } y ? x.CompareTo(y) : a.GetDouble().CompareTo(b.GetDouble());

    /// <summary>The number as a decimal, or null when a decimal cannot hold it: one too large, or so
    /// small that it is rounded, down to zero at worst.</summary>
    private static decimal? Exact(JsonElement number)
    {
        double d = number.GetDouble();
        return number.TryGetDecimal(out var m) && Math.Abs((double)m - d) <= Math.Abs(d) * 1e-15 ? m : null;
    }

    private static string Text(JsonElement number) =>
        Exact(number)?.ToString(CultureInfo.InvariantCulture) ?? number.GetDouble().ToString(CultureInfo.InvariantCulture);

    /// <summary>What a reference inside one document (<c>#</c> or <c>#/…</c>) points at, or null.</summary>
    internal static JsonElement? Resolve(JsonElement root, string reference)
    {
        if (reference == "#") return root;
        if (!reference.StartsWith("#/", StringComparison.Ordinal)) return null;
        JsonElement current = root;
        foreach (var raw in reference[2..].Split('/'))
        {
            string token = Uri.UnescapeDataString(raw).Replace("~1", "/").Replace("~0", "~");
            if (current.ValueKind == JsonValueKind.Object && current.TryGetProperty(token, out var next)) current = next;
            else if (current.ValueKind == JsonValueKind.Array && int.TryParse(token, out int i) && i >= 0 && i < current.GetArrayLength()) current = current[i];
            else return null;
        }
        return current;
    }

    private static bool IsType(JsonElement v, string type) => type switch
    {
        "object" => v.ValueKind == JsonValueKind.Object,
        "array" => v.ValueKind == JsonValueKind.Array,
        "string" => v.ValueKind == JsonValueKind.String,
        "number" => v.ValueKind == JsonValueKind.Number,
        "integer" => v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d) && Math.Abs(d % 1) < double.Epsilon,
        "boolean" => v.ValueKind is JsonValueKind.True or JsonValueKind.False,
        "null" => v.ValueKind == JsonValueKind.Null,
        _ => true
    };

    private static string Kind(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.Object => "object", JsonValueKind.Array => "array", JsonValueKind.String => "string",
        JsonValueKind.Number => "number", JsonValueKind.True or JsonValueKind.False => "boolean",
        JsonValueKind.Null => "null", _ => "nothing"
    };

    private static bool JsonEqual(JsonElement a, JsonElement b)
    {
        if (a.ValueKind == JsonValueKind.Number && b.ValueKind == JsonValueKind.Number) return Compare(a, b) == 0;
        if (a.ValueKind != b.ValueKind) return false;
        switch (a.ValueKind)
        {
            case JsonValueKind.String: return a.GetString() == b.GetString();
            case JsonValueKind.Array:
                if (a.GetArrayLength() != b.GetArrayLength()) return false;
                return a.EnumerateArray().Zip(b.EnumerateArray()).All(p => JsonEqual(p.First, p.Second));
            case JsonValueKind.Object:
                var ap = a.EnumerateObject().ToList();
                if (ap.Count != b.EnumerateObject().Count()) return false;
                return ap.All(p => b.TryGetProperty(p.Name, out var bv) && JsonEqual(p.Value, bv));
            default: return true;   // true, false, null
        }
    }

    private static bool SafeMatch(string pattern, string input)
    {
        try { return Regex.IsMatch(input, pattern, RegexOptions.None, TimeSpan.FromSeconds(1)); }
        catch (ArgumentException) { return false; }
        catch (RegexMatchTimeoutException) { return false; }
    }

    private static long? Int(JsonElement s, string name) =>
        !s.TryGetProperty(name, out var e) || e.ValueKind != JsonValueKind.Number ? null
        : e.TryGetInt64(out long n) ? n
        : e.TryGetDecimal(out decimal d) && d % 1 == 0 && Math.Abs(d) < long.MaxValue ? (long)d : null;   // 2.0 is a whole number too

    private static JsonElement? Num(JsonElement s, string name) =>
        s.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number ? e : null;

    private static string Short(JsonElement e)
    {
        string text = e.GetRawText();
        return text.Length <= 80 ? text : text[..77] + "...";
    }
}
