using System.Globalization;
using System.Text;

namespace ApiTester.Core;

/// <summary>Zero-schema Protocol Buffers <c>.proto</c> (proto3) schema inferrer. Merges raw wire-tag
/// observations across 1..N protobuf / gRPC / gRPC-Web samples from raw binary files, HAR 1.2
/// archives, or <c>.certsnap</c> cassettes to synthesize clean, compilable <c>syntax = "proto3";</c>
/// message definitions.</summary>
public static class ProtoSchemaInferrer
{
    private const int MaxDepth = 8;

    private static readonly HashSet<string> ProtoKeywords = new(StringComparer.Ordinal)
    {
        "syntax", "import", "weak", "public", "package", "option", "inf", "repeated", "optional",
        "required", "oneof", "map", "reserved", "to", "max", "enum", "message", "extend",
        "extensions", "service", "rpc", "returns", "stream", "double", "float", "int32", "int64",
        "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64",
        "bool", "string", "bytes", "true", "false"
    };

    private sealed class FieldObservation
    {
        public uint Number { get; }
        public int MaxOccurrencesInOneSample { get; set; }
        public HashSet<int> WireTypes { get; } = new();
        public List<ulong> Varints { get; } = new();
        public List<ulong> Fixed64s { get; } = new();
        public List<uint> Fixed32s { get; } = new();
        public List<byte[]> BytePayloads { get; } = new();

        public FieldObservation(uint number) => Number = number;
    }

    private sealed class MessageNode
    {
        public string Name { get; set; } = "InferredMessage";
        public SortedDictionary<uint, FieldObservation> Fields { get; } = new();
        public Dictionary<uint, MessageNode> NestedMessages { get; } = new();
    }

    public static string InferFromBinary(byte[] raw, string? contentType = null, string? packageName = null, string? rootMessageName = null)
    {
        if (raw is null || raw.Length == 0)
            throw new FormatException("Binary protobuf input is empty.");
        if (!ProtobufWireDecoder.TryExtractWireMessages(raw, contentType, out var msgs) || msgs.Count == 0)
            throw new FormatException("Input bytes are not valid Protocol Buffers or gRPC wire frames.");
        return Infer(msgs, packageName, rootMessageName);
    }

    public static string InferFromHar(Har har, string? host = null, string? packageName = null, string? rootMessageName = null)
    {
        ArgumentNullException.ThrowIfNull(har);
        var msgs = new List<ProtobufWireDecoder.WireMessage>();
        foreach (var e in har.Log.Entries)
        {
            if (!string.IsNullOrWhiteSpace(host) &&
                (!Uri.TryCreate(e.Request.Url, UriKind.Absolute, out var u) || !u.Host.Equals(host.Trim(), StringComparison.OrdinalIgnoreCase)))
                continue;

            bool reqB64 = string.Equals(e.Request.PostData?.Encoding, "base64", StringComparison.OrdinalIgnoreCase);
            TryCollectHarPayload(e.Request.PostData?.Text, e.Request.PostData?.MimeType, reqB64, msgs);
            bool respB64 = string.Equals(e.Response.Content.Encoding, "base64", StringComparison.OrdinalIgnoreCase);
            TryCollectHarPayload(e.Response.Content.Text, e.Response.Content.MimeType, respB64, msgs);
        }
        if (msgs.Count == 0)
            throw new FormatException("No protobuf or gRPC wire payloads were found in the HAR archive.");
        return Infer(msgs, packageName, rootMessageName);
    }

    public static string InferFromCassette(CassetteDocument cassette, string? packageName = null, string? rootMessageName = null)
    {
        ArgumentNullException.ThrowIfNull(cassette);
        var msgs = new List<ProtobufWireDecoder.WireMessage>();
        foreach (var e in cassette.Entries)
        {
            TryCollectCassetteBody(e.RequestBody, e.RequestBodyEncoding, e.RequestContentType, msgs);
            TryCollectCassetteBody(e.ResponseBody, e.ResponseBodyEncoding, e.ResponseContentType, msgs);
        }
        if (msgs.Count == 0)
            throw new FormatException("No protobuf or gRPC wire payloads were found in the cassette.");
        return Infer(msgs, packageName, rootMessageName);
    }

    public static string Infer(
        IEnumerable<ProtobufWireDecoder.WireMessage> samples,
        string? packageName = null,
        string? rootMessageName = null)
    {
        ArgumentNullException.ThrowIfNull(samples);
        var list = samples.Where(s => s is not null && s.Fields.Count > 0).ToList();
        if (list.Count == 0)
            throw new FormatException("At least one non-empty protobuf wire message sample is required.");

        string safePkg = SanitizePackageName(packageName);
        string safeRoot = SanitizeMessageName(rootMessageName, "InferredMessage");

        var root = BuildNode(safeRoot, list, depth: 0);

        var sb = new StringBuilder();
        sb.AppendLine("syntax = \"proto3\";");
        if (!string.IsNullOrEmpty(safePkg))
        {
            sb.AppendLine();
            sb.AppendLine($"package {safePkg};");
        }
        sb.AppendLine();
        EmitMessage(sb, root, indent: 0);
        return sb.ToString();
    }

    private static MessageNode BuildNode(string name, List<ProtobufWireDecoder.WireMessage> samples, int depth)
    {
        var node = new MessageNode { Name = name };
        foreach (var sample in samples)
        {
            var countsInSample = new Dictionary<uint, int>();
            foreach (var f in sample.Fields)
            {
                countsInSample[f.FieldNumber] = countsInSample.TryGetValue(f.FieldNumber, out int c) ? c + 1 : 1;
                if (!node.Fields.TryGetValue(f.FieldNumber, out var obs))
                {
                    obs = new FieldObservation(f.FieldNumber);
                    node.Fields[f.FieldNumber] = obs;
                }
                obs.WireTypes.Add(f.WireType);
                switch (f.WireType)
                {
                    case 0: obs.Varints.Add(f.VarintValue); break;
                    case 1: obs.Fixed64s.Add(f.Fixed64Value); break;
                    case 2: obs.BytePayloads.Add(f.BytesValue); break;
                    case 5: obs.Fixed32s.Add(f.Fixed32Value); break;
                }
            }
            foreach (var (fn, count) in countsInSample)
            {
                if (count > node.Fields[fn].MaxOccurrencesInOneSample)
                    node.Fields[fn].MaxOccurrencesInOneSample = count;
            }
        }

        // Recursively synthesize nested messages for length-delimited fields that consistently hold submessages
        if (depth < MaxDepth)
        {
            foreach (var (fn, obs) in node.Fields)
            {
                if (obs.WireTypes.Count == 1 && obs.WireTypes.Contains(2))
                {
                    var kind = ClassifyLengthDelimited(obs.BytePayloads, depth, out var nestedSamples);
                    if (kind == LengthDelimitedKind.Message && nestedSamples is { Count: > 0 })
                    {
                        string nestedName = $"Field{fn}Message";
                        if (string.Equals(nestedName, name, StringComparison.Ordinal))
                            nestedName = $"Field{fn}NestedMessage";
                        node.NestedMessages[fn] = BuildNode(nestedName, nestedSamples, depth + 1);
                    }
                }
            }
        }

        return node;
    }

    private enum LengthDelimitedKind { String, Message, PackedVarints, Bytes }

    private static LengthDelimitedKind ClassifyLengthDelimited(
        List<byte[]> payloads, int depth, out List<ProtobufWireDecoder.WireMessage>? nestedMessages)
    {
        nestedMessages = null;
        var nonEmpty = payloads.Where(p => p.Length > 0).ToList();
        if (nonEmpty.Count == 0) return LengthDelimitedKind.String;

        // 1. Prefer string when every non-empty sample is valid printable UTF-8 (matches ProtobufWireDecoder)
        if (nonEmpty.All(p => ProtobufWireDecoder.IsPrintableUtf8(p)))
            return LengthDelimitedKind.String;

        // 2. Try nested submessage when every non-empty sample parses cleanly as a wire message with reasonable tags
        if (depth < MaxDepth)
        {
            var parsed = new List<ProtobufWireDecoder.WireMessage>(nonEmpty.Count);
            bool allMessages = true;
            foreach (var p in nonEmpty)
            {
                if (ProtobufWireDecoder.TryParseWireMessage(p, out var wm) && wm is not null &&
                    wm.Fields.Count > 0 && wm.Fields.All(f => f.FieldNumber <= 10_000))
                {
                    parsed.Add(wm);
                }
                else
                {
                    allMessages = false;
                    break;
                }
            }
            if (allMessages && parsed.Count > 0)
            {
                nestedMessages = parsed;
                return LengthDelimitedKind.Message;
            }
        }

        // 3. Try packed repeated varints when every non-empty sample cleanly decodes as >= 2 varints
        bool allPackedVarints = nonEmpty.All(b => IsPackedVarintStream(b, minCount: 2));
        if (allPackedVarints)
            return LengthDelimitedKind.PackedVarints;

        return LengthDelimitedKind.Bytes;
    }

    private static bool IsPackedVarintStream(byte[] bytes, int minCount = 2)
    {
        if (bytes.Length < minCount) return false;
        int pos = 0;
        int count = 0;
        while (pos < bytes.Length)
        {
            if (!ProtobufWireDecoder.TryReadVarint(bytes, ref pos, out _))
                return false;
            count++;
        }
        return count >= minCount;
    }

    private static void EmitMessage(StringBuilder sb, MessageNode node, int indent)
    {
        string pad = new string(' ', indent * 2);
        string inner = new string(' ', (indent + 1) * 2);
        sb.AppendLine($"{pad}message {node.Name} {{");

        foreach (var (_, nested) in node.NestedMessages.OrderBy(kv => kv.Key))
        {
            EmitMessage(sb, nested, indent + 1);
            sb.AppendLine();
        }

        foreach (var (fn, obs) in node.Fields)
        {
            var (protoType, repeated) = ResolveFieldType(fn, obs, node);
            string prefix = repeated ? "repeated " : "";
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"{inner}{prefix}{protoType} field_{fn} = {fn};"));
        }

        sb.AppendLine($"{pad}}}");
    }

    private static (string ProtoType, bool Repeated) ResolveFieldType(uint fn, FieldObservation obs, MessageNode parent)
    {
        bool repeated = obs.MaxOccurrencesInOneSample > 1;
        if (obs.WireTypes.Count > 1)
        {
            // Proto3 allows repeated varints to appear as either unpacked wireType 0 or packed wireType 2 across samples
            // (including a 1-element packed varint). Never mistake printable UTF-8 strings for packed varints.
            if (obs.WireTypes.Count == 2 && obs.WireTypes.Contains(0) && obs.WireTypes.Contains(2) &&
                obs.BytePayloads.Count > 0 &&
                obs.BytePayloads.All(p => !ProtobufWireDecoder.IsPrintableUtf8(p) && IsPackedVarintStream(p, minCount: 1)))
                return ("int64", true);
            // Conflicting wire types observed for the same tag across samples -> fallback safely to bytes
            return ("bytes", repeated);
        }

        int wt = obs.WireTypes.First();
        switch (wt)
        {
            case 0:
                return ("int64", repeated);
            case 1:
                bool looksDouble = obs.Fixed64s.Count > 0 && obs.Fixed64s.All(bits =>
                {
                    double d = BitConverter.Int64BitsToDouble((long)bits);
                    if (!double.IsFinite(d)) return false;
                    if (bits == 0) return true;
                    double abs = Math.Abs(d);
                    return abs >= 1e-12 && abs <= 1e15;
                });
                return (looksDouble ? "double" : "fixed64", repeated);
            case 5:
                bool looksFloat = obs.Fixed32s.Count > 0 && obs.Fixed32s.All(bits =>
                {
                    float f = BitConverter.Int32BitsToSingle((int)bits);
                    if (!float.IsFinite(f)) return false;
                    if (bits == 0) return true;
                    float abs = Math.Abs(f);
                    return abs >= 1e-6f && abs <= 1e10f;
                });
                return (looksFloat ? "float" : "fixed32", repeated);
            case 2:
                if (parent.NestedMessages.TryGetValue(fn, out var nested))
                    return (nested.Name, repeated);
                var kind = ClassifyLengthDelimited(obs.BytePayloads, MaxDepth, out _);
                return kind switch
                {
                    LengthDelimitedKind.String => ("string", repeated),
                    LengthDelimitedKind.PackedVarints => ("int64", true),
                    _ => ("bytes", repeated)
                };
            default:
                return ("bytes", repeated);
        }
    }

    private static void TryCollectHarPayload(string? text, string? mimeType, bool base64Encoded, List<ProtobufWireDecoder.WireMessage> target)
    {
        if (string.IsNullOrEmpty(text)) return;
        bool isProtoMime = ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(mimeType)
            || (mimeType?.Contains("application/grpc", StringComparison.OrdinalIgnoreCase) == true);
        if (!isProtoMime) return;

        byte[] raw;
        if (base64Encoded)
        {
            try { raw = Convert.FromBase64String(text); }
            catch (FormatException) { return; }
        }
        else
        {
            raw = Encoding.Latin1.GetBytes(text);
        }
        if (ProtobufWireDecoder.TryExtractWireMessages(raw, mimeType, out var extracted))
            target.AddRange(extracted);
    }

    private static void TryCollectCassetteBody(string? body, string? encoding, string? contentType, List<ProtobufWireDecoder.WireMessage> target)
    {
        if (string.IsNullOrEmpty(body)) return;
        bool isProtoMime = ProtobufWireDecoder.IsProtobufOrGrpcWebContentType(contentType)
            || (contentType?.Contains("application/grpc", StringComparison.OrdinalIgnoreCase) == true);
        bool isOctetOrEmpty = string.IsNullOrWhiteSpace(contentType)
            || contentType.StartsWith("application/octet-stream", StringComparison.OrdinalIgnoreCase);
        if (!isProtoMime && !(isOctetOrEmpty && string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase)))
            return;

        byte[] raw;
        if (string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase))
        {
            try { raw = Convert.FromBase64String(body); }
            catch (FormatException) { return; }
        }
        else
        {
            raw = Encoding.UTF8.GetBytes(body);
        }
        if (ProtobufWireDecoder.TryExtractWireMessages(raw, contentType, out var extracted))
            target.AddRange(extracted);
    }

    private static string SanitizePackageName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "inferred.v1";
        var parts = new List<string>();
        foreach (string seg in raw.Trim().Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var sb = new StringBuilder();
            foreach (char c in seg)
                if (char.IsAsciiLetterOrDigit(c) || c == '_') sb.Append(char.ToLowerInvariant(c));
            if (sb.Length == 0) continue;
            if (char.IsDigit(sb[0])) sb.Insert(0, '_');
            string s = sb.ToString();
            if (ProtoKeywords.Contains(s)) s += "_pkg";
            parts.Add(s);
        }
        return parts.Count > 0 ? string.Join('.', parts) : "inferred.v1";
    }

    private static string SanitizeMessageName(string? raw, string fallback)
    {
        if (string.IsNullOrWhiteSpace(raw)) return fallback;
        var sb = new StringBuilder();
        bool capNext = true;
        foreach (char c in raw.Trim())
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                sb.Append(capNext ? char.ToUpperInvariant(c) : c);
                capNext = false;
            }
            else
            {
                capNext = true;
            }
        }
        if (sb.Length == 0) return fallback;
        if (char.IsDigit(sb[0])) sb.Insert(0, 'M');
        string s = sb.ToString();
        if (ProtoKeywords.Contains(s)) s += "Msg";
        return s;
    }
}
