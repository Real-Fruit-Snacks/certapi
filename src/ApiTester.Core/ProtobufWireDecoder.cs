using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ApiTester.Core;

/// <summary>Zero-dependency schemaless Protocol Buffers binary wire-format decoder. Decodes
/// varints, fixed32/fixed64, length-delimited UTF-8 strings, binary blobs, and heuristic nested
/// submessages without needing a <c>.proto</c> schema or <c>FileDescriptorSet</c>.</summary>
public static class ProtobufWireDecoder
{
    private const int DefaultMaxDepth = 8;
    private const int MaxFieldsPerMessage = 2048;
    private const int MaxGrpcFrames = 512;

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions CompactJson = new() { WriteIndented = false };
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static bool IsProtobufOrGrpcWebContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType)) return false;
        int semi = contentType.IndexOf(';');
        string media = (semi >= 0 ? contentType[..semi] : contentType).Trim();
        return media.Equals("application/protobuf", StringComparison.OrdinalIgnoreCase)
            || media.Equals("application/x-protobuf", StringComparison.OrdinalIgnoreCase)
            || media.Equals("application/grpc-web", StringComparison.OrdinalIgnoreCase)
            || media.Equals("application/grpc-web+proto", StringComparison.OrdinalIgnoreCase)
            || media.Equals("application/grpc-web-text", StringComparison.OrdinalIgnoreCase)
            || media.Equals("application/grpc-web-text+proto", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Decodes an HTTP/1.1 protobuf or gRPC-Web payload into formatted JSON. Returns
    /// <c>false</c> when <paramref name="contentType"/> is not protobuf/gRPC-Web or the bytes are
    /// not valid wire framing.</summary>
    public static bool TryDecodeHttpPayload(
        string? contentType, ReadOnlySpan<byte> body, out string? decodedJson, bool redactSecrets = false)
    {
        decodedJson = null;
        if (!IsProtobufOrGrpcWebContentType(contentType)) return false;
        int semi = contentType!.IndexOf(';');
        string media = (semi >= 0 ? contentType[..semi] : contentType).Trim().ToLowerInvariant();

        try
        {
            if (media.StartsWith("application/grpc-web-text", StringComparison.Ordinal))
            {
                if (!TryDecodeChunkedBase64(body, out byte[] raw)) return false;
                return TryDecodeGrpcFrames(raw, out decodedJson, redactSecrets);
            }
            if (media.StartsWith("application/grpc-web", StringComparison.Ordinal))
            {
                return TryDecodeGrpcFrames(body, out decodedJson, redactSecrets);
            }
            if (!TryDecodeMessage(body, 0, DefaultMaxDepth, out var obj)) return false;
            if (redactSecrets) RedactNode(obj);
            decodedJson = obj.ToJsonString(IndentedJson);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Decodes <c>application/grpc-web-text</c> streams where Envoy / ASP.NET Core
    /// base64-encode each length-prefixed frame independently (placing <c>=</c>/<c>==</c> padding
    /// between adjacent chunks in the same HTTP body).</summary>
    private static bool TryDecodeChunkedBase64(ReadOnlySpan<byte> body, out byte[] raw)
    {
        raw = Array.Empty<byte>();
        if (body.IsEmpty) return true;

        // Strip ASCII whitespace into a compact char buffer, then decode each padded segment independently.
        var clean = new StringBuilder(body.Length);
        foreach (byte b in body)
        {
            if (b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n') continue;
            if (b > 0x7F) return false;
            clean.Append((char)b);
        }
        if (clean.Length == 0) return true;

        string s = clean.ToString();
        using var ms = new MemoryStream((s.Length * 3) / 4);
        int pos = 0;
        while (pos < s.Length)
        {
            int eq = s.IndexOf('=', pos);
            int end;
            if (eq < 0)
            {
                end = s.Length;
            }
            else
            {
                end = eq;
                while (end < s.Length && s[end] == '=') end++;
            }
            string segment = s[pos..end];
            if (segment.Length % 4 != 0) return false;
            byte[] decoded = Convert.FromBase64String(segment);
            ms.Write(decoded, 0, decoded.Length);
            pos = end;
        }
        raw = ms.ToArray();
        return true;
    }

    /// <summary>Decodes a single raw protobuf message into a JSON string.</summary>
    public static string DecodeMessageToJson(ReadOnlySpan<byte> bytes, bool indented = true)
    {
        if (!TryDecodeMessage(bytes, 0, DefaultMaxDepth, out var obj))
            throw new FormatException("Payload is not valid Protocol Buffers wire format.");
        return obj.ToJsonString(indented ? IndentedJson : CompactJson);
    }

    /// <summary>Decodes a sequence of 5-byte length-prefixed gRPC / gRPC-Web frames.</summary>
    public static bool TryDecodeGrpcFrames(ReadOnlySpan<byte> framed, out string? decodedJson, bool redactSecrets = false)
    {
        decodedJson = null;
        if (framed.Length == 0)
        {
            decodedJson = "{}";
            return true;
        }

        var messages = new JsonArray();
        var trailers = new JsonObject();
        int pos = 0;
        int frameCount = 0;
        while (pos < framed.Length)
        {
            if (++frameCount > MaxGrpcFrames) return false;
            if (framed.Length - pos < 5) return false;
            byte flags = framed[pos];
            // Only bit 7 (trailer) and bit 0 (compressed) are defined by gRPC / gRPC-Web framing.
            if ((flags & 0x7E) != 0) return false;
            uint len = BinaryPrimitives.ReadUInt32BigEndian(framed.Slice(pos + 1, 4));
            pos += 5;
            if (len > (uint)(framed.Length - pos)) return false;
            var slice = framed.Slice(pos, (int)len);
            pos += (int)len;

            if ((flags & 0x80) != 0)
            {
                if ((flags & 0x01) != 0)
                {
                    trailers["_compressedTrailerBase64"] = JsonValue.Create(redactSecrets ? "[REDACTED]" : Convert.ToBase64String(slice));
                    continue;
                }
                string trailerText = Encoding.UTF8.GetString(slice);
                foreach (var line in trailerText.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
                {
                    int colon = line.IndexOf(':');
                    if (colon > 0)
                    {
                        string k = line[..colon].Trim();
                        string v = line[(colon + 1)..].Trim();
                        if (redactSecrets && SecretHeaders.IsSecret(k)) v = "[REDACTED]";
                        trailers[k] = JsonValue.Create(v);
                    }
                }
                continue;
            }

            if ((flags & 0x01) != 0)
            {
                messages.Add((JsonNode?)new JsonObject { ["_compressedBase64"] = JsonValue.Create(redactSecrets ? "[REDACTED]" : Convert.ToBase64String(slice)) });
                continue;
            }

            if (!TryDecodeMessage(slice, 0, DefaultMaxDepth, out var msgObj)) return false;
            if (redactSecrets) RedactNode(msgObj);
            messages.Add((JsonNode?)msgObj);
        }

        if (messages.Count == 1 && trailers.Count == 0)
        {
            decodedJson = messages[0]!.ToJsonString(IndentedJson);
            return true;
        }
        var envelope = new JsonObject();
        if (messages.Count == 1) envelope["message"] = messages[0]!.DeepClone();
        else envelope["messages"] = messages;
        if (trailers.Count > 0) envelope["trailers"] = trailers;
        decodedJson = envelope.ToJsonString(IndentedJson);
        return true;
    }

    private static void RedactNode(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            var keys = obj.Select(kv => kv.Key).ToList();
            foreach (string key in keys)
            {
                var val = obj[key];
                if (val is JsonValue jv && jv.TryGetValue<string>(out var s))
                {
                    if (LooksLikeSecretValue(s))
                        obj[key] = JsonValue.Create("[REDACTED]");
                }
                else
                {
                    RedactNode(val);
                }
            }
        }
        else if (node is JsonArray arr)
        {
            for (int i = 0; i < arr.Count; i++)
            {
                if (arr[i] is JsonValue jv && jv.TryGetValue<string>(out var s) && LooksLikeSecretValue(s))
                    arr[i] = JsonValue.Create("[REDACTED]");
                else
                    RedactNode(arr[i]);
            }
        }
    }

    private static bool LooksLikeSecretValue(string s)
    {
        if (string.IsNullOrEmpty(s)) return false;
        string trimmed = s.Trim();
        if (trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("eyJ", StringComparison.Ordinal) && trimmed.Count(c => c == '.') == 2 ||
            trimmed.StartsWith("ghp_", StringComparison.Ordinal) ||
            trimmed.StartsWith("gho_", StringComparison.Ordinal) ||
            trimmed.StartsWith("sk-", StringComparison.Ordinal) ||
            trimmed.StartsWith("AKIA", StringComparison.Ordinal) ||
            trimmed.Contains("-----BEGIN ", StringComparison.Ordinal))
            return true;
        return false;
    }

    public static bool TryDecodeMessage(ReadOnlySpan<byte> data, int depth, int maxDepth, out JsonObject result)
    {
        result = new JsonObject();
        if (depth > maxDepth) return false;

        int pos = 0;
        int fieldCount = 0;
        while (pos < data.Length)
        {
            if (++fieldCount > MaxFieldsPerMessage) return false;
            if (!TryReadVarint(data, ref pos, out ulong tag)) return false;
            ulong fieldNumber = tag >> 3;
            int wireType = (int)(tag & 0x7);
            if (fieldNumber == 0 || fieldNumber > 536_870_911 || (fieldNumber >= 19_000 && fieldNumber <= 19_999)) return false;

            JsonNode? value;
            switch (wireType)
            {
                case 0: // Varint
                    if (!TryReadVarint(data, ref pos, out ulong v)) return false;
                    value = v <= long.MaxValue ? JsonValue.Create((long)v) : JsonValue.Create(v.ToString(CultureInfo.InvariantCulture));
                    break;
                case 1: // 64-bit
                    if (data.Length - pos < 8) return false;
                    ulong u64 = BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(pos, 8));
                    double d64 = BitConverter.Int64BitsToDouble((long)u64);
                    pos += 8;
                    value = new JsonObject
                    {
                        ["fixed64"] = JsonValue.Create($"0x{u64:x16}"),
                        ["double"] = double.IsFinite(d64) ? JsonValue.Create(d64) : JsonValue.Create(d64.ToString(CultureInfo.InvariantCulture))
                    };
                    break;
                case 2: // Length-delimited
                    if (!TryReadVarint(data, ref pos, out ulong lenU64)) return false;
                    if (lenU64 > (ulong)(data.Length - pos)) return false;
                    var slice = data.Slice(pos, (int)lenU64);
                    pos += (int)lenU64;
                    value = DecodeLengthDelimited(slice, depth, maxDepth);
                    break;
                case 5: // 32-bit
                    if (data.Length - pos < 4) return false;
                    uint u32 = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
                    float f32 = BitConverter.Int32BitsToSingle((int)u32);
                    pos += 4;
                    value = new JsonObject
                    {
                        ["fixed32"] = JsonValue.Create($"0x{u32:x8}"),
                        ["float"] = float.IsFinite(f32) ? JsonValue.Create(f32) : JsonValue.Create(f32.ToString(CultureInfo.InvariantCulture))
                    };
                    break;
                default:
                    // Wire types 3/4 (deprecated groups) and 6/7 (invalid) are rejected.
                    return false;
            }

            string key = fieldNumber.ToString(CultureInfo.InvariantCulture);
            if (!result.TryGetPropertyValue(key, out var existing))
            {
                result[key] = value;
            }
            else if (existing is JsonArray arr)
            {
                arr.Add(value);
            }
            else
            {
                result[key] = new JsonArray(existing!.DeepClone(), value);
            }
        }
        return true;
    }

    private static JsonNode DecodeLengthDelimited(ReadOnlySpan<byte> slice, int depth, int maxDepth)
    {
        if (slice.Length == 0) return JsonValue.Create("");

        // Prefer UTF-8 string when every byte forms valid printable text (avoids misinterpreting
        // short ASCII strings like "Ada" or "hello" as nested protobuf messages).
        if (TryDecodePrintableUtf8(slice, out string? text) && text is not null)
            return JsonValue.Create(text)!;

        // Otherwise attempt nested message decoding when depth allows and at least one field parses cleanly.
        if (depth < maxDepth && TryDecodeMessage(slice, depth + 1, maxDepth, out var nested) && nested.Count > 0)
            return nested;

        return JsonValue.Create("base64:" + Convert.ToBase64String(slice));
    }

    private static bool TryDecodePrintableUtf8(ReadOnlySpan<byte> bytes, out string? text)
    {
        text = null;
        try
        {
            string s = StrictUtf8.GetString(bytes);
            foreach (char c in s)
            {
                if (c < 0x20 && c is not ('\t' or '\r' or '\n')) return false;
                if (c == 0x7f) return false;
            }
            text = s;
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static bool TryReadVarint(ReadOnlySpan<byte> data, ref int pos, out ulong value)
    {
        value = 0;
        int shift = 0;
        while (pos < data.Length && shift < 64)
        {
            byte b = data[pos++];
            // On the 10th byte (shift == 63), only bit 0 is representable in 64-bit unsigned;
            // bits 1..6 (0x7E) overflow uint64 and bit 7 (0x80) would exceed 10 bytes.
            if (shift == 63 && (b & 0xFE) != 0) return false;
            value |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return true;
            shift += 7;
        }
        return false;
    }

    /// <summary>Parses a raw wire payload supplied on the CLI: accepts <c>hex:...</c>,
    /// <c>base64:...</c>, plain hex bytes (even-length hex digits / whitespace), or empty string.</summary>
    public static byte[] ParseRawWireInput(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Array.Empty<byte>();
        string trimmed = raw.Trim();
        if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
            return Convert.FromBase64String(trimmed["base64:".Length..].Trim());
        if (trimmed.StartsWith("hex:", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed["hex:".Length..];
        string compact = new string(trimmed.Where(c => !char.IsWhiteSpace(c) && c != ':' && c != '-').ToArray());
        if (compact.Length == 0) return Array.Empty<byte>();
        if (compact.Length % 2 != 0)
            throw new FormatException("Wire input must be hex bytes (e.g. '0a03416461' or 'hex:0a 03 41 64 61') or 'base64:<...>'.");
        return Convert.FromHexString(compact);
    }

    // ---- Raw Wire-Tag AST (for zero-schema .proto inference) ------------------------------------

    public sealed record WireField(
        uint FieldNumber,
        int WireType,
        ulong VarintValue,
        ulong Fixed64Value,
        uint Fixed32Value,
        byte[] BytesValue);

    public sealed class WireMessage
    {
        public List<WireField> Fields { get; } = new();
    }

    /// <summary>Parses a single raw Protocol Buffers wire message into a lossless <see cref="WireMessage"/>
    /// preserving exact field numbers, wire types (0/1/2/5), and raw bytes.</summary>
    public static bool TryParseWireMessage(ReadOnlySpan<byte> data, out WireMessage? message)
    {
        message = null;
        var msg = new WireMessage();
        int pos = 0;
        int fieldCount = 0;
        while (pos < data.Length)
        {
            if (++fieldCount > MaxFieldsPerMessage) return false;
            if (!TryReadVarint(data, ref pos, out ulong tag)) return false;
            ulong fieldNumber = tag >> 3;
            int wireType = (int)(tag & 0x7);
            if (fieldNumber == 0 || fieldNumber > 536_870_911 || (fieldNumber >= 19_000 && fieldNumber <= 19_999)) return false;

            switch (wireType)
            {
                case 0:
                    if (!TryReadVarint(data, ref pos, out ulong v)) return false;
                    msg.Fields.Add(new WireField((uint)fieldNumber, 0, v, 0, 0, Array.Empty<byte>()));
                    break;
                case 1:
                    if (data.Length - pos < 8) return false;
                    ulong u64 = BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(pos, 8));
                    pos += 8;
                    msg.Fields.Add(new WireField((uint)fieldNumber, 1, 0, u64, 0, Array.Empty<byte>()));
                    break;
                case 2:
                    if (!TryReadVarint(data, ref pos, out ulong lenU64)) return false;
                    if (lenU64 > (ulong)(data.Length - pos)) return false;
                    byte[] slice = data.Slice(pos, (int)lenU64).ToArray();
                    pos += (int)lenU64;
                    msg.Fields.Add(new WireField((uint)fieldNumber, 2, 0, 0, 0, slice));
                    break;
                case 5:
                    if (data.Length - pos < 4) return false;
                    uint u32 = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
                    pos += 4;
                    msg.Fields.Add(new WireField((uint)fieldNumber, 5, 0, 0, u32, Array.Empty<byte>()));
                    break;
                default:
                    return false;
            }
        }
        message = msg;
        return true;
    }

    /// <summary>Extracts 1..N <see cref="WireMessage"/>s from raw protobuf bytes, 5-byte length-prefixed
    /// gRPC / gRPC-Web frames, or base64-encoded <c>application/grpc-web-text</c> frames.</summary>
    public static bool TryExtractWireMessages(ReadOnlySpan<byte> payload, string? contentType, out List<WireMessage> messages)
    {
        messages = new List<WireMessage>();
        if (payload.IsEmpty) return false;

        string media = "";
        if (!string.IsNullOrWhiteSpace(contentType))
        {
            int semi = contentType.IndexOf(';');
            media = (semi >= 0 ? contentType[..semi] : contentType).Trim().ToLowerInvariant();
        }

        ReadOnlySpan<byte> bytes = payload;
        if (media.StartsWith("application/grpc-web-text", StringComparison.Ordinal))
        {
            if (!TryDecodeChunkedBase64(payload, out byte[] decoded)) return false;
            bytes = decoded;
        }

        bool explicitlyFramed = media.StartsWith("application/grpc", StringComparison.Ordinal);
        bool looksFramed = !explicitlyFramed && bytes.Length >= 5 && (bytes[0] == 0x00 || bytes[0] == 0x80) &&
            BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(1, 4)) <= (uint)(bytes.Length - 5);

        if (explicitlyFramed || looksFramed)
        {
            int pos = 0;
            int frames = 0;
            while (pos < bytes.Length)
            {
                if (++frames > MaxGrpcFrames) return false;
                if (bytes.Length - pos < 5)
                    return !explicitlyFramed && TryFallbackRaw(bytes, messages);
                byte flags = bytes[pos];
                if ((flags & 0x7E) != 0)
                    return !explicitlyFramed && TryFallbackRaw(bytes, messages);
                uint len = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(pos + 1, 4));
                pos += 5;
                if (len > (uint)(bytes.Length - pos))
                    return !explicitlyFramed && TryFallbackRaw(bytes, messages);
                var slice = bytes.Slice(pos, (int)len);
                pos += (int)len;
                if ((flags & 0x80) != 0 || (flags & 0x01) != 0)
                    continue; // skip gRPC-Web trailer or compressed frame
                if (!TryParseWireMessage(slice, out var wm) || wm is null)
                    return !explicitlyFramed && TryFallbackRaw(bytes, messages);
                if (wm.Fields.Count > 0) messages.Add(wm);
            }
            if (messages.Count > 0) return true;
            if (explicitlyFramed) return false;
        }

        return TryFallbackRaw(bytes, messages);
    }

    private static bool TryFallbackRaw(ReadOnlySpan<byte> bytes, List<WireMessage> messages)
    {
        messages.Clear();
        if (!TryParseWireMessage(bytes, out var single) || single is null || single.Fields.Count == 0)
            return false;
        messages.Add(single);
        return true;
    }

    internal static bool IsPrintableUtf8(ReadOnlySpan<byte> bytes) =>
        TryDecodePrintableUtf8(bytes, out _);
}
