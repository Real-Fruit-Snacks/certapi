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
    public static bool TryDecodeHttpPayload(string? contentType, ReadOnlySpan<byte> body, out string? decodedJson)
    {
        decodedJson = null;
        if (!IsProtobufOrGrpcWebContentType(contentType)) return false;
        int semi = contentType!.IndexOf(';');
        string media = (semi >= 0 ? contentType[..semi] : contentType).Trim().ToLowerInvariant();

        try
        {
            if (media.StartsWith("application/grpc-web-text", StringComparison.Ordinal))
            {
                string b64 = Encoding.ASCII.GetString(body).Trim();
                byte[] raw = b64.Length == 0 ? Array.Empty<byte>() : Convert.FromBase64String(b64);
                return TryDecodeGrpcFrames(raw, out decodedJson);
            }
            if (media.StartsWith("application/grpc-web", StringComparison.Ordinal))
            {
                return TryDecodeGrpcFrames(body, out decodedJson);
            }
            if (!TryDecodeMessage(body, 0, DefaultMaxDepth, out var obj)) return false;
            decodedJson = obj.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Decodes a single raw protobuf message into a JSON string.</summary>
    public static string DecodeMessageToJson(ReadOnlySpan<byte> bytes, bool indented = true)
    {
        if (!TryDecodeMessage(bytes, 0, DefaultMaxDepth, out var obj))
            throw new FormatException("Payload is not valid Protocol Buffers wire format.");
        return obj.ToJsonString(new JsonSerializerOptions { WriteIndented = indented });
    }

    /// <summary>Decodes a sequence of 5-byte length-prefixed gRPC / gRPC-Web frames.</summary>
    public static bool TryDecodeGrpcFrames(ReadOnlySpan<byte> framed, out string? decodedJson)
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
        while (pos < framed.Length)
        {
            if (framed.Length - pos < 5) return false;
            byte flags = framed[pos];
            uint len = BinaryPrimitives.ReadUInt32BigEndian(framed.Slice(pos + 1, 4));
            pos += 5;
            if (len > (uint)(framed.Length - pos)) return false;
            var slice = framed.Slice(pos, (int)len);
            pos += (int)len;

            if ((flags & 0x80) != 0)
            {
                string trailerText = Encoding.UTF8.GetString(slice);
                foreach (var line in trailerText.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
                {
                    int colon = line.IndexOf(':');
                    if (colon > 0)
                        trailers[line[..colon].Trim()] = JsonValue.Create(line[(colon + 1)..].Trim());
                }
                continue;
            }

            if ((flags & 0x01) != 0)
            {
                messages.Add((JsonNode?)new JsonObject { ["_compressedBase64"] = JsonValue.Create(Convert.ToBase64String(slice)) });
                continue;
            }

            if (!TryDecodeMessage(slice, 0, DefaultMaxDepth, out var msgObj)) return false;
            messages.Add((JsonNode?)msgObj);
        }

        if (messages.Count == 1 && trailers.Count == 0)
        {
            decodedJson = messages[0]!.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
            return true;
        }
        var envelope = new JsonObject();
        if (messages.Count == 1) envelope["message"] = messages[0]!.DeepClone();
        else envelope["messages"] = messages;
        if (trailers.Count > 0) envelope["trailers"] = trailers;
        decodedJson = envelope.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        return true;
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
            if (fieldNumber == 0 || fieldNumber > 536_870_911) return false;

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
            var strict = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            string s = strict.GetString(bytes);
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
}
