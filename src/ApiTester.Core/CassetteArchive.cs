using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

[JsonSourceGenerationOptions(
    GenerationMode = JsonSourceGenerationMode.Metadata,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(CassetteDocument))]
internal sealed partial class CassetteJson : JsonSerializerContext
{
    /// <summary>As Default, indented. The same generated code with different options, so the exe holds it once.</summary>
    internal static CassetteJson Indented => field ??= new(new JsonSerializerOptions(Default.Options) { WriteIndented = true });
}

public sealed class CassetteDocument
{
    public int SchemaVersion { get; set; } = 1;
    public string Format { get; set; } = "certsnap";
    public string? ToolVersion { get; set; }
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public bool SecretsIncluded { get; set; }
    /// <summary>Required: without it any other JSON file, a HAR most of all, would read as an empty cassette.</summary>
    [System.Text.Json.Serialization.JsonRequired]
    public List<CassetteEntry> Entries { get; set; } = new();
}

public sealed class CassetteEntry
{
    public int Index { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>Protocol tag: <c>http1</c>, <c>http2</c>, <c>http3</c>, <c>sse</c>, <c>ws</c>, or <c>grpc</c>.</summary>
    public string Protocol { get; set; } = "http1";
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = "";
    public List<CassetteHeader> RequestHeaders { get; set; } = new();
    public string? RequestBody { get; set; }
    /// <summary><c>null</c> for UTF-8 text, or <c>"base64"</c> for binary bytes.</summary>
    public string? RequestBodyEncoding { get; set; }
    public string? RequestContentType { get; set; }
    public int StatusCode { get; set; }
    public string? StatusText { get; set; }
    public List<CassetteHeader> ResponseHeaders { get; set; } = new();
    public string? ResponseBody { get; set; }
    /// <summary><c>null</c> for UTF-8 text, or <c>"base64"</c> for binary bytes.</summary>
    public string? ResponseBodyEncoding { get; set; }
    public string? ResponseContentType { get; set; }
    public double ElapsedMs { get; set; }
    public CassetteTlsMetadata? Tls { get; set; }
    public List<CassetteFrame>? Frames { get; set; }
}

public sealed record CassetteHeader(string Name, string Value);

public sealed class CassetteTlsMetadata
{
    public string? Protocol { get; set; }
    public bool ClientCertificateSent { get; set; }
    public string? ClientCertificateSubject { get; set; }
    public string? ServerCertificateThumbprint { get; set; }
    public bool ViaProxy { get; set; }
}

public sealed class CassetteFrame
{
    /// <summary><c>send</c> (client -> server) or <c>recv</c> (server -> client).</summary>
    public string Direction { get; set; } = "recv";
    public string? Event { get; set; }
    public string? Id { get; set; }
    /// <summary>WebSocket opcode: <c>text</c>, <c>binary</c>, or <c>close</c>.</summary>
    public string? Opcode { get; set; }
    public string Payload { get; set; } = "";
    /// <summary><c>null</c> for UTF-8 text, or <c>"base64"</c> for binary payloads.</summary>
    public string? Encoding { get; set; }
    public long OffsetMs { get; set; }
}

public sealed class CassetteEntryDiff
{
    /// <summary>Its place in the left cassette, or in the right one when only that has it.</summary>
    public int Index { get; set; }
    /// <summary>The place of the entry it was compared with; null when the right cassette has none.</summary>
    public int? RightIndex { get; set; }
    public string Method { get; set; } = "";
    public string Url { get; set; } = "";
    public bool Identical { get; set; }
    public int? LeftStatus { get; set; }
    public int? RightStatus { get; set; }
    public List<string> Differences { get; set; } = new();
}

public sealed class CassetteDiffReport
{
    public string LeftSource { get; set; } = "";
    public string RightSource { get; set; } = "";
    public int TotalCompared { get; set; }
    public int IdenticalCount { get; set; }
    /// <summary>Everything that is not identical, with the entries only one side has.</summary>
    public int DifferentCount { get; set; }
    public int AddedCount { get; set; }
    public int MissingCount { get; set; }
    public bool Identical => DifferentCount == 0;
    public List<CassetteEntryDiff> Entries { get; set; } = new();
}

/// <summary>Self-contained, versioned <c>.certsnap</c> time-travel cassette archive (plain JSON or
/// GZip-compressed, auto-detected by <c>0x1F 0x8B</c> magic bytes) with a hard 64 MiB streaming
/// decompression cap, full default secret redaction across URLs, headers, bodies, and SSE/WebSocket
/// frames, golden-master diffing, and HAR 1.2 export.</summary>
public static class CassetteArchive
{
    public const int CurrentSchemaVersion = 1;
    public const long MaxCassetteBytes = 64L * 1024 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    // Made at run time: compiled into the program, an expression takes several KB and is no faster here.
    private static Regex? _jwtRegex;
    private static Regex JwtRegex() => _jwtRegex ??= new Regex(@"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*(?![A-Za-z0-9_\-\.])", RegexOptions.CultureInvariant);

    private static Regex? _authSchemeRegex;
    private static Regex AuthSchemeRegex() => _authSchemeRegex ??= new Regex(@"(?i)\b(Bearer|Basic|Digest|Negotiate|NTLM|Token|ApiKey|AWS4-HMAC-SHA256)\s+([A-Za-z0-9._~+/=:-]{6,})", RegexOptions.CultureInvariant);

    private static Regex? _urlTokenRegex;
    private static Regex UrlTokenRegex() => _urlTokenRegex ??= new Regex(@"(?:https?|wss?)://[^\s""'<>]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> VolatileHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Date", "Age", "ETag", "Last-Modified", "Expires", "X-Request-Id", "X-Correlation-Id",
        "X-Trace-Id", "Traceparent", "Server-Timing", "CF-RAY", "X-Amzn-RequestId", "Content-Length",
        "Connection", "Keep-Alive", "Transfer-Encoding"
    };

    /// <summary>Write <paramref name="document"/> atomically to <paramref name="path"/> (GZip-compressed
    /// by default, or indented JSON when <paramref name="compress"/> is false). A document that
    /// <see cref="Load(string, long)"/> would refuse for its size is not written: the file at
    /// <paramref name="path"/> stays as it was.</summary>
    /// <exception cref="InvalidDataException">The document is over <see cref="MaxCassetteBytes"/>.</exception>
    public static void Save(CassetteDocument document, string path, bool compress = true)
    {
        ArgumentNullException.ThrowIfNull(document);
        string full = Path.GetFullPath(path);
        if (Path.GetDirectoryName(full) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);

        string tmp = $"{full}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                if (compress)
                {
                    using var gz = new GZipStream(fs, CompressionLevel.Optimal, leaveOpen: false);
                    JsonSerializer.Serialize(new CountingStream(gz, MaxCassetteBytes), document, CassetteJson.Default.CassetteDocument);
                }
                else
                {
                    JsonSerializer.Serialize(new CountingStream(fs, MaxCassetteBytes), document, CassetteJson.Indented.CassetteDocument);
                }
            }
            AppState.ReplaceWithRetry(tmp, full);
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    /// <summary>Load a <c>.certsnap</c> file (auto-detecting GZip by <c>0x1F 0x8B</c> magic bytes)
    /// while enforcing the streaming <see cref="MaxCassetteBytes"/> (64 MiB) decompression cap.</summary>
    public static CassetteDocument Load(string path, long maxBytes = MaxCassetteBytes)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"Cassette file not found: {path}", path);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        return Load(fs, maxBytes);
    }

    /// <summary>Load a cassette from an arbitrary stream (seekable or non-seekable) while enforcing
    /// a hard streaming byte limit so gzip bombs abort immediately without buffering unbounded output.</summary>
    public static CassetteDocument Load(Stream source, long maxBytes = MaxCassetteBytes)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (maxBytes <= 0) throw new ArgumentOutOfRangeException(nameof(maxBytes));

        byte[] header = new byte[2];
        int headerRead = ReadAtLeastUpTo(source, header, 2);
        if (headerRead == 0)
            throw new FormatException("Cassette file is empty.");

        bool isGzip = headerRead == 2 && header[0] == 0x1F && header[1] == 0x8B;
        using var combined = new PrefixStream(header, headerRead, source);
        Stream effective = isGzip
            ? new GZipStream(combined, CompressionMode.Decompress, leaveOpen: true)
            : combined;
        try
        {
            using var bounded = new BoundedReadStream(effective, maxBytes);
            CassetteDocument? doc;
            try
            {
                doc = JsonSerializer.Deserialize(bounded, CassetteJson.Default.CassetteDocument);
            }
            catch (JsonException ex)
            {
                if (ex.Message.Contains("missing required properties", StringComparison.Ordinal))
                    throw new FormatException("This is not a cassette: it has no \"entries\". (A HAR file is not one either; `certapi run <file.har>` replays it.)", ex);
                throw new FormatException($"Invalid cassette JSON: {ImportText.Reason(ex)}", ex);
            }
            if (doc is null || doc.SchemaVersion < 1 || doc.Entries is null)
                throw new FormatException("Invalid cassette archive: missing schemaVersion or entries.");
            if (!string.IsNullOrEmpty(doc.Format) && !doc.Format.Equals("certsnap", StringComparison.OrdinalIgnoreCase))
                throw new FormatException($"Unsupported cassette format '{doc.Format}'.");
            return doc;
        }
        finally
        {
            if (isGzip) effective.Dispose();
        }
    }

    /// <summary>Append a single recorded entry to a <c>.certsnap</c> file atomically under a per-file
    /// cross-process mutex (creating the archive if absent).</summary>
    public static void AppendEntry(
        string path,
        CassetteEntry entry,
        bool compress = true,
        bool includeSecrets = false,
        string? toolVersion = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string full = Path.GetFullPath(path);
        WorkspaceStore.RunWithLock(full, () =>
        {
            var doc = OpenToAppend(full, includeSecrets, toolVersion);
            entry.Index = doc.Entries.Count;
            doc.Entries.Add(entry);
            Save(doc, full, compress);
        });
    }

    /// <summary>Append <paramref name="entries"/> in order, reading and writing the file once. An entry
    /// that would take the cassette past <see cref="MaxCassetteBytes"/> is left out and returned, so
    /// that a long recording keeps everything that fits.</summary>
    public static IReadOnlyList<CassetteEntry> AppendEntries(
        string path, IReadOnlyList<CassetteEntry> entries, bool includeSecrets = false, string? toolVersion = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        string full = Path.GetFullPath(path);
        var leftOut = new List<CassetteEntry>();
        WorkspaceStore.RunWithLock(full, () =>
        {
            bool exists = File.Exists(full);
            var doc = OpenToAppend(full, includeSecrets, toolVersion);
            int before = doc.Entries.Count;
            var counter = new CountingStream(Stream.Null, long.MaxValue);
            JsonSerializer.Serialize(counter, doc, CassetteJson.Default.CassetteDocument);
            long size = counter.Written;
            foreach (var entry in entries)
            {
                entry.Index = doc.Entries.Count;
                long more = SizeOf(entry) + 1;   // and the comma before it
                if (size + more > MaxCassetteBytes) { leftOut.Add(entry); continue; }
                size += more;
                doc.Entries.Add(entry);
            }
            if (doc.Entries.Count > before || !exists) Save(doc, full);
        });
        return leftOut;
    }

    private static CassetteDocument OpenToAppend(string path, bool includeSecrets, string? toolVersion)
    {
        if (!File.Exists(path)) return new CassetteDocument { ToolVersion = toolVersion, SecretsIncluded = includeSecrets };
        var doc = Load(path);
        if (includeSecrets) doc.SecretsIncluded = true;
        return doc;
    }

    /// <summary>The bytes an entry takes in a cassette before compression, which is what
    /// <see cref="MaxCassetteBytes"/> limits.</summary>
    internal static long SizeOf(CassetteEntry entry)
    {
        var counter = new CountingStream(Stream.Null, long.MaxValue);
        JsonSerializer.Serialize(counter, entry, CassetteJson.Default.CassetteEntry);
        return counter.Written;
    }

    /// <summary>Create a redacted (or opt-in raw) <see cref="CassetteEntry"/> from an HTTP exchange.</summary>
    public static CassetteEntry FromExchange(
        int index,
        ApiRequest request,
        ApiResponse response,
        bool includeSecrets = false,
        string? protocol = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(response);

        string recordedUrl = HarWriter.RecordedUrl(request.Url, includeSecrets);
        var reqHeaders = RedactHeaders(request.Headers, includeSecrets);
        var respHeaders = RedactHeaders(response.Headers, includeSecrets);

        string? reqBody = null;
        string? reqEnc = null;
        string? reqType = request.ContentType;
        if (request.Parts is { Count: > 0 } parts)
        {
            // Kept as the body it is sent as; one that is not (too large, a file gone by now) stays out,
            // and a replay then says so.
            var form = HarWriter.FromParts(parts, includeSecrets);
            reqType = form.MimeType;
            if (form.Text.Length > 0) (reqBody, reqEnc) = (form.Text, form.Encoding);
            if (!includeSecrets) RedactRecorded(ref reqBody, ref reqEnc, reqType, reqHeaders);
        }
        else if (request.BodyBytes is { Length: > 0 } rawReq)
        {
            EncodeBody(Uncompressed(rawReq, reqHeaders), request.ContentType, includeSecrets, out reqBody, out reqEnc);
        }
        else if (!string.IsNullOrEmpty(request.Body))
        {
            reqBody = includeSecrets ? request.Body : RedactTextPayload(request.Body, request.ContentType);
        }

        string? respBody = null;
        string? respEnc = null;
        if (response.Body is { Length: > 0 })
            EncodeBody(Uncompressed(response.Body, respHeaders), response.ContentType, includeSecrets, out respBody, out respEnc);

        string resolvedProto = protocol ?? InferProtocol(response);
        CassetteTlsMetadata? tls = response.Connection is { } conn
            ? new CassetteTlsMetadata
            {
                Protocol = conn.TlsProtocol,
                ClientCertificateSent = conn.ClientCertificateSent,
                ClientCertificateSubject = conn.ClientCertificateSubject,
                ServerCertificateThumbprint = conn.ServerCertificateThumbprint,
                ViaProxy = conn.ViaProxy
            }
            : null;

        return new CassetteEntry
        {
            Index = index,
            TimestampUtc = DateTimeOffset.UtcNow,
            Protocol = resolvedProto,
            Method = request.Method.Method,
            Url = recordedUrl,
            RequestHeaders = reqHeaders,
            RequestBody = reqBody,
            RequestBodyEncoding = reqEnc,
            RequestContentType = reqType,
            StatusCode = response.StatusCode ?? 0,
            StatusText = response.ReasonPhrase,
            ResponseHeaders = respHeaders,
            ResponseBody = respBody,
            ResponseBodyEncoding = respEnc,
            ResponseContentType = response.ContentType,
            ElapsedMs = Math.Round(response.Elapsed.TotalMilliseconds, 2),
            Tls = tls
        };
    }

    /// <summary>Create a redacted (or opt-in raw) streaming <see cref="CassetteEntry"/> for SSE or WebSocket.</summary>
    public static CassetteEntry FromFrames(
        int index,
        string protocol,
        string method,
        string url,
        IEnumerable<KeyValuePair<string, string>>? requestHeaders,
        int statusCode,
        IEnumerable<KeyValuePair<string, string>>? responseHeaders,
        IEnumerable<CassetteFrame> frames,
        double elapsedMs = 0,
        bool includeSecrets = false)
    {
        var sanitizedFrames = new List<CassetteFrame>();
        foreach (var f in frames)
        {
            sanitizedFrames.Add(new CassetteFrame
            {
                Direction = f.Direction,
                Event = f.Event,
                Id = f.Id,
                Opcode = f.Opcode,
                Payload = includeSecrets ? f.Payload : RedactFrame(f),
                Encoding = f.Encoding,
                OffsetMs = f.OffsetMs
            });
        }

        return new CassetteEntry
        {
            Index = index,
            TimestampUtc = DateTimeOffset.UtcNow,
            Protocol = protocol,
            Method = method.ToUpperInvariant(),
            Url = HarWriter.RecordedUrl(url, includeSecrets),
            RequestHeaders = RedactHeaders(requestHeaders ?? Array.Empty<KeyValuePair<string, string>>(), includeSecrets),
            StatusCode = statusCode,
            ResponseHeaders = RedactHeaders(responseHeaders ?? Array.Empty<KeyValuePair<string, string>>(), includeSecrets),
            ResponseContentType = protocol == "sse" ? "text/event-stream" : null,
            ElapsedMs = Math.Round(elapsedMs, 2),
            Frames = sanitizedFrames
        };
    }

    /// <summary>Convert a HAR 1.2 archive into a <see cref="CassetteDocument"/>, applying full default
    /// secret redaction across URLs, headers, and bodies unless <paramref name="includeSecrets"/> is true.</summary>
    public static CassetteDocument FromHar(Har har, bool includeSecrets = false, string? toolVersion = null)
    {
        ArgumentNullException.ThrowIfNull(har);
        var doc = new CassetteDocument
        {
            ToolVersion = toolVersion,
            SecretsIncluded = includeSecrets
        };

        int idx = 0;
        foreach (var e in har.Log.Entries)
        {
            string url = HarWriter.RecordedUrl(e.Request.Url, includeSecrets);
            // A browser lists HTTP/2's :method, :path and so on among the headers; they are none.
            var reqHeaders = RedactHeaders(e.Request.Headers.Where(h => !h.Name.StartsWith(':')).Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), includeSecrets);
            var respHeaders = RedactHeaders(e.Response.Headers.Where(h => !h.Name.StartsWith(':')).Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), includeSecrets);

            string? reqBody = null;
            string? reqEnc = null;
            string? reqCt = e.Request.PostData?.MimeType;
            if (e.Request.PostData is { } pd && !string.IsNullOrEmpty(pd.Text))
            {
                if (string.Equals(pd.Encoding, "base64", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        byte[] raw = Uncompressed(Convert.FromBase64String(pd.Text), reqHeaders);
                        EncodeBody(raw, reqCt, includeSecrets, out reqBody, out reqEnc);
                    }
                    catch (FormatException)
                    {
                        reqBody = includeSecrets ? pd.Text : RedactTextPayload(pd.Text, reqCt);   // text after all
                    }
                }
                else
                {
                    reqBody = includeSecrets ? pd.Text : RedactTextPayload(pd.Text, reqCt);
                }
            }

            string? respBody = null;
            string? respEnc = null;
            string? respCt = string.IsNullOrWhiteSpace(e.Response.Content.MimeType) ? null : e.Response.Content.MimeType;
            if (!string.IsNullOrEmpty(e.Response.Content.Text))
            {
                if (string.Equals(e.Response.Content.Encoding, "base64", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        byte[] raw = Uncompressed(Convert.FromBase64String(e.Response.Content.Text), respHeaders);
                        EncodeBody(raw, respCt, includeSecrets, out respBody, out respEnc);
                    }
                    catch (FormatException)
                    {
                        respBody = includeSecrets ? e.Response.Content.Text : RedactTextPayload(e.Response.Content.Text, respCt);
                    }
                }
                else
                {
                    // Text is a decoded body, whatever its headers still say.
                    if (EncodingOf(respHeaders) is not null) DropEncoding(respHeaders);
                    respBody = includeSecrets ? e.Response.Content.Text : RedactTextPayload(e.Response.Content.Text, respCt);
                }
            }

            string proto = ProtocolOf(e.Request.HttpVersion);
            if (respCt is not null && respCt.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase))
                proto = "sse";

            CassetteTlsMetadata? tls = e.Certapi is { } c
                ? new CassetteTlsMetadata
                {
                    Protocol = c.TlsProtocol,
                    ClientCertificateSent = c.ClientCertificateSent,
                    ClientCertificateSubject = c.ClientCertificateSubject,
                    ServerCertificateThumbprint = c.ServerCertificateThumbprint,
                    ViaProxy = c.ViaProxy
                }
                : null;

            doc.Entries.Add(new CassetteEntry
            {
                Index = idx++,
                TimestampUtc = e.StartedDateTime == default ? DateTimeOffset.UtcNow : e.StartedDateTime.ToUniversalTime(),
                Protocol = proto,
                Method = e.Request.Method.ToUpperInvariant(),
                Url = url,
                RequestHeaders = reqHeaders,
                RequestBody = reqBody,
                RequestBodyEncoding = reqEnc,
                RequestContentType = string.IsNullOrWhiteSpace(reqCt) ? null : reqCt,
                StatusCode = e.Response.Status,
                StatusText = e.Response.StatusText,
                ResponseHeaders = respHeaders,
                ResponseBody = respBody,
                ResponseBodyEncoding = respEnc,
                ResponseContentType = respCt,
                ElapsedMs = Math.Round(e.Time, 2),
                Tls = tls
            });
        }

        return doc;
    }

    /// <summary>Export a <see cref="CassetteDocument"/> to a HAR 1.2 <see cref="Har"/> document,
    /// routing every URL through <see cref="HarWriter.RecordedUrl"/>.</summary>
    public static Har ExportHar(CassetteDocument document, bool includeSecrets = false, string? version = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (!includeSecrets) document = RedactDocument(document);
        var har = new Har
        {
            Log = new HarLog
            {
                Version = "1.2",
                Creator = new HarCreator("certapi", version ?? document.ToolVersion ?? "")
            }
        };

        foreach (var e in document.Entries)
        {
            string recordedUrl = HarWriter.RecordedUrl(e.Url, includeSecrets);
            var (_, rawQuery) = QueryString.Split(recordedUrl);
            var queryString = QueryString.Parse(rawQuery).Select(q => new HarNameValue(q.Key, q.Value)).ToList();

            var reqHeaders = RedactHeaders(e.RequestHeaders.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), includeSecrets)
                .Select(h => new HarNameValue(h.Name, h.Value)).ToList();
            var respHeaders = RedactHeaders(e.ResponseHeaders.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), includeSecrets)
                .Select(h => new HarNameValue(h.Name, h.Value)).ToList();

            HarPostData? postData = null;
            if (!string.IsNullOrEmpty(e.RequestBody))
            {
                bool isB64 = string.Equals(e.RequestBodyEncoding, "base64", StringComparison.OrdinalIgnoreCase);
                postData = new HarPostData
                {
                    MimeType = e.RequestContentType ?? (isB64 ? "application/octet-stream" : ""),
                    Text = isB64 || includeSecrets ? e.RequestBody : RedactTextPayload(e.RequestBody, e.RequestContentType),
                    Encoding = isB64 ? "base64" : null
                };
            }

            byte[] respBytes = DecodeResponseBodyBytes(e, includeSecrets);
            // One kept as base64 stays that: it may be compressed, as its headers say.
            var content = string.Equals(e.ResponseBodyEncoding, "base64", StringComparison.OrdinalIgnoreCase)
                ? new HarContent { Size = respBytes.Length, MimeType = e.ResponseContentType ?? "", Text = e.ResponseBody ?? "", Encoding = "base64" }
                : HarContent.From(respBytes, e.ResponseContentType);
            if (e.Frames is { Count: > 0 } && string.IsNullOrEmpty(content.Text))
            {
                string joined = string.Join("\n", e.Frames.Select(f =>
                    $"[+{f.OffsetMs}ms {f.Direction}{(f.Event is null ? "" : " " + f.Event)}] {(includeSecrets ? f.Payload : RedactTextPayload(f.Payload, null))}"));
                content.Text = joined;
                content.Size = Encoding.UTF8.GetByteCount(joined);
            }

            string redirectUrl = "";
            if (e.StatusCode is >= 300 and < 400)
            {
                var loc = e.ResponseHeaders.FirstOrDefault(h => h.Name.Equals("Location", StringComparison.OrdinalIgnoreCase));
                if (loc is not null) redirectUrl = includeSecrets ? loc.Value : RedactUrlOrRelative(loc.Value);
            }

            HarCertapi? certapi = e.Tls is { } t
                ? new HarCertapi
                {
                    ClientCertificateSent = t.ClientCertificateSent,
                    ClientCertificateSubject = t.ClientCertificateSubject,
                    TlsProtocol = t.Protocol,
                    ServerCertificateThumbprint = t.ServerCertificateThumbprint,
                    ViaProxy = t.ViaProxy
                }
                : null;

            har.Log.Entries.Add(new HarEntry
            {
                StartedDateTime = e.TimestampUtc,
                Time = e.ElapsedMs,
                Request = new HarRequest
                {
                    Method = e.Method,
                    Url = recordedUrl,
                    HttpVersion = e.Protocol switch { "http2" or "grpc" => "HTTP/2", "http3" => "HTTP/3", _ => "HTTP/1.1" },
                    Headers = reqHeaders,
                    QueryString = queryString,
                    PostData = postData
                },
                Response = new HarResponse
                {
                    Status = e.StatusCode,
                    StatusText = e.StatusText ?? "",
                    HttpVersion = e.Protocol switch { "http2" or "grpc" => "HTTP/2", "http3" => "HTTP/3", _ => "HTTP/1.1" },
                    Headers = respHeaders,
                    Content = content,
                    RedirectUrl = redirectUrl
                },
                Timings = new HarTimings { Wait = e.ElapsedMs },
                Certapi = certapi
            });
        }

        return har;
    }

    /// <summary>Decode an entry's request body bytes cleanly (handling both UTF-8 text and base64).</summary>
    public static byte[] DecodeRequestBodyBytes(CassetteEntry entry)
    {
        if (string.IsNullOrEmpty(entry.RequestBody)) return Array.Empty<byte>();
        if (string.Equals(entry.RequestBodyEncoding, "base64", StringComparison.OrdinalIgnoreCase))
            return Convert.FromBase64String(entry.RequestBody);
        return Utf8NoBom.GetBytes(entry.RequestBody);
    }

    /// <summary>Decode an entry's response body bytes cleanly (handling both UTF-8 text and base64).</summary>
    public static byte[] DecodeResponseBodyBytes(CassetteEntry entry, bool includeSecrets = true)
    {
        if (string.IsNullOrEmpty(entry.ResponseBody)) return Array.Empty<byte>();
        if (string.Equals(entry.ResponseBodyEncoding, "base64", StringComparison.OrdinalIgnoreCase))
        {
            byte[] raw = Convert.FromBase64String(entry.ResponseBody);
            return includeSecrets ? raw : RedactBytes(raw, entry.ResponseContentType);
        }
        string text = includeSecrets ? entry.ResponseBody : RedactTextPayload(entry.ResponseBody, entry.ResponseContentType);
        return Utf8NoBom.GetBytes(text);
    }

    /// <summary>Compare two cassettes entry by entry (status, non-volatile headers, JSON/text body,
    /// and SSE/WS frame sequences). Entries belong together by method and address without the host, the
    /// n-th request to an address with the n-th; one that only one side has is a difference.</summary>
    public static CassetteDiffReport Diff(
        CassetteDocument left,
        CassetteDocument right,
        string leftSource = "left",
        string rightSource = "right")
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);

        var report = new CassetteDiffReport { LeftSource = leftSource, RightSource = rightSource };
        bool preserveNumeric = left.SecretsIncluded && right.SecretsIncluded;

        // For each address the first entry of the right cassette not yet taken, and for each entry the
        // next one with its address.
        var first = new Dictionary<string, int>(StringComparer.Ordinal);
        var next = new int[right.Entries.Count];
        for (int r = next.Length - 1; r >= 0; r--)
        {
            string key = PairingKey(right.Entries[r]);
            next[r] = first.TryGetValue(key, out int later) ? later : -1;
            first[key] = r;
        }

        var taken = new bool[right.Entries.Count];
        for (int l = 0; l < left.Entries.Count; l++)
        {
            string key = PairingKey(left.Entries[l]);
            CassetteEntry? partner = null;
            if (first.TryGetValue(key, out int r) && r >= 0)
            {
                partner = right.Entries[r];
                taken[r] = true;
                first[key] = next[r];
            }
            else report.MissingCount++;
            var diff = ComparePair(l, left.Entries[l], partner, preserveNumeric);
            if (partner is not null) diff.RightIndex = r;
            report.Entries.Add(diff);
        }
        for (int r = 0; r < taken.Length; r++)
        {
            if (taken[r]) continue;
            report.AddedCount++;
            var diff = ComparePair(r, null, right.Entries[r], preserveNumeric);
            diff.RightIndex = r;
            report.Entries.Add(diff);
        }

        report.TotalCompared = report.Entries.Count;
        foreach (var diff in report.Entries)
        {
            if (diff.Identical) report.IdenticalCount++;
            else report.DifferentCount++;
        }
        return report;
    }

    /// <summary>The address is taken without its credentials, because one of two cassettes may hold them.</summary>
    private static string PairingKey(CassetteEntry entry)
    {
        string url = HarWriter.RecordedUrl(entry.Url, includeSecrets: false);
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && !uri.IsFile && uri.Host.Length > 0) url = uri.PathAndQuery;
        return entry.Method.ToUpperInvariant() + " " + url;
    }

    /// <summary>Compare a recorded golden-master <see cref="CassetteEntry"/> against a live
    /// <see cref="ApiResponse"/>.</summary>
    /// <param name="url">The address the request went to, when that is not the recorded one.</param>
    public static CassetteEntryDiff CompareWithLive(CassetteEntry expected, ApiResponse actual, bool secretsIncluded = false, string? url = null)
    {
        var syntheticRight = new CassetteEntry
        {
            Index = expected.Index,
            Protocol = expected.Protocol,
            Method = expected.Method,
            Url = url ?? expected.Url,
            StatusCode = actual.StatusCode ?? 0,
            StatusText = actual.ReasonPhrase,
            ResponseHeaders = RedactHeaders(actual.Headers, includeSecrets: false),
            ResponseContentType = actual.ContentType
        };
        // An archive may list a redirect by its status alone, or without its body: what was not
        // recorded says nothing about what the server sent.
        bool redirect = expected.StatusCode is >= 300 and < 400;
        if (redirect && expected.ResponseHeaders.Count == 0) syntheticRight.ResponseHeaders = expected.ResponseHeaders;
        if (actual.Body is { Length: > 0 } && !(redirect && string.IsNullOrEmpty(expected.ResponseBody)))
        {
            // Keep raw text momentarily only when expected also carried raw values so ComparePair
            // redacts both sides symmetrically (preserving JSON numeric types without leaking digits).
            EncodeBody(actual.Body, actual.ContentType, includeSecrets: secretsIncluded, out string? body, out string? enc);
            syntheticRight.ResponseBody = body;
            syntheticRight.ResponseBodyEncoding = enc;
        }
        return ComparePair(expected.Index, expected, syntheticRight, preserveNumericType: secretsIncluded);
    }

    private static CassetteEntryDiff ComparePair(int index, CassetteEntry? left, CassetteEntry? right, bool preserveNumericType)
    {
        var diffs = new List<string>();
        string method = left?.Method ?? right?.Method ?? "";
        string url = HarWriter.RecordedUrl(left?.Url ?? right?.Url ?? "", includeSecrets: false);

        if (left is null)
        {
            diffs.Add("Entry added in right cassette (absent in left).");
            return new CassetteEntryDiff { Index = index, Method = method, Url = url, Identical = false, RightStatus = right!.StatusCode, Differences = diffs };
        }
        if (right is null)
        {
            diffs.Add("Entry missing in right cassette (present in left).");
            return new CassetteEntryDiff { Index = index, Method = method, Url = url, Identical = false, LeftStatus = left.StatusCode, Differences = diffs };
        }

        if (left.StatusCode != right.StatusCode)
            diffs.Add($"Status changed: {left.StatusCode} -> {right.StatusCode}");

        // One of the two may hold the body as it was sent, compressed, and the other without that.
        var (leftHeaders, leftBody, leftEncoding) = (AsAnsweredAt(left.ResponseHeaders, left.Url, right).ToList(), left.ResponseBody, left.ResponseBodyEncoding);
        var (rightHeaders, rightBody, rightEncoding) = (right.ResponseHeaders.ToList(), right.ResponseBody, right.ResponseBodyEncoding);
        Uncompress(ref leftBody, ref leftEncoding, left.ResponseContentType, leftHeaders, includeSecrets: true);
        Uncompress(ref rightBody, ref rightEncoding, right.ResponseContentType, rightHeaders, includeSecrets: true);

        // Compare non-volatile, non-secret response headers
        var leftHdrs = ToHeaderMap(leftHeaders);
        var rightHdrs = ToHeaderMap(rightHeaders);
        foreach (var (k, lv) in leftHdrs)
        {
            if (!rightHdrs.TryGetValue(k, out string? rv))
                diffs.Add($"Response header removed: {k}");
            else if (!string.Equals(lv, rv, StringComparison.Ordinal) &&
                     !ResponseDiff.SameAsParsed(k, ValuesOf(leftHeaders, k), ValuesOf(rightHeaders, k)))
                diffs.Add($"Response header '{k}' changed: {lv} -> {rv}");
        }
        foreach (var k in rightHdrs.Keys)
        {
            if (!leftHdrs.ContainsKey(k))
                diffs.Add($"Response header added: {k}");
        }

        // Compare response bodies (JSON semantic diff when both are JSON, else canonical text/byte diff),
        // redacting both sides symmetrically so `diff` never leaks secrets from SecretsIncluded cassettes.
        string lb = Comparable(leftBody, leftEncoding, left.ResponseContentType, preserveNumericType);
        string rb = Comparable(rightBody, rightEncoding, right.ResponseContentType, preserveNumericType);
        if (!string.Equals(lb, rb, StringComparison.Ordinal) ||
            !string.Equals(leftEncoding, rightEncoding, StringComparison.OrdinalIgnoreCase))
        {
            if (leftEncoding is null && rightEncoding is null &&
                TryDiffJson(lb, rb, diffs))
            {
                // JSON structural diffs appended
            }
            else
            {
                diffs.Add($"Response body changed (left {lb.Length} chars, right {rb.Length} chars).");
            }
        }

        // Compare SSE / WS frames if present
        int lf = left.Frames?.Count ?? 0;
        int rf = right.Frames?.Count ?? 0;
        if (lf != rf)
        {
            diffs.Add($"Stream frame count changed: {lf} -> {rf}");
        }
        else if (lf > 0)
        {
            for (int f = 0; f < lf; f++)
            {
                var a = left.Frames![f];
                var b = right.Frames![f];
                if (a.Direction != b.Direction || a.Event != b.Event || a.Opcode != b.Opcode || a.Payload != b.Payload)
                    diffs.Add($"Frame #{f} changed ({a.Direction}/{a.Event ?? a.Opcode ?? "frame"}).");
            }
        }

        return new CassetteEntryDiff
        {
            Index = index,
            Method = method,
            Url = url,
            Identical = diffs.Count == 0,
            LeftStatus = left.StatusCode,
            RightStatus = right.StatusCode,
            Differences = diffs
        };
    }

    /// <summary>The headers of an answer as the same server gives them at another address: a
    /// <c>Location</c> on the host that was asked is on the other host there. One that the answer from there
    /// has as well stays: some servers name their public address wherever they run.</summary>
    private static List<CassetteHeader> AsAnsweredAt(List<CassetteHeader> headers, string from, CassetteEntry there)
    {
        if (!Uri.TryCreate(from, UriKind.Absolute, out var asked) || !Uri.TryCreate(there.Url, UriKind.Absolute, out var other) ||
            asked.Host.Length == 0 || other.Host.Length == 0) return headers;
        // A --base-url with a path of its own puts it in front of the recorded one.
        string path = asked.AbsolutePath, otherPath = other.AbsolutePath;
        string prefix = otherPath.Length > path.Length && otherPath.EndsWith(path, StringComparison.Ordinal) ? otherPath[..^path.Length] : "";
        if (prefix.Length == 0 && asked.Scheme == other.Scheme && asked.Authority.Equals(other.Authority, StringComparison.OrdinalIgnoreCase)) return headers;

        var mapped = new List<CassetteHeader>(headers.Count);
        foreach (var h in headers)
        {
            bool isAddress = h.Name.Equals("Location", StringComparison.OrdinalIgnoreCase) || h.Name.Equals("Content-Location", StringComparison.OrdinalIgnoreCase);
            mapped.Add(isAddress && !there.ResponseHeaders.Exists(o => o.Value == h.Value && o.Name.Equals(h.Name, StringComparison.OrdinalIgnoreCase))
                ? new CassetteHeader(h.Name, OnOtherHost(h.Value, asked, other, prefix)) : h);
        }
        return mapped;
    }

    private static string OnOtherHost(string location, Uri asked, Uri other, string prefix)
    {
        if (!Uri.TryCreate(asked, location, out var target) || !target.Host.Equals(asked.Host, StringComparison.OrdinalIgnoreCase)) return location;
        bool schemeLess = location.StartsWith("//", StringComparison.Ordinal);
        if (!schemeLess && !location.StartsWith(target.Scheme + "://", StringComparison.OrdinalIgnoreCase)) return location;   // a path alone

        string scheme = other.Scheme, authority = other.Authority;
        if (target.Scheme != asked.Scheme || target.Port != asked.Port)
        {
            // From http to https on the ports of their own; where another port leads there, nothing says.
            if (!target.IsDefaultPort || !asked.IsDefaultPort || !other.IsDefaultPort) return location;
            scheme = target.Scheme;
        }
        int end = location.IndexOfAny(['/', '?', '#'], schemeLess ? 2 : target.Scheme.Length + 3);
        string rest = end < 0 ? "" : location[end..];
        if (prefix.Length > 0 && !(rest.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && (rest.Length == prefix.Length || rest[prefix.Length] is '/' or '?' or '#')))
            rest = prefix + rest;
        return (schemeLess ? "//" : scheme + "://") + authority + rest;
    }

    private static bool TryDiffJson(string leftText, string rightText, List<string> diffs)
    {
        if (string.IsNullOrWhiteSpace(leftText) || string.IsNullOrWhiteSpace(rightText)) return false;
        try
        {
            using var lDoc = JsonDocument.Parse(leftText);
            using var rDoc = JsonDocument.Parse(rightText);
            DiffJsonElements("$", lDoc.RootElement, rDoc.RootElement, diffs, maxDiffs: 32);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static void DiffJsonElements(string path, JsonElement left, JsonElement right, List<string> diffs, int maxDiffs)
    {
        if (diffs.Count >= maxDiffs) return;
        if (left.ValueKind != right.ValueKind)
        {
            diffs.Add($"JSON {path}: type changed {left.ValueKind} -> {right.ValueKind}");
            return;
        }
        switch (left.ValueKind)
        {
            case JsonValueKind.Object:
                var rMap = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                foreach (var p in right.EnumerateObject()) rMap[p.Name] = p.Value;
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var p in left.EnumerateObject())
                {
                    seen.Add(p.Name);
                    if (!rMap.TryGetValue(p.Name, out var rv))
                        diffs.Add($"JSON {path}.{p.Name}: removed");
                    else
                        DiffJsonElements($"{path}.{p.Name}", p.Value, rv, diffs, maxDiffs);
                    if (diffs.Count >= maxDiffs) return;
                }
                foreach (var p in right.EnumerateObject())
                {
                    if (!seen.Contains(p.Name))
                        diffs.Add($"JSON {path}.{p.Name}: added");
                    if (diffs.Count >= maxDiffs) return;
                }
                break;
            case JsonValueKind.Array:
                int lLen = left.GetArrayLength();
                int rLen = right.GetArrayLength();
                if (lLen != rLen)
                    diffs.Add($"JSON {path}: array length {lLen} -> {rLen}");
                int min = Math.Min(lLen, rLen);
                for (int i = 0; i < min && diffs.Count < maxDiffs; i++)
                    DiffJsonElements($"{path}[{i}]", left[i], right[i], diffs, maxDiffs);
                break;
            default:
                string lv = left.GetRawText();
                string rv2 = right.GetRawText();
                if (!string.Equals(lv, rv2, StringComparison.Ordinal))
                    diffs.Add($"JSON {path}: value changed");
                break;
        }
    }

    public static CassetteDocument RedactDocument(CassetteDocument doc)
    {
        ArgumentNullException.ThrowIfNull(doc);
        var clean = new CassetteDocument
        {
            SchemaVersion = doc.SchemaVersion,
            Format = doc.Format,
            ToolVersion = doc.ToolVersion,
            CreatedUtc = doc.CreatedUtc,
            SecretsIncluded = false
        };
        foreach (var e in doc.Entries)
        {
            var reqHeaders = RedactHeaders(e.RequestHeaders.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), false);
            var respHeaders = RedactHeaders(e.ResponseHeaders.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), false);
            var (reqBody, reqEnc, respBody, respEnc) = (e.RequestBody, e.RequestBodyEncoding, e.ResponseBody, e.ResponseBodyEncoding);
            RedactRecorded(ref reqBody, ref reqEnc, e.RequestContentType, reqHeaders);
            RedactRecorded(ref respBody, ref respEnc, e.ResponseContentType, respHeaders);
            var ce = new CassetteEntry
            {
                Index = e.Index,
                TimestampUtc = e.TimestampUtc,
                Protocol = e.Protocol,
                Method = e.Method,
                Url = RedactUrlOrRelative(e.Url),
                RequestHeaders = reqHeaders,
                RequestContentType = e.RequestContentType,
                RequestBody = reqBody,
                RequestBodyEncoding = reqEnc,
                StatusCode = e.StatusCode,
                StatusText = e.StatusText,
                ResponseHeaders = respHeaders,
                ResponseContentType = e.ResponseContentType,
                ResponseBody = respBody,
                ResponseBodyEncoding = respEnc,
                ElapsedMs = e.ElapsedMs,
                Tls = e.Tls
            };
            if (e.Frames is { Count: > 0 })
            {
                ce.Frames = e.Frames.Select(f => new CassetteFrame
                {
                    OffsetMs = f.OffsetMs,
                    Direction = f.Direction,
                    Opcode = f.Opcode,
                    Event = f.Event,
                    Id = f.Id,
                    Encoding = f.Encoding,
                    Payload = RedactFrame(f)
                }).ToList();
            }
            clean.Entries.Add(ce);
        }
        return clean;
    }

    public static string FormatInspectText(CassetteDocument doc, int? entryIndex = null, bool includeSecrets = false)
    {
        if (!includeSecrets && doc.SecretsIncluded)
            doc = RedactDocument(doc);
        var sb = new StringBuilder();
        if (entryIndex is { } idx)
        {
            if (idx < 0 || idx >= doc.Entries.Count)
                throw new ArgumentOutOfRangeException(nameof(entryIndex), $"Entry index {idx} out of range (0..{Math.Max(0, doc.Entries.Count - 1)}).");
            var e = doc.Entries[idx];
            sb.AppendLine($"Entry #{e.Index} [{e.Protocol}] {e.Method} {e.Url}");
            sb.AppendLine($"  Timestamp:  {e.TimestampUtc:O}");
            sb.AppendLine($"  Status:     {e.StatusCode} {ApiResponse.Printable(e.StatusText)}".TrimEnd());
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  Elapsed:    {e.ElapsedMs:0.##} ms"));
            if (e.Tls is { } t)
                sb.AppendLine($"  TLS:        {t.Protocol ?? "n/a"} · clientCert={(t.ClientCertificateSent ? (t.ClientCertificateSubject ?? "yes") : "no")}");
            if (e.RequestHeaders.Count > 0)
            {
                sb.AppendLine("  Request Headers:");
                foreach (var h in e.RequestHeaders) sb.AppendLine(ApiResponse.PrintableText($"    {h.Name}: {h.Value}"));
            }
            if (!string.IsNullOrEmpty(e.RequestBody))
                sb.AppendLine($"  Request Body ({e.RequestBodyEncoding ?? "utf8"}, {e.RequestBody.Length} chars):\n    {Truncate(e.RequestBody, 2000)}");
            if (e.ResponseHeaders.Count > 0)
            {
                sb.AppendLine("  Response Headers:");
                foreach (var h in e.ResponseHeaders) sb.AppendLine(ApiResponse.PrintableText($"    {h.Name}: {h.Value}"));
            }
            if (!string.IsNullOrEmpty(e.ResponseBody))
                sb.AppendLine($"  Response Body ({e.ResponseBodyEncoding ?? "utf8"}, {e.ResponseBody.Length} chars):\n    {Truncate(e.ResponseBody, 2000)}");
            if (e.Frames is { Count: > 0 })
            {
                sb.AppendLine($"  Frames ({e.Frames.Count}):");
                foreach (var f in e.Frames.Take(50))
                    sb.AppendLine($"    [+{f.OffsetMs}ms {f.Direction} {f.Event ?? f.Opcode ?? "frame"}] {Truncate(f.Payload, 200)}");
            }
            return sb.ToString().TrimEnd();
        }

        sb.AppendLine($"Cassette v{doc.SchemaVersion} ({doc.Entries.Count} entry(ies), created {doc.CreatedUtc:O}, secrets={(doc.SecretsIncluded ? "included" : "redacted")})");
        foreach (var e in doc.Entries)
        {
            string frames = e.Frames is { Count: > 0 } ? $" · {e.Frames.Count} frame(s)" : "";
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                $"  [{e.Index,3}] {e.Protocol,-5} {e.Method,-6} {e.StatusCode,3} {e.ElapsedMs,6:0.#}ms  {e.Url}{frames}"));
        }
        return sb.ToString().TrimEnd();
    }

    public static string FormatDiffText(CassetteDiffReport report)
    {
        var sb = new StringBuilder();
        string tag = report.Identical ? "[ok]" : "[!]";
        string oneSided = (report.AddedCount > 0 ? $", {report.AddedCount} of them added" : "") +
                          (report.MissingCount > 0 ? $", {report.MissingCount} of them missing" : "");
        sb.AppendLine($"{tag} cassette diff ({report.TotalCompared} compared: {report.IdenticalCount} identical, {report.DifferentCount} different{oneSided})");
        foreach (var e in report.Entries)
        {
            string et = e.Identical ? "[ok]" : "[x]";
            sb.AppendLine($"  {et} [{e.Index}] {e.Method} {e.Url} ({e.LeftStatus?.ToString() ?? "-"} vs {e.RightStatus?.ToString() ?? "-"})");
            foreach (var d in e.Differences)
                sb.AppendLine($"      - {d}");
        }
        return sb.ToString().TrimEnd();
    }

    public static string SerializeJson(CassetteDocument doc) =>
        JsonSerializer.Serialize(doc, CassetteJson.Indented.CassetteDocument);

    public static string SerializeDiffJson(CassetteDiffReport report) =>
        ReportWriter.Write(report, ReportJson.CassetteDiff, indented: true, skipNulls: true);

    public static string RenderDiffHtml(CassetteDiffReport report, string? version = null)
    {
        var cards = new List<(string Label, string Value, string Tone)>
        {
            ("Verdict", report.Identical ? "[ok] IDENTICAL" : "[!] DRIFT DETECTED", report.Identical ? "is-ok" : "is-fail"),
            ("Compared", report.TotalCompared.ToString(CultureInfo.InvariantCulture), ""),
            ("Identical", report.IdenticalCount.ToString(CultureInfo.InvariantCulture), "is-ok"),
            ("Different", report.DifferentCount.ToString(CultureInfo.InvariantCulture), report.DifferentCount > 0 ? "is-fail" : "is-ok")
        };

        var rows = new List<HtmlReportRow>(report.Entries.Count);
        foreach (var e in report.Entries)
        {
            rows.Add(new HtmlReportRow(
                StatusToken: e.Identical ? "[ok]" : "[x]",
                Passed: e.Identical,
                FilterBucket: e.Identical ? "pass" : "fail",
                Cells:
                [
                    $"#{e.Index}",
                    e.Method,
                    e.Url,
                    $"{e.LeftStatus?.ToString() ?? "-"} -> {e.RightStatus?.ToString() ?? "-"}",
                    e.Identical ? "identical" : $"{e.Differences.Count} diff(s)"
                ],
                Detail: e.Differences.Count > 0 ? string.Join("\n", e.Differences) : null));
        }

        return HtmlReportBuilder.RenderCustom(
            title: "Cassette Golden-Master Diff",
            subtitle: $"{report.LeftSource} vs {report.RightSource}",
            cards: cards,
            columns: ["Status", "Entry", "Method", "URL", "HTTP Status", "Result"],
            rows: rows,
            version: version);
    }

    // ---- Redaction & Encoding Helpers ----------------------------------------------------------

    internal static List<CassetteHeader> RedactHeaders(IEnumerable<KeyValuePair<string, string>> headers, bool includeSecrets)
    {
        var list = new List<CassetteHeader>();
        foreach (var h in headers)
        {
            if (includeSecrets)
            {
                list.Add(new CassetteHeader(h.Key, h.Value));
                continue;
            }
            list.Add(new CassetteHeader(h.Key, RedactHeaderValue(h.Key, h.Value)));
        }
        return list;
    }

    public static string RedactHeaderValue(string name, string value)
    {
        if (HarWriter.IsSecretHeader(name))
            return "[redacted]";
        if (string.IsNullOrEmpty(value)) return value;
        if (name.Equals("Location", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("Referer", StringComparison.OrdinalIgnoreCase))
            return RedactUrlOrRelative(value);
        string s = UrlTokenRegex().Replace(value, m => HarWriter.RecordedUrl(m.Value, includeSecrets: false));
        s = JwtRegex().Replace(s, "[redacted-jwt]");
        s = AuthSchemeRegex().Replace(s, "$1 [redacted]");
        return HtmlReportBuilder.RedactFreeText(s);
    }

    public static string RedactUrlOrRelative(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return raw;
        string s = raw;
        bool singleToken = !s.Any(char.IsWhiteSpace);
        int firstScheme = s.IndexOf("://", StringComparison.Ordinal);
        // Check protocol-relative //user:pass@host BEFORE checking for embedded :// in query strings.
        if (singleToken && s.StartsWith("//", StringComparison.Ordinal))
        {
            string withScheme = HarWriter.RecordedUrl("https:" + s, includeSecrets: false);
            s = withScheme.StartsWith("https:", StringComparison.OrdinalIgnoreCase)
                ? withScheme["https:".Length..]
                : withScheme;
        }
        else if (singleToken && firstScheme >= 0 && s.IndexOf("://", firstScheme + 3, StringComparison.Ordinal) < 0)
        {
            s = HarWriter.RecordedUrl(s, includeSecrets: false);
        }
        else if (singleToken && (s.Contains('?', StringComparison.Ordinal) || s.Contains('#', StringComparison.Ordinal)))
        {
            const string sentinelOrigin = "https://redaction-placeholder.invalid";
            bool hadLeadingSlash = s.StartsWith('/');
            string prefix = hadLeadingSlash ? sentinelOrigin : sentinelOrigin + "/";
            string redacted = HarWriter.RecordedUrl(prefix + s, includeSecrets: false);
            s = redacted.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                ? redacted[prefix.Length..]
                : s;
        }
        else if (firstScheme >= 0)
        {
            s = UrlTokenRegex().Replace(s, m => HarWriter.RecordedUrl(m.Value, includeSecrets: false));
        }

        s = JwtRegex().Replace(s, "[redacted-jwt]");
        s = AuthSchemeRegex().Replace(s, "$1 [redacted]");
        return HtmlReportBuilder.RedactFreeText(s);
    }

    public static string RedactTextPayload(string text, string? contentType, bool preserveNumericType = false) =>
        RedactTextPayload(text, contentType, preserveNumericType, written: null);

    // Text in another charset than UTF-8 goes back into it, so its letters are not written as escapes.
    internal static readonly JsonSerializerOptions RedactedJsonAsWritten = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static string RedactTextPayload(string text, string? contentType, bool preserveNumericType, JsonSerializerOptions? written)
    {
        if (string.IsNullOrEmpty(text)) return text;
        // UTF-16 with nothing but ASCII letters in it is valid UTF-8 as well, a NUL after each letter, and is
        // recorded as such a text when it is recorded with its credentials.
        if (written is null && text.Contains('\0')) return Utf8NoBom.GetString(RedactBytes(Utf8NoBom.GetBytes(text), contentType, preserveNumericType));
        if (MarkdownSecrets.AfterMarks(text, bytes: written is not null) is > 0 and int start)
            return text[..start] + RedactTextPayload(text[start..], contentType, preserveNumericType, written);

        // 1. Valid JSON: redact structurally so valid JSON syntax, escapes, and non-secret
        //    fields (e.g. author, design, signal, max_tokens, token_ttl: 1e5) are never corrupted.
        string trimmed = text.TrimStart();
        bool form = contentType?.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) == true;
        if (!form && trimmed.Length > 0 && trimmed[0] is '{' or '[')
        {
            if (TryRedactJsonStructurally(text, preserveNumericType, written, compact: false, out string? redactedJson))
                return redactedJson!;
        }

        // 2. SSE stream: redact each data: line cleanly while preserving single-line SSE wire framing.
        bool isSse = (contentType is not null && contentType.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase))
            || text.Contains("\ndata:", StringComparison.OrdinalIgnoreCase)
            || text.StartsWith("data:", StringComparison.OrdinalIgnoreCase);
        if (isSse)
            return RedactSseLines(text, preserveNumericType, written);

        // 3. Plain text, form-urlencoded, or malformed/truncated JSON
        string s = MarkdownSecrets.RedactBody(text, contentType, includeSecrets: false);
        s = RedactInlineStringSecrets(s);
        return s;
    }

    private static string RedactInlineStringSecrets(string s)
    {
        if (string.IsNullOrEmpty(s)) return s;
        s = JwtRegex().Replace(s, "[redacted-jwt]");
        s = AuthSchemeRegex().Replace(s, "$1 [redacted]");
        if (s.Contains("://", StringComparison.Ordinal))
            s = UrlTokenRegex().Replace(s, m => HarWriter.RecordedUrl(m.Value, includeSecrets: false));
        s = HtmlReportBuilder.RedactFreeText(s);
        return s;
    }

    private static bool TryRedactJsonStructurally(string json, bool preserveNumericType, JsonSerializerOptions? written, bool compact, out string? result)
    {
        result = null;
        try
        {
            var node = JsonNode.Parse(json);
            if (node is null) return false;
            bool changed = RedactJsonNode(node, preserveNumericType);
            if (!changed && !compact)
            {
                result = json;
                return true;
            }
            result = node.ToJsonString(written);
            return true;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <param name="hidden">What the field that holds <paramref name="node"/> makes of the values in it.</param>
    private static bool RedactJsonNode(JsonNode node, bool preserveNumericType, HiddenValues hidden = default)
    {
        bool changed = false;
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Select(p => p.Key).ToList())
                {
                    if (obj[key] is not { } child) continue;
                    var inField = hidden.In(key, child);
                    if (child is not JsonValue v) changed |= RedactJsonNode(child, preserveNumericType, inField);
                    else if (RedactedJsonValue(v, inField.Here, preserveNumericType) is { } redacted)
                    {
                        obj[key] = redacted;
                        changed = true;
                    }
                }
                break;

            case JsonArray arr:
                for (int i = 0; i < arr.Count; i++)
                {
                    if (arr[i] is not { } item) continue;
                    if (item is not JsonValue v) changed |= RedactJsonNode(item, preserveNumericType, hidden);
                    else if (RedactedJsonValue(v, hidden.Here, preserveNumericType) is { } redacted)
                    {
                        arr[i] = redacted;
                        changed = true;
                    }
                }
                break;
        }
        return changed;
    }

    /// <summary>What stands in place of a string or a number, or null when it stays.</summary>
    private static JsonValue? RedactedJsonValue(JsonValue value, bool secret, bool preserveNumericType)
    {
        var kind = value.GetValueKind();
        if (kind == JsonValueKind.Number) return !secret ? null : preserveNumericType ? JsonValue.Create(0) : JsonValue.Create("[REDACTED]");
        if (kind != JsonValueKind.String) return null;
        string raw = value.GetValue<string>();
        string shown = !secret ? RedactPlainJsonStringValue(raw)
            : raw.Length == 0 || IsTemplateVar(raw) ? raw
            : "[REDACTED]";
        return string.Equals(shown, raw, StringComparison.Ordinal) ? null : JsonValue.Create(shown);
    }

    private static string RedactPlainJsonStringValue(string s)
    {
        if (string.IsNullOrEmpty(s)) return s;
        string r = JwtRegex().Replace(s, "[redacted-jwt]");
        r = AuthSchemeRegex().Replace(r, "$1 [redacted]");
        if (r.StartsWith("//", StringComparison.Ordinal))
        {
            int end = 0;
            while (end < r.Length && !char.IsWhiteSpace(r[end])) end++;
            r = RedactUrlOrRelative(r[..end]) + r[end..];
        }
        if (r.Contains("://", StringComparison.Ordinal))
            r = UrlTokenRegex().Replace(r, m => HarWriter.RecordedUrl(m.Value, includeSecrets: false));
        // Only redact embedded secret header lines or key=value credential params inside string values
        if (r.Contains(':', StringComparison.Ordinal) || r.Contains('=', StringComparison.Ordinal))
            r = HtmlReportBuilder.RedactFreeText(r);
        return r;
    }

    private static bool IsTemplateVar(string value)
    {
        string v = value.Trim();
        return v.StartsWith("{{", StringComparison.Ordinal) && v.EndsWith("}}", StringComparison.Ordinal)
            && v.IndexOf("}}", StringComparison.Ordinal) == v.Length - 2;
    }

    private static string RedactSseLines(string text, bool preserveNumericType, JsonSerializerOptions? written)
    {
        string normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
        var lines = normalized.Split('\n');
        bool changed = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line.Length == 0) continue;
            if (line.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                string payload = line[5..].TrimStart();
                int prefixLen = line.Length - payload.Length;
                string prefix = line[..prefixLen];
                if (payload.Length == 0) continue;

                string red;
                if ((payload[0] == '{' || payload[0] == '[') &&
                    TryRedactJsonStructurally(payload, preserveNumericType, written, compact: true, out string? compactJson))
                {
                    red = compactJson!;
                }
                else
                {
                    red = RedactInlineStringSecrets(payload).Replace("\r\n", " ").Replace('\r', ' ').Replace('\n', ' ');
                }

                if (!string.Equals(red, payload, StringComparison.Ordinal))
                {
                    lines[i] = prefix + red;
                    changed = true;
                }
            }
            else
            {
                string red = RedactInlineStringSecrets(line).Replace("\r\n", " ").Replace('\r', ' ').Replace('\n', ' ');
                if (!string.Equals(red, line, StringComparison.Ordinal))
                {
                    lines[i] = red;
                    changed = true;
                }
            }
        }
        return changed ? string.Join("\n", lines) : text;
    }

    /// <summary>A body without the compression its headers name, and the headers without what describes it.
    /// Compressed, it would be kept as bytes, with every credential in it. One that is not in that encoding,
    /// or in one that is not decoded here, stays as it is.</summary>
    private static byte[] Uncompressed(byte[] body, List<CassetteHeader> headers)
    {
        if (EncodingOf(headers) is not { } encoding || RecordedBody.Decode(body, encoding) is not { } decoded) return body;
        DropEncoding(headers);
        return decoded;
    }

    internal static string? EncodingOf(List<CassetteHeader> headers) =>
        RecordedBody.EncodingOf(headers.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)));

    private static void DropEncoding(List<CassetteHeader> headers) =>
        headers.RemoveAll(static h => h.Name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) ||
                                      h.Name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase));

    /// <summary><see cref="Uncompressed"/> for a body as an entry holds it.</summary>
    private static void Uncompress(ref string? body, ref string? encoding, string? contentType, List<CassetteHeader> headers, bool includeSecrets)
    {
        if (string.IsNullOrEmpty(body) || !string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase)) return;
        if (BytesOf(body) is not { } raw) return;
        byte[] plain = Uncompressed(raw, headers);
        if (!ReferenceEquals(plain, raw)) EncodeBody(plain, contentType, includeSecrets, out body, out encoding);
    }

    /// <summary>A recorded body without its credentials, those in a compressed one included.</summary>
    private static void RedactRecorded(ref string? body, ref string? encoding, string? contentType, List<CassetteHeader> headers)
    {
        if (body is null) return;
        if (string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase))
        {
            if (BytesOf(body) is { } raw)
            {
                byte[] plain = RedactBytes(Uncompressed(raw, headers), contentType);
                if (!ReferenceEquals(plain, raw)) EncodeBody(plain, contentType, includeSecrets: false, out body, out encoding);
                return;
            }
            encoding = null;   // text after all
        }
        body = RedactTextPayload(body, contentType);
    }

    private static byte[]? BytesOf(string base64)
    {
        try { return Convert.FromBase64String(base64); }
        catch (FormatException) { return null; }
    }

    /// <summary>A body that is not UTF-8 text without its credentials, in the charset it came in.</summary>
    internal static byte[] RedactBytes(byte[] raw, string? contentType, bool preserveNumericType = false) =>
        BodyBytes.Redact(raw, contentType, text => RedactTextPayload(text, contentType, preserveNumericType, RedactedJsonAsWritten));

    /// <summary>A frame's payload without its credentials: a binary message is as often JSON as a text one.</summary>
    private static string RedactFrame(CassetteFrame frame)
    {
        if ((string.Equals(frame.Encoding, "base64", StringComparison.OrdinalIgnoreCase) || string.Equals(frame.Opcode, "binary", StringComparison.OrdinalIgnoreCase)) &&
            BytesOf(frame.Payload) is { } raw)
            return RedactBytes(raw, null) is var safe && ReferenceEquals(safe, raw) ? frame.Payload : Convert.ToBase64String(safe);
        return RedactTextPayload(frame.Payload, null);
    }

    /// <summary>A body as two recordings are compared by it, one of which may hold its credentials.</summary>
    private static string Comparable(string? body, string? encoding, string? contentType, bool preserveNumericType) =>
        body is null ? ""
        : encoding is not null && BytesOf(body) is { } raw ? Convert.ToBase64String(RedactBytes(raw, contentType, preserveNumericType))
        : RedactTextPayload(body, contentType, preserveNumericType);

    /// <summary>What the bodies of an entry are when credentials in them could not be looked for: bytes that
    /// are not text, or text in an encoding that is not read here. Null when there is no such body. Pictures
    /// and the like hold none, and are not named.</summary>
    public static string? UnreadBody(CassetteEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        bool request = Unread(entry.RequestBody, entry.RequestBodyEncoding, entry.RequestContentType, entry.RequestHeaders);
        bool response = Unread(entry.ResponseBody, entry.ResponseBodyEncoding, entry.ResponseContentType, entry.ResponseHeaders);
        return request && response ? "request and response" : request ? "request" : response ? "response" : null;

        static bool Unread(string? body, string? encoding, string? type, List<CassetteHeader> headers) =>
            body is not null && string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase) &&
            !RecordedBody.IsMedia(type) &&
            BytesOf(body) is { } raw && (EncodingOf(headers) is not null || !BodyBytes.IsRead(raw, type));
    }

    /// <summary>The line that says so for a recording, or null when every body was read.</summary>
    public static string? UnreadBodiesNote(IEnumerable<CassetteEntry> entries)
    {
        var unread = entries.Where(e => UnreadBody(e) is not null).ToList();
        if (unread.Count == 0) return null;
        return $"note: {unread.Count} entry(ies) hold a body that is not text certapi can read, among them the " +
            $"{UnreadBody(unread[0])} of {unread[0].Method} {unread[0].Url}. Credentials in it, if any, are kept as they came.";
    }

    private static void EncodeBody(byte[] raw, string? contentType, bool includeSecrets, out string? body, out string? encoding)
    {
        if (raw.Length == 0) { body = null; encoding = null; return; }
        if (!includeSecrets && !System.Text.Unicode.Utf8.IsValid(raw)) raw = RedactBytes(raw, contentType);
        try
        {
            string text = StrictUtf8.GetString(raw);
            body = includeSecrets ? text : RedactTextPayload(text, contentType);
            encoding = null;
        }
        catch (DecoderFallbackException)
        {
            body = Convert.ToBase64String(raw);
            encoding = "base64";
        }
    }

    /// <summary>The protocol tag of a HAR's httpVersion: "HTTP/2", "http/2.0" and "h2", and for HTTP/3
    /// "HTTP/3", "h3" and the drafts before it ("h3-29").</summary>
    private static string ProtocolOf(string? harVersion)
    {
        string version = (harVersion ?? "").Trim();
        if (version.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)) version = version[5..];
        else if (version.StartsWith("h", StringComparison.OrdinalIgnoreCase)) version = version[1..];
        return version.StartsWith('3') ? "http3" : version.StartsWith('2') ? "http2" : "http1";
    }

    private static string InferProtocol(ApiResponse response)
    {
        if (response.ContentType is not null &&
            response.ContentType.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase))
            return "sse";
        if (response.ContentType is not null &&
            response.ContentType.Contains("application/grpc", StringComparison.OrdinalIgnoreCase))
            return "grpc";
        if (response.Connection?.HttpVersion is { } hv)
        {
            if (hv.StartsWith("3", StringComparison.Ordinal)) return "http3";
            if (hv.StartsWith("2", StringComparison.Ordinal)) return "http2";
        }
        return "http1";
    }

    private static Dictionary<string, string> ToHeaderMap(List<CassetteHeader> headers)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in headers)
        {
            if (h.Name.StartsWith(':') || VolatileHeaders.Contains(h.Name) || HarWriter.IsSecretHeader(h.Name)) continue;
            string cleanVal = RedactHeaderValue(h.Name, h.Value);
            map[h.Name] = map.TryGetValue(h.Name, out var prev) ? prev + ", " + cleanVal : cleanVal;
        }
        return map;
    }

    private static List<string> ValuesOf(List<CassetteHeader> headers, string name)
    {
        var values = new List<string>();
        foreach (var h in headers)
            if (h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) values.Add(RedactHeaderValue(h.Name, h.Value));
        return values;
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + $"... ({s.Length} chars)";

    private static int ReadAtLeastUpTo(Stream s, byte[] buffer, int count)
    {
        int total = 0;
        while (total < count)
        {
            int n = s.Read(buffer, total, count - total);
            if (n <= 0) break;
            total += n;
        }
        return total;
    }

    /// <summary>Prepends up to 2 peeked magic bytes back onto a stream so non-seekable streams
    /// can be auto-detected for GZip.</summary>
    private sealed class PrefixStream : Stream
    {
        private readonly byte[] _prefix;
        private readonly int _prefixLen;
        private int _prefixPos;
        private readonly Stream _inner;

        public PrefixStream(byte[] prefix, int prefixLen, Stream inner)
        {
            _prefix = prefix;
            _prefixLen = prefixLen;
            _inner = inner;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_prefixPos < _prefixLen)
            {
                int copy = Math.Min(count, _prefixLen - _prefixPos);
                Buffer.BlockCopy(_prefix, _prefixPos, buffer, offset, copy);
                _prefixPos += copy;
                return copy;
            }
            return _inner.Read(buffer, offset, count);
        }
    }

    /// <summary>Counts what is written to a stream and refuses more than a reader accepts.</summary>
    private sealed class CountingStream(Stream inner, long maxBytes) : Stream
    {
        public long Written { get; private set; }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Written += buffer.Length;
            if (Written > maxBytes)
                throw new InvalidDataException($"it would hold more than {maxBytes / (1024 * 1024)} MiB before compression, the most a cassette can be read back with, so nothing was written. Record into a new file.");
            inner.Write(buffer);
        }
    }

    /// <summary>Streaming byte-counting wrapper that aborts decompression immediately if the
    /// decompressed payload exceeds <see cref="MaxCassetteBytes"/> (preventing gzip-bomb OOM).</summary>
    private sealed class BoundedReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _maxBytes;
        private long _totalRead;

        public BoundedReadStream(Stream inner, long maxBytes)
        {
            _inner = inner;
            _maxBytes = maxBytes;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = _inner.Read(buffer, offset, count);
            if (n > 0)
            {
                _totalRead += n;
                if (_totalRead > _maxBytes)
                    throw new InvalidDataException($"Cassette decompressed size exceeds the {_maxBytes} byte safety limit.");
            }
            return n;
        }

        public override int Read(Span<byte> buffer)
        {
            int n = _inner.Read(buffer);
            if (n > 0)
            {
                _totalRead += n;
                if (_totalRead > _maxBytes)
                    throw new InvalidDataException($"Cassette decompressed size exceeds the {_maxBytes} byte safety limit.");
            }
            return n;
        }
    }
}
