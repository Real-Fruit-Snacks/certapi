using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Parses a HAR document and maps its entries onto the tool's own import DTO. Pure — no
/// I/O, no sockets.</summary>
public static class HarReader
{
    /// <summary>Parse a HAR document in a single JSON pass (no intermediate DOM). Throws
    /// <see cref="HarFormatException"/> when the text is not valid JSON, or does not describe a HAR
    /// archive (missing "log").</summary>
    public static Har Parse(string json)
    {
        if (json is null)
            throw new HarFormatException("The file is not a valid HAR archive: no content.");

        ReadOnlySpan<char> span = json.AsSpan();
        if (span.Length > 0 && span[0] == '\uFEFF')
            span = span[1..];

        HarEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize(span, HarJson.Default.HarEnvelope);
        }
        catch (JsonException ex)
        {
            throw new HarFormatException($"The file is not a valid HAR archive: {ImportText.Reason(ex)}", ex);
        }

        return FinalizeEnvelope(envelope);
    }

    /// <summary>Parse a UTF-8 HAR stream directly in a single pass with zero full-file string or
    /// DOM materialization, transparently stripping any leading UTF-8 BOM (<c>0xEF 0xBB 0xBF</c>).</summary>
    public static Har Parse(Stream utf8Stream)
    {
        ArgumentNullException.ThrowIfNull(utf8Stream);
        Stream source = StripUtf8Bom(utf8Stream);

        HarEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize(source, HarJson.Default.HarEnvelope);
        }
        catch (JsonException ex)
        {
            throw new HarFormatException($"The file is not a valid HAR archive: {ImportText.Reason(ex)}", ex);
        }
        finally
        {
            // A wrapper (a transcoder or a prefix replay) leaves the caller's stream open.
            if (!ReferenceEquals(source, utf8Stream)) source.Dispose();
        }

        return FinalizeEnvelope(envelope);
    }

    /// <summary>Stream-parse a HAR file directly from disk using a sequential 64 KiB buffer.</summary>
    public static Har ParseFile(string path)
    {
        using var fs = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65_536,
            FileOptions.SequentialScan);
        return Parse(fs);
    }

    private static Har FinalizeEnvelope(HarEnvelope? envelope)
    {
        if (envelope is null)
            throw new HarFormatException("The file is not a valid HAR archive: missing \"log\".");
        if (!envelope.HasLog)
            throw new HarFormatException("The file is not a valid HAR archive: missing \"log\".");

        var har = new Har { Log = envelope.Log! };
        Normalize(har);
        return har;
    }

    private static Stream StripUtf8Bom(Stream stream)
    {
        byte[] prefix = new byte[3];
        int count = 0;
        while (count < 3)
        {
            int n = stream.Read(prefix, count, 3 - count);
            if (n == 0) break;
            count += n;
        }
        if (count == 3 && prefix[0] == 0xEF && prefix[1] == 0xBB && prefix[2] == 0xBF)
            return stream;
        // A UTF-16 file with its BOM, as Windows PowerShell 5.1's > and Out-File write by default
        // (File.ReadAllText, which the HAR callers used before, read these too). Transcoded to
        // UTF-8 as it streams, still without a whole-file string.
        if (count >= 2 && ((prefix[0] == 0xFF && prefix[1] == 0xFE) || (prefix[0] == 0xFE && prefix[1] == 0xFF)))
        {
            var encoding = prefix[0] == 0xFF ? System.Text.Encoding.Unicode : System.Text.Encoding.BigEndianUnicode;
            Stream rest = count > 2 ? new PrefixReplayStream(prefix[2..], count - 2, stream) : stream;
            return System.Text.Encoding.CreateTranscodingStream(rest, encoding, System.Text.Encoding.UTF8, leaveOpen: true);
        }
        if (stream.CanSeek)
        {
            stream.Seek(-count, SeekOrigin.Current);
            return stream;
        }
        return new PrefixReplayStream(prefix, count, stream);
    }

    private sealed class PrefixReplayStream : Stream
    {
        private readonly byte[] _prefix;
        private readonly int _prefixLen;
        private readonly Stream _inner;
        private int _prefixPos;

        public PrefixReplayStream(byte[] prefix, int prefixLen, Stream inner)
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

        public override int Read(byte[] buffer, int offset, int count) =>
            Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_prefixPos < _prefixLen)
            {
                int copy = Math.Min(buffer.Length, _prefixLen - _prefixPos);
                _prefix.AsSpan(_prefixPos, copy).CopyTo(buffer);
                _prefixPos += copy;
                return copy;
            }
            return _inner.Read(buffer);
        }
    }

    /// <summary>JSON nulls where the format has lists or objects ("entries": null, "headers": null,
    /// a null entry) become what an absent value would have been, or a named error — so every
    /// reader downstream (import, replay, diff, mock) sees a well-formed archive or a clear message,
    /// never a null-reference failure.</summary>
    private static void Normalize(Har har)
    {
        har.Log ??= new HarLog();
        har.Log.Entries ??= new List<HarEntry>();
        for (int i = 0; i < har.Log.Entries.Count; i++)
        {
            var entry = har.Log.Entries[i]
                ?? throw new HarFormatException($"The file is not a valid HAR archive: entry {i + 1} is null.");
            if (entry.Request is null)
                throw new HarFormatException($"The file is not a valid HAR archive: entry {i + 1} has no request.");
            entry.Request.Method ??= "GET";
            entry.Request.Url ??= "";
            entry.Request.Headers = (entry.Request.Headers ?? new()).Where(h => h is not null && !string.IsNullOrEmpty(h.Name))
                .Select(h => h.Value is null ? h with { Value = "" } : h).ToList();
            entry.Request.QueryString = (entry.Request.QueryString ?? new()).Where(q => q is not null && !string.IsNullOrEmpty(q.Name))
                .Select(q => q.Value is null ? q with { Value = "" } : q).ToList();
            if (entry.Request.PostData is { } pd) { pd.MimeType ??= ""; pd.Text ??= ""; ReadParams(pd); }
            entry.Response ??= new HarResponse();
            entry.Response.StatusText ??= "";
            entry.Response.RedirectUrl ??= "";
            entry.Response.Headers = (entry.Response.Headers ?? new()).Where(h => h is not null && !string.IsNullOrEmpty(h.Name))
                .Select(h => h.Value is null ? h with { Value = "" } : h).ToList();
            entry.Response.Content ??= new HarContent();
            entry.Timings ??= new HarTimings();
        }
    }

    /// <summary>An archive may hold a form as its fields alone (HAR 1.2 has postData.params in place of
    /// text): they become the body they stand for, so every reader downstream sees one. A file whose
    /// contents the archive does not hold leaves the body out, with the reason in its comment.</summary>
    private static void ReadParams(HarPostData pd)
    {
        var fields = pd.Params;
        pd.Params = null;
        if (pd.Text.Length > 0 || fields is null) return;
        fields.RemoveAll(p => p is null || string.IsNullOrEmpty(p.Name));
        if (fields.Count == 0) return;
        if (!pd.MimeType.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase))
        {
            pd.Text = QueryString.Build(fields.Select(p => new KeyValuePair<string, string>(p.Name, p.Value ?? "")));
            if (pd.MimeType.Length == 0) pd.MimeType = "application/x-www-form-urlencoded";
            return;
        }
        if (fields.Find(p => p.FileName is not null && string.IsNullOrEmpty(p.Value)) is { } file)
        {
            pd.Comment ??= $"the archive names the file '{file.FileName}' but does not hold its contents";
            return;
        }
        string? boundary = MediaTypeHeaderValue.TryParse(pd.MimeType, out var type)
            ? type.Parameters.FirstOrDefault(p => p.Name.Equals("boundary", StringComparison.OrdinalIgnoreCase))?.Value?.Trim('"') : null;
        if (string.IsNullOrEmpty(boundary))
        {
            boundary = "certapi-" + Guid.NewGuid().ToString("N");
            pd.MimeType = pd.MimeType.Split(';')[0].Trim() + "; boundary=" + boundary;
        }
        var body = new StringBuilder();
        foreach (var p in fields)
        {
            body.Append("--").Append(boundary).Append("\r\nContent-Disposition: form-data; name=\"").Append(HarWriter.Quoted(p.Name)).Append('"');
            if (p.FileName is not null) body.Append("; filename=\"").Append(HarWriter.Quoted(p.FileName)).Append('"');
            if (!string.IsNullOrEmpty(p.ContentType)) body.Append("\r\nContent-Type: ").Append(p.ContentType);
            body.Append("\r\n\r\n").Append(p.Value).Append("\r\n");
        }
        pd.Text = body.Append("--").Append(boundary).Append("--\r\n").ToString();
    }

    /// <summary>Why the body this entry was sent with cannot be sent again, or null when it can (or
    /// there was none): the recorder left it out, or the headers declare a body the archive has not got.</summary>
    public static string? MissingBody(HarEntry entry)
    {
        if (entry.Request.PostData is { Text.Length: > 0 } held)
            return held.TextOrNull() is null && held.BytesOrNull() is null ? "its body is marked as base64 and is not" : null;
        if (entry.Request.PostData?.Comment is { Length: > 0 } comment) return comment;
        foreach (var h in entry.Request.Headers)
            if (h.Name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                long.TryParse(h.Value, out long length) && length > 0)
                return $"the request had a body of {length:N0} bytes, which the archive does not hold";
        return null;
    }

    /// <summary>Map one HAR entry onto the tool's cURL/OpenAPI import DTO, for replay. HTTP/2
    /// pseudo-headers (<c>:method</c>, <c>:authority</c>, <c>:path</c>, <c>:scheme</c>, …) and
    /// <c>Host</c> are dropped — everything else, including a redacted secret value, passes through
    /// verbatim so the user can re-supply it on replay.</summary>
    public static ParsedRequest ToParsedRequest(HarEntry entry)
    {
        string method = string.IsNullOrEmpty(entry.Request.Method) ? "GET" : entry.Request.Method;
        string url = entry.Request.Url;
        var (path, _) = QueryString.Split(url);
        string name = $"{method} {(string.IsNullOrEmpty(path) ? url : path)}";

        var headers = entry.Request.Headers
            .Where(h => !h.Name.StartsWith(':') && !string.Equals(h.Name, "Host", StringComparison.OrdinalIgnoreCase))
            .Select(h => new KeyValuePair<string, string>(h.Name, h.Value))
            .ToList();

        string? body = entry.Request.PostData?.TextOrNull();
        // A binary body has no text form for a saved request; a replay sends its bytes.
        byte[]? bytes = body is null ? entry.Request.PostData?.BytesOrNull() : null;
        string? contentType = (body is not null || bytes is not null) && entry.Request.PostData is { MimeType.Length: > 0 } pd ? pd.MimeType : null;

        return new ParsedRequest
        {
            Method = method,
            BaseUrl = null,
            Url = url,
            Name = name,
            Headers = headers,
            Body = body,
            BodyBytes = bytes,
            ContentType = contentType
        };
    }
}
