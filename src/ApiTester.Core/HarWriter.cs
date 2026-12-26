using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Unicode;

namespace ApiTester.Core;

/// <summary>The HAR serializer, generated at build time: reflection spent about 60 ms building
/// these types' metadata before the first byte of a `--har` file was written. The options are the
/// ones the reflection serializer was given, so the document is the same.</summary>
internal sealed class HarEnvelope
{
    private HarLog? _log;
    [JsonIgnore] internal bool HasLog { get; private set; }

    [JsonPropertyName("log")]
    public HarLog? Log
    {
        get => _log;
        set { _log = value; HasLog = true; }
    }
}

[JsonSourceGenerationOptions(
    GenerationMode = JsonSourceGenerationMode.Metadata,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    IncludeFields = true,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(Har))]
[JsonSerializable(typeof(HarEnvelope))]
internal sealed partial class HarJson : JsonSerializerContext { }

/// <summary>Builds HAR entries from a completed request/response exchange, and serializes a HAR
/// document. No sockets, and one read from disk: a file that was uploaded in a multipart form.</summary>
public static class HarWriter
{
    /// <summary>The shared <see cref="JsonSerializerOptions"/> used for both writing and reading HAR
    /// documents: camelCase properties, fields included (for <see cref="HarPostData"/> and
    /// <see cref="HarTimings"/>), and nulls omitted — with the generated metadata.</summary>
    internal static JsonSerializerOptions Options => HarJson.Default.Options;

    /// <summary>What stands in place of a header value that is left out.</summary>
    internal const string Redacted = "[redacted]";

    /// <summary>Is this header name one of the sensitive ones redacted when
    /// <c>includeSecrets</c> is false (see <see cref="SecretHeaders.IsSecret"/>).</summary>
    public static bool IsSecretHeader(string name) => SecretHeaders.IsSecret(name);

    /// <summary>Redact the values of secret headers (see <see cref="IsSecretHeader"/>) to
    /// <c>[redacted]</c>, keeping the header name — or return the headers unchanged when
    /// <paramref name="includeSecrets"/> is true.</summary>
    public static List<HarNameValue> Redact(IEnumerable<HarNameValue> headers, bool includeSecrets)
        => headers.Select(h => includeSecrets || !IsSecretHeader(h.Name)
                ? h
                : h with { Value = Redacted })
            .ToList();

    /// <summary>Build one HAR entry for the final response of an exchange (no redirect hops).</summary>
    public static HarEntry FromExchange(ApiRequest request, ApiResponse response, bool includeSecrets)
    {
        var postData = PostDataOf(ref request, includeSecrets);
        return FromExchange(request, response, postData, includeSecrets);
    }

    /// <summary>The body of a request, and the request without the header of a compression that is taken off
    /// because there is a credential in it.</summary>
    private static HarPostData? PostDataOf(ref ApiRequest request, bool includeSecrets)
    {
        if (request.Parts is { Count: > 0 } parts) return FromParts(parts, includeSecrets);
        if (request.BodyBytes?.Length > MaxBase64Bytes || request.Body?.Length > MaxJsonText)
            return new HarPostData { MimeType = request.ContentType ?? "", Comment = TooLarge(request.BodyBytes?.LongLength ?? request.Body!.Length) };
        if (!includeSecrets && request.BodyBytes is { } sent && RecordedBody.EncodingOf(request.Headers) is { } encoding)
        {
            var found = RecordedBody.Uncover(sent, encoding, request.ContentType);
            if (found.Unread is not null)
                return new HarPostData
                {
                    MimeType = request.ContentType ?? "",
                    Comment = $"body not kept: credentials in it could not be looked for, because its encoding ({encoding}) is not read here; --har-include-secrets keeps it"
                };
            if (found.Plain)
                request = request with { BodyBytes = found.Body, Headers = request.Headers.Where(h => !h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)).ToList() };
        }
        if (request.BodyBytes is not null)
            return new HarPostData
            {
                MimeType = request.ContentType ?? "application/octet-stream",
                Text = Convert.ToBase64String(includeSecrets ? request.BodyBytes : RedactBytes(request.BodyBytes, request.ContentType)),
                Encoding = "base64",
            };
        if (request.Body is null) return null;
        return new HarPostData { MimeType = request.ContentType ?? "", Text = MarkdownSecrets.RedactBody(request.Body, request.ContentType, includeSecrets) };
    }

    /// <summary>A multipart form as the body it is sent as, its boundary in the type, so a replay sends
    /// the same parts. The value of a field that names a credential is replaced as a header's is. A body
    /// the archive has no room for, or a file that is gone by now, leaves the reason in its place.</summary>
    internal static HarPostData FromParts(IReadOnlyList<MultipartPart> parts, bool includeSecrets)
    {
        string boundary = "certapi-" + Guid.NewGuid().ToString("N");
        string type = "multipart/form-data; boundary=" + boundary;
        using var body = new MemoryStream();
        void Line(string text) => body.Write(Encoding.UTF8.GetBytes(text + "\r\n"));
        try
        {
            foreach (var part in parts)
            {
                bool file = part.FilePath is { Length: > 0 };
                string? fileName = part.FileName ?? (file ? Path.GetFileName(part.FilePath) : null);
                string? partType = part.ContentType is { Length: > 0 } given ? given : file ? null : "text/plain; charset=utf-8";
                Line("--" + boundary);
                Line($"Content-Disposition: form-data; name=\"{Quoted(part.Name)}\"" +
                     (string.IsNullOrEmpty(fileName) ? "" : $"; filename=\"{Quoted(fileName)}\""));
                if (partType is not null) Line("Content-Type: " + partType);
                Line("");
                if (file)
                {
                    using var content = new FileStream(part.FilePath!, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    if (body.Length + content.Length > GatewayRecorder.MaxBodyBytes)
                        return new HarPostData
                        {
                            MimeType = type,
                            Comment = $"body not kept: with {fileName ?? part.FilePath} it is over the {GatewayRecorder.MaxBodyBytes / (1024 * 1024)} MB a recording keeps per body"
                        };
                    if (includeSecrets) content.CopyTo(body);
                    else
                    {
                        using var held = new MemoryStream();
                        content.CopyTo(held);
                        body.Write(RedactBytes(held.ToArray(), partType ?? "text/plain"));
                    }
                    Line("");
                }
                // A part can be a document of its own (-F 'json={...};type=application/json').
                else Line(includeSecrets ? part.Value ?? "" : MarkdownSecrets.IsSecretField(part.Name) ? "[redacted]"
                    : MarkdownSecrets.RedactBody(part.Value ?? "", partType));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new HarPostData { MimeType = type, Comment = "body not kept: " + ex.Message };
        }
        Line("--" + boundary + "--");
        return HarPostData.From(body.ToArray(), type);
    }

    // As browsers write a name in a Content-Disposition header.
    internal static string Quoted(string name) => name.Replace("\"", "%22").Replace("\r", "%0D").Replace("\n", "%0A");

    /// <summary>A response's headers, with the credentials taken out of the addresses among them too.</summary>
    private static List<HarNameValue> ResponseHeaders(IEnumerable<KeyValuePair<string, string>> headers, bool includeSecrets) =>
        Redact(headers.Select(h => new HarNameValue(h.Key,
            GatewayRecorder.UrlHeaders.Contains(h.Key, StringComparer.OrdinalIgnoreCase) ? RecordedUrl(h.Value, includeSecrets) : h.Value)), includeSecrets);

    private static HarEntry FromExchange(ApiRequest request, ApiResponse response, HarPostData? postData, bool includeSecrets)
    {
        double timeMs = response.Elapsed.TotalMilliseconds;
        double bodyMs = response.BodyElapsed?.TotalMilliseconds ?? 0;

        var requestHeaders = Redact(request.Headers.Select(h => new HarNameValue(h.Key, h.Value)), includeSecrets);

        // The URL is redacted for the same reason the headers beside it are, and it was not:
        // `?api_key=…` and `https://svc:pw@host/…` are credentials that happen to look like part
        // of an address. The query array is derived from the REDACTED url rather than the original,
        // so the two halves of the archive can never disagree about what the request was.
        string recordedUrl = RecordedUrl(request.Url, includeSecrets);
        var (_, rawQuery) = QueryString.Split(recordedUrl);
        var queryString = QueryString.Parse(rawQuery).Select(q => new HarNameValue(q.Key, q.Value)).ToList();

        var responseHeaders = ResponseHeaders(response.Headers, includeSecrets);

        string redirectUrl = "";
        if (response.StatusCode is >= 300 and < 400)
        {
            var location = response.Headers.FirstOrDefault(h => string.Equals(h.Key, "Location", StringComparison.OrdinalIgnoreCase));
            redirectUrl = RecordedUrl(location.Value ?? "", includeSecrets);
        }

        var content = BuildContent(response.Body, response.ContentType);

        HarCertapi? certapi = response.Connection is { } conn
            ? new HarCertapi
            {
                ClientCertificateSent = conn.ClientCertificateSent,
                ClientCertificateSubject = conn.ClientCertificateSubject,
                TlsProtocol = conn.TlsProtocol,
                ServerCertificateThumbprint = conn.ServerCertificateThumbprint,
                ViaProxy = conn.ViaProxy
            }
            : null;

        return new HarEntry
        {
            StartedDateTime = DateTimeOffset.UtcNow - response.Elapsed,   // written as soon as it is over
            Time = timeMs,
            Request = new HarRequest
            {
                Method = request.Method.Method,
                Url = recordedUrl,
                HttpVersion = VersionName(response.Connection?.HttpVersion),
                Headers = requestHeaders,
                QueryString = queryString,
                PostData = postData
            },
            Response = new HarResponse
            {
                Status = response.StatusCode ?? 0,
                StatusText = response.ReasonPhrase ?? "",
                HttpVersion = VersionName(response.Connection?.HttpVersion),
                Headers = responseHeaders,
                Content = content,
                RedirectUrl = redirectUrl
            },
            // HAR allows no -1 in these three: what was not measured is in the wait.
            Timings = new HarTimings { Wait = Math.Max(0, timeMs - bodyMs), Receive = bodyMs },
            Certapi = certapi
        };
    }

    /// <summary>Build one HAR entry per redirect hop (oldest first) followed by the final entry for
    /// the resolved response — the shape of one command that "performs" a request through however
    /// many redirects it took.</summary>
    public static IReadOnlyList<HarEntry> FromExchangeWithRedirects(ApiRequest request, ApiResponse response, bool includeSecrets)
    {
        var entries = new List<HarEntry>();
        // What each hop was sent with. As ApiClient follows them: a 303, and a 301 or 302 to a POST, go on
        // as a GET without the body; every other redirect repeats the request. Another origin does not get
        // the credentials.
        var postData = PostDataOf(ref request, includeSecrets);
        var sent = request.Headers.ToList();
        List<HarNameValue> SentHeaders() => Redact(sent.Select(h => new HarNameValue(h.Key, h.Value)), includeSecrets);
        string method = request.Method.Method;
        // What is left for the final entry once every hop has its own time.
        var ownTime = response.Elapsed;
        var started = DateTimeOffset.UtcNow - response.Elapsed;

        foreach (var hop in response.Redirects)
        {
            string hopUrl = RecordedUrl(hop.From, includeSecrets);
            var (_, rawQuery) = QueryString.Split(hopUrl);
            var queryString = QueryString.Parse(rawQuery).Select(q => new HarNameValue(q.Key, q.Value)).ToList();

            // A hop's own duration, not zero: every HAR viewer renders `time` as a bar, and a zero
            // draws a redirect that took real time as instant — the one place a reader looks to
            // find out that a chain of hops, not the destination, is what made a request slow.
            double hopMs = hop.Elapsed.TotalMilliseconds;
            ownTime -= hop.Elapsed;
            entries.Add(new HarEntry
            {
                StartedDateTime = started,
                Time = hopMs,
                Request = new HarRequest
                {
                    Method = method,
                    Url = hopUrl,
                    HttpVersion = "HTTP/1.1",
                    Headers = SentHeaders(),
                    QueryString = queryString,
                    PostData = postData
                },
                Response = new HarResponse
                {
                    Status = hop.StatusCode,
                    StatusText = "",
                    HttpVersion = "HTTP/1.1",
                    Headers = ResponseHeaders(hop.Headers, includeSecrets),
                    Content = hop.Body is { } hopBody
                        ? BuildContent(hopBody, hop.Headers.FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value)
                        : new HarContent { Size = 0, Comment = hop.Headers.Count > 0 ? "body not kept" : null },
                    RedirectUrl = RecordedUrl(hop.To, includeSecrets)
                },
                Timings = new HarTimings { Wait = hopMs },
                Certapi = null
            });
            started += hop.Elapsed;
            bool isSafe = method.Equals("GET", StringComparison.OrdinalIgnoreCase) || method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
            bool dropsBody;
            if (request.KeepMethodOnRedirect)
                dropsBody = hop.StatusCode is 303 || hop.StatusCode is 301 or 302 && !request.KeepBodyOnRedirect;
            else
            {
                dropsBody = (hop.StatusCode == 303 && !isSafe) ||
                    (hop.StatusCode is 301 or 302 && method.Equals("POST", StringComparison.OrdinalIgnoreCase));
                if (dropsBody) method = "GET";
            }
            if (dropsBody)
            {
                postData = null;
                sent.RemoveAll(h => h.Key.StartsWith("Content-", StringComparison.OrdinalIgnoreCase));
            }
            if (Uri.TryCreate(hop.From, UriKind.Absolute, out var from) && Uri.TryCreate(hop.To, UriKind.Absolute, out var to) &&
                !CorsProbe.SameOrigin(from, to))
                ApiClient.LeaveCredentials(sent, from, to);
        }

        var finalEntry = FromExchange(request,
            response with { Elapsed = ownTime > TimeSpan.Zero ? ownTime : TimeSpan.Zero }, postData, includeSecrets);
        finalEntry.Request.Method = method;
        finalEntry.Request.Headers = SentHeaders();
        // Redacted here as well as inside FromExchange: this deliberately overwrites what that
        // built, so leaving it raw would undo the redaction a line after applying it.
        string finalUrl = RecordedUrl(
            response.Redirects.Count > 0 ? response.Redirects[^1].To : request.Url, includeSecrets);
        finalEntry.Request.Url = finalUrl;
        var (_, finalRawQuery) = QueryString.Split(finalUrl);
        finalEntry.Request.QueryString = QueryString.Parse(finalRawQuery).Select(q => new HarNameValue(q.Key, q.Value)).ToList();
        entries.Add(finalEntry);

        return entries;
    }

    /// <summary>Serialize entries into a pretty-printed HAR document.</summary>
    public static string Write(IEnumerable<HarEntry> entries, string creatorVersion) =>
        JsonSerializer.Serialize(Wrap(entries, creatorVersion), HarJson.Default.Har);

    /// <summary>The same document written straight to a stream: a long recording is never held a
    /// second time as one string.</summary>
    public static void WriteTo(Stream destination, IEnumerable<HarEntry> entries, string creatorVersion) =>
        JsonSerializer.Serialize(destination, Wrap(entries, creatorVersion), HarJson.Default.Har);

    private static Har Wrap(IEnumerable<HarEntry> entries, string creatorVersion) => new()
    {
        Log = new HarLog
        {
            Creator = new HarCreator("certapi", creatorVersion),
            Entries = entries.ToList()
        }
    };

    /// <summary>The most characters the JSON writer takes as one string.</summary>
    private const int MaxJsonText = 1_000_000_000 / 6;

    /// <summary>The most bytes whose base64 is within <see cref="MaxJsonText"/>.</summary>
    private const int MaxBase64Bytes = MaxJsonText / 4 * 3;

    /// <summary>Whether a response body can be one string of a JSON document: as its text, or as base64
    /// when it is not text.</summary>
    internal static bool FitsJson(byte[] body) =>
        body.Length <= MaxBase64Bytes ||
        (Utf8.IsValid(body) && body.AsSpan().IndexOf("\uFFFD"u8) < 0 && Encoding.UTF8.GetCharCount(body) <= MaxJsonText);

    private static string TooLarge(long size) => $"body not kept: {size:N0} bytes is more than one JSON string can hold";

    /// <summary>The httpVersion of an exchange, from the version it was made in ("2.0"): HAR readers know
    /// the later two as HTTP/2 and HTTP/3.</summary>
    internal static string VersionName(string? version) =>
        string.IsNullOrEmpty(version) ? "HTTP/1.1" : version[0] switch { '2' => "HTTP/2", '3' => "HTTP/3", _ => "HTTP/" + version };

    private static HarContent BuildContent(byte[] body, string? contentType)
    {
        if (body.Length == 0) return new HarContent { Size = 0, MimeType = contentType ?? "", Text = "", Encoding = null };
        if (!FitsJson(body)) return new HarContent { Size = body.LongLength, MimeType = contentType ?? "", Comment = TooLarge(body.LongLength) };

        string text = Encoding.UTF8.GetString(body);
        bool binary = text.Contains('�');
        return binary
            ? new HarContent { Size = body.LongLength, MimeType = contentType ?? "", Text = Convert.ToBase64String(body), Encoding = "base64" }
            : new HarContent { Size = body.LongLength, MimeType = contentType ?? "", Text = text, Encoding = null };
    }

    /// <summary>A URL as it should be written into an archive: credentials in the query string and
    /// in a <c>user:password@host</c> prefix masked, unless the caller asked to keep them.
    /// <para>Public because two different places build archives — a send and the gateway's
    /// recorder — and a redaction rule that only one of them applied is the shape of every leak found
    /// so far.</para>
    /// <para>One consequence, stated because it is a real trade: an archive replayed with
    /// <c>mock --har</c> or <c>serve --replay</c> matches on the recorded URL, so a request that is
    /// distinguished <em>only</em> by a secret query value can no longer be told apart from its
    /// sibling. That is what <c>--har-include-secrets</c> is for; the default stays "safe to hand
    /// to someone else", which is what an archive is usually for.</para></summary>
    public static string RecordedUrl(string url, bool includeSecrets) =>
        includeSecrets ? url : MarkdownSecrets.RedactUrl(url);

    /// <summary>The bytes of a body as they should be written into an archive. A file with text in it is
    /// read as that text, so a form or a JSON document sent from one is redacted as one typed in is;
    /// anything else, and a body without a credential, keeps its bytes (the array that was given).</summary>
    internal static byte[] RedactBytes(byte[] body, string? contentType, int depth = 0) =>
        BodyBytes.Redact(body, contentType, text => MarkdownSecrets.ReplaceInBody(text, contentType, null, depth,
            asWritten: text.Length >= body.Length && !Ascii.IsValid(body), cut: true));
}
