using System.Text.Json.Serialization;

namespace ApiTester.Core;

/// <summary>The root of an HTTP Archive (HAR) 1.2 document — <c>{ "log": { … } }</c>. Models the
/// subset the tool produces and consumes: capture (GUI + CLI), replay (import + run), and (later)
/// mock-from-HAR and HAR-to-OpenAPI.</summary>
public sealed class Har
{
    public HarLog Log { get; set; } = new();
}

public sealed class HarLog
{
    public string Version { get; set; } = "1.2";
    public HarCreator Creator { get; set; } = new("certapi", "");
    public List<HarEntry> Entries { get; set; } = new();
}

public sealed record HarCreator(string Name, string Version);

public sealed class HarEntry
{
    public DateTimeOffset StartedDateTime { get; set; }

    /// <summary>Total time for the request, in milliseconds.</summary>
    public double Time { get; set; }

    public HarRequest Request { get; set; } = new();
    public HarResponse Response { get; set; } = new();
    public HarTimings Timings { get; set; } = new();

    /// <summary>HAR 1.2 requires it; {} says that nothing is known about a cache. A type of its own for
    /// an object without members would only make the program larger.</summary>
    public HarNameValue Cache => new(null!, null!);

    /// <summary>certapi's own extension block — the mTLS facts a browser's HAR can't carry.
    /// Serialized as <c>_certapi</c>, the HAR convention for a tool-specific extension namespace.</summary>
    [JsonPropertyName("_certapi")]
    public HarCertapi? Certapi { get; set; }
}

public sealed class HarRequest
{
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = "";
    public string HttpVersion { get; set; } = "HTTP/1.1";
    public List<HarNameValue> Headers { get; set; } = new();
    public List<HarNameValue> QueryString { get; set; } = new();
    public HarPostData? PostData { get; set; }

    // Required by HAR 1.2, and not read back: the cookies are among the headers, -1 is "not known".
    public List<HarNameValue> Cookies => new();
    public int HeadersSize => -1;
    public int BodySize => -1;
}

public sealed class HarResponse
{
    public int Status { get; set; }
    public string StatusText { get; set; } = "";
    public string HttpVersion { get; set; } = "HTTP/1.1";
    public List<HarNameValue> Headers { get; set; } = new();
    public HarContent Content { get; set; } = new();

    /// <summary>The Location header value for a 3xx response, else "".</summary>
    [JsonPropertyName("redirectURL")]
    public string RedirectUrl { get; set; } = "";

    /// <summary>The spelling in archives of certapi 3 and before. Read, never written.</summary>
    [JsonPropertyName("redirectUrl")]
    public string? OldRedirectUrl { set { if (!string.IsNullOrEmpty(value)) RedirectUrl = value; } }

    // As in HarRequest.
    public List<HarNameValue> Cookies => new();
    public int HeadersSize => -1;
    public int BodySize => -1;
}

public sealed record HarNameValue(string Name, string Value)
{
    /// <summary>For an entry of <see cref="HarPostData.Params"/> that is a file: its name and type.</summary>
    public string? FileName { get; set; }
    public string? ContentType { get; set; }
}

public sealed class HarPostData
{
    public string MimeType = "";
    public string Text = "";
    /// <summary>"base64" when <see cref="Text"/> holds a binary body, else null. HAR 1.2 defines
    /// this only for a response's content; on postData it is this tool's extension, and a tool
    /// that does not know it sees the base64 text.</summary>
    public string? Encoding;

    /// <summary>The form fields, which HAR 1.2 allows in place of <see cref="Text"/>.
    /// <see cref="HarReader"/> turns them into the text they stand for.</summary>
    public List<HarNameValue>? Params;

    /// <summary>Why the body is not in the archive, when it is not (HAR 1.2's own comment field).</summary>
    public string? Comment;

    /// <summary>A recorded request body: text when it is UTF-8, base64 otherwise, so a binary
    /// upload survives the archive instead of turning into replacement characters.</summary>
    public static HarPostData From(byte[] body, string? contentType)
    {
        try
        {
            return new HarPostData
            {
                MimeType = contentType ?? "",
                Text = new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true).GetString(body)
            };
        }
        catch (System.Text.DecoderFallbackException)
        {
            return new HarPostData { MimeType = contentType ?? "", Text = Convert.ToBase64String(body), Encoding = "base64" };
        }
    }

    /// <summary>The body as text for a text-only consumer (a saved request): decoded from base64
    /// when that gives UTF-8, and null for a binary body that has no faithful text form.</summary>
    public string? TextOrNull()
    {
        if (Text.Length == 0) return null;
        if (!string.Equals(Encoding, "base64", StringComparison.OrdinalIgnoreCase)) return Text;
        if (BytesOrNull() is not { } bytes) return null;
        try { return new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes); }
        catch (System.Text.DecoderFallbackException) { return null; }
    }

    /// <summary>The bytes of a body recorded as base64; null for a text body, or when the text is not
    /// base64 after all.</summary>
    public byte[]? BytesOrNull()
    {
        if (Text.Length == 0 || !string.Equals(Encoding, "base64", StringComparison.OrdinalIgnoreCase)) return null;
        try { return Convert.FromBase64String(Text); }
        catch (FormatException) { return null; }
    }
}

public sealed class HarContent
{
    public long Size { get; set; }
    public string MimeType { get; set; } = "";
    public string Text { get; set; } = "";

    /// <summary>"base64" for a binary body, else null.</summary>
    public string? Encoding { get; set; }

    /// <summary>Why the body is not in the archive, when it is not (HAR 1.2's own comment field).</summary>
    public string? Comment { get; set; }

    /// <summary>A recorded answer: text when reading it back gives the same bytes, base64 otherwise. A reader
    /// writes text in the charset that the type names, which is not always the one the body is in.</summary>
    internal static HarContent From(byte[] body, string? contentType)
    {
        string text = System.Text.Encoding.UTF8.GetString(body);
        bool same = !text.Contains('\uFFFD') && ResponseCharset.FromText(text, contentType).AsSpan().SequenceEqual(body);
        return new HarContent { Size = body.LongLength, MimeType = contentType ?? "", Text = same ? text : Convert.ToBase64String(body), Encoding = same ? null : "base64" };
    }
}

public sealed class HarTimings
{
    public double Send;
    public double Wait;
    public double Receive;
}

/// <summary>certapi's own extension block on each entry — the mTLS facts a browser's HAR can't carry.</summary>
public sealed class HarCertapi
{
    public bool ClientCertificateSent { get; set; }
    public string? ClientCertificateSubject { get; set; }
    public string? TlsProtocol { get; set; }
    public string? ServerCertificateThumbprint { get; set; }
    public bool ViaProxy { get; set; }
}

/// <summary>A HAR file that is malformed or does not describe a HAR archive.</summary>
public sealed class HarFormatException : Exception
{
    public HarFormatException(string message) : base(message) { }
    public HarFormatException(string message, Exception innerException) : base(message, innerException) { }
}
