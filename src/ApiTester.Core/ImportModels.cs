namespace ApiTester.Core;

/// <summary>A request parsed from an external source (cURL command or OpenAPI operation),
/// before it is mapped onto <see cref="RequestModel"/>.</summary>
public sealed class ParsedRequest
{
    public string Method { get; set; } = "GET";
    public string? BaseUrl { get; set; }              // set for OpenAPI ops; null for a full cURL URL
    public string Url { get; set; } = "";             // full URL (cURL) or path (OpenAPI)
    public string? Name { get; set; }                 // display name (OpenAPI summary/operationId)
    public string? Description { get; set; }          // OpenAPI operation description
    public List<KeyValuePair<string, string>> Headers { get; set; } = new();
    public string? Body { get; set; }
    /// <summary>The body when it is not text: the exact bytes, for a caller that sends the request itself.
    /// A saved request holds text, so <see cref="RequestModel.FromParsed"/> cannot take them over.</summary>
    public byte[]? BodyBytes { get; set; }
    public string? ContentType { get; set; }
    public string? BasicUser { get; set; }
    public string? BasicPassword { get; set; }
    public string? BearerToken { get; set; }
    /// <summary>A scheme other than Bearer and Basic, by <see cref="RequestModel.AuthType"/>'s name for it;
    /// <see cref="BasicUser"/> and <see cref="BasicPassword"/> are then its user and secret.</summary>
    public string? AuthType { get; set; }
    public string? AuthScope { get; set; }
    public bool InsecureSkipVerify { get; set; }
    public bool FollowRedirects { get; set; } = true;
    /// <summary>Assertions the source already implies — an OpenAPI operation's documented success
    /// response becomes a status check and a schema check.</summary>
    public List<AssertionRule> Assertions { get; set; } = new();
    /// <summary>multipart/form-data fields (cURL <c>-F</c>); a file part's value is its path.</summary>
    public List<ParsedFormPart> FormParts { get; set; } = new();
    /// <summary>What the source says and this request cannot, each in one sentence for the user.</summary>
    public List<string> Warnings { get; set; } = new();
}

/// <summary>One multipart field from an import: text, or a file to upload when <paramref name="IsFile"/>.
/// <paramref name="FileName"/> is as on <see cref="FormPart.FileName"/>.</summary>
public sealed record ParsedFormPart(string Name, string Value, bool IsFile, string? ContentType = null, string? FileName = null);

/// <summary>A parsed collection: a named group with an optional base URL, child folders,
/// and requests. Produced by the OpenAPI importer.</summary>
public sealed class ParsedCollection
{
    public string Name { get; set; } = "";
    public string? BaseUrl { get; set; }
    public List<ParsedCollection> Folders { get; set; } = new();
    public List<ParsedRequest> Requests { get; set; } = new();
    /// <summary>What the source holds and the collection does not, each in one sentence for the user.</summary>
    public List<string> Warnings { get; set; } = new();
}
