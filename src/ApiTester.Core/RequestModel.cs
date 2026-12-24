using System.Collections.Generic;
using System.Linq;

namespace ApiTester.Core;

/// <summary>A single request's editable state — the value a tab, history entry, or saved
/// request is built from.</summary>
public sealed class RequestModel
{
    public string Method { get; set; } = "GET";
    public string? BaseUrl { get; set; }
    public string Path { get; set; } = "";
    public string? Body { get; set; }
    public string ContentType { get; set; } = "application/json";
    public string AuthType { get; set; } = "Auto";
    public string? AuthUser { get; set; }
    public string? AuthSecret { get; set; }
    /// <summary>For <c>AwsSigV4</c>: "region/service", or empty to read both from the host.</summary>
    public string? AuthScope { get; set; }
    public string? CertThumbprint { get; set; }
    public bool IgnoreServerCert { get; set; }
    public int TimeoutSeconds { get; set; } = 100;

    /// <summary>The collection entry this request was opened from (or saved to), so a send can
    /// record the endpoint's last result back on that entry. Null for unlinked requests.</summary>
    public string? SourceCollectionId { get; set; }

    public List<HeaderRow> Headers { get; set; } = new();
    public List<ParamRow> QueryParams { get; set; } = new();
    public List<CaptureRule> Captures { get; set; } = new();
    public List<AssertionRule> Assertions { get; set; } = new();

    /// <summary>*How* this request reaches the server (proxy, redirects, compression, HTTP version).
    /// A settable property, like the collections above, so System.Text.Json can round-trip it.</summary>
    public TransportSettings Transport { get; set; } = new();

    /// <summary>When true, the body is sent as multipart/form-data built from <see cref="FormParts"/>.</summary>
    public bool IsMultipart { get; set; }
    public List<FormPart> FormParts { get; set; } = new();

    /// <summary>The enabled, named multipart parts as core parts (files by path, else text values).</summary>
    public IEnumerable<MultipartPart> EnabledParts() =>
        FormParts.Where(p => p.Enabled && !string.IsNullOrWhiteSpace(p.Name))
                 .Select(p => p.IsFile
                     ? new MultipartPart(p.Name.Trim(), null, p.Value, p.ContentType, p.FileName)
                     : new MultipartPart(p.Name.Trim(), p.Value ?? "", null, p.ContentType, p.FileName));

    /// <summary>The enabled, non-empty query parameters as key/value pairs.</summary>
    public IEnumerable<KeyValuePair<string, string>> EnabledParams() =>
        QueryParams.Where(p => p.Enabled && !string.IsNullOrWhiteSpace(p.Key))
                   .Select(p => new KeyValuePair<string, string>(p.Key.Trim(), p.Value ?? ""));

    /// <summary>Base URL + path + enabled query parameters, composed into the URL to send.
    /// <para>With a <paramref name="resolve"/> callback, <c>{{variable}}</c> tokens are expanded in the
    /// base URL, the path, and each enabled parameter's key and value *before* the query is composed —
    /// so what gets percent-encoded is the resolved value, not the token. Resolving afterwards, on the
    /// finished URL, cannot work: escaping has already turned "{{tok}}" into "%7B%7Btok%7D%7D".
    /// Without a callback the raw fields are composed exactly as stored.</para></summary>
    public string EffectiveUrl(Func<string, string>? resolve = null)
    {
        if (resolve is null) return RequestUrl.Effective(BaseUrl, Path, EnabledParams());
        var resolved = EnabledParams()
            .Select(p => new KeyValuePair<string, string>(resolve(p.Key).Trim(), resolve(p.Value)))
            .Where(p => p.Key.Length > 0);   // a key that resolves to nothing is dropped, as a blank one is
        return RequestUrl.Effective(resolve(BaseUrl ?? ""), resolve(Path), resolved);
    }

    /// <summary>The URL as an *export template*. Like <see cref="EffectiveUrl"/> — a
    /// <paramref name="resolve"/> callback still expands what it can, before composing — except that
    /// any <c>{{variable}}</c> still standing afterwards stays literal instead of being escaped into
    /// "%7B%7B...%7D%7D". An export is a template a human or another tool fills in later, so escaped
    /// braces would make a copied cURL command silently wrong when re-run. The wire keeps
    /// <see cref="EffectiveUrl"/>: there, a token that survived resolution is not a template, it is a
    /// value the server will actually receive.</summary>
    public string ExportUrl(Func<string, string>? resolve = null)
    {
        if (resolve is null) return RequestUrl.EffectiveTemplate(BaseUrl, Path, EnabledParams());
        var resolved = EnabledParams()
            .Select(p => new KeyValuePair<string, string>(resolve(p.Key).Trim(), resolve(p.Value)))
            .Where(p => p.Key.Length > 0);   // a key that resolves to nothing is dropped, as a blank one is
        return RequestUrl.EffectiveTemplate(resolve(BaseUrl ?? ""), resolve(Path), resolved);
    }

    /// <summary>Build a request model from an imported (cURL or OpenAPI) request.</summary>
    public static RequestModel FromParsed(ParsedRequest p)
    {
        var m = new RequestModel { Method = p.Method, BaseUrl = p.BaseUrl ?? "" };
        var (path, query) = RequestUrl.SplitForEditing(p.Url);
        m.Path = path;
        foreach (var kv in query) m.QueryParams.Add(new ParamRow { Key = kv.Key, Value = kv.Value });
        foreach (var h in p.Headers) m.Headers.Add(new HeaderRow { Name = h.Key, Value = h.Value });
        m.Body = string.IsNullOrEmpty(p.Body) ? null : p.Body;
        if (!string.IsNullOrEmpty(p.ContentType)) m.ContentType = p.ContentType;
        if (p.BearerToken is not null) { m.AuthType = "Bearer"; m.AuthSecret = p.BearerToken; }
        else if (p.BasicUser is not null || p.BasicPassword is not null)
        {
            m.AuthType = p.AuthType ?? "Basic"; m.AuthUser = p.BasicUser; m.AuthSecret = p.BasicPassword;
        }
        else if (p.AuthType is not null) m.AuthType = p.AuthType;
        m.AuthScope = p.AuthScope;
        m.IgnoreServerCert = p.InsecureSkipVerify;
        m.Transport.FollowRedirects = p.FollowRedirects;
        if (p.FormParts.Count > 0)
        {
            m.IsMultipart = true;
            foreach (var f in p.FormParts) m.FormParts.Add(new FormPart { Name = f.Name, Value = f.Value, IsFile = f.IsFile, ContentType = f.ContentType, FileName = f.FileName });
        }
        foreach (var a in p.Assertions) m.Assertions.Add(a);
        return m;
    }

    internal RequestModel CloneForSave()
    {
        var copy = new RequestModel
        {
            Method = Method,
            BaseUrl = BaseUrl,
            Path = Path,
            Body = Body,
            ContentType = ContentType,
            AuthType = AuthType,
            AuthUser = AuthUser,
            AuthSecret = AuthSecret,
            AuthScope = AuthScope,
            CertThumbprint = CertThumbprint,
            IgnoreServerCert = IgnoreServerCert,
            TimeoutSeconds = TimeoutSeconds,
            SourceCollectionId = SourceCollectionId,
            IsMultipart = IsMultipart,
            Transport = Transport.Clone()
        };
        foreach (var h in Headers) copy.Headers.Add(new HeaderRow { Enabled = h.Enabled, Name = h.Name, Value = h.Value });
        foreach (var p in QueryParams) copy.QueryParams.Add(new ParamRow { Enabled = p.Enabled, Key = p.Key, Value = p.Value });
        foreach (var c in Captures) copy.Captures.Add(new CaptureRule { Enabled = c.Enabled, Variable = c.Variable, Source = c.Source, Path = c.Path });
        foreach (var a in Assertions) copy.Assertions.Add(new AssertionRule { Enabled = a.Enabled, Target = a.Target, Op = a.Op, Path = a.Path, Value = a.Value });
        foreach (var f in FormParts) copy.FormParts.Add(new FormPart { Enabled = f.Enabled, Name = f.Name, IsFile = f.IsFile, Value = f.Value, ContentType = f.ContentType, FileName = f.FileName });
        return copy;
    }
}
