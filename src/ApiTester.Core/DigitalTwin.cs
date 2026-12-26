using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ApiTester.Core;

public sealed record TwinResponse(
    int StatusCode,
    string ContentType,
    byte[] Body,
    int DelayMs = 0,
    IReadOnlyList<KeyValuePair<string, string>>? Headers = null);

public sealed record TwinOptions(
    double ChaosRate = 0.0,
    int ChaosStatus = 503,
    bool ReplayLatency = false,
    int? Seed = null);

/// <summary>Stateful offline digital twin synthesized from an OpenAPI 3.x JSON specification,
/// HAR 1.2 recording, and/or <c>.certsnap</c> time-travel cassette: supports inferred CRUD
/// collections (<c>POST</c>/<c>GET</c>/<c>PUT</c>/<c>PATCH</c>/<c>DELETE</c>), schema-aware JSON
/// generation, HAR/cassette HTTP + SSE + WebSocket replay, and deterministic chaos fault injection.</summary>
public sealed class DigitalTwinEngine : IDisposable
{
    /// <summary>One recorded HTTP answer, from a cassette or from a HAR file.</summary>
    private sealed record CassetteHttpData(
        string Method,
        string Path,
        string PathAndQuery,
        int Status,
        string ContentType,
        byte[] Body,
        int TimeMs,
        IReadOnlyList<KeyValuePair<string, string>> Headers);
    private sealed record OpenApiRoute(string Method, string Template, string[] Segments, JsonElement? ResponseSchema, JsonElement? Example, int SuccessStatus);

    private readonly object _storeSync = new();
    private readonly Dictionary<string, Dictionary<string, JsonObject>> _collections = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<OpenApiRoute> _routes = new();
    private readonly List<CassetteHttpData> _harEntries = new();
    private readonly List<CassetteHttpData> _cassetteHttp = new();
    private readonly List<(string Path, string PathAndQuery, CassetteEntry Entry)> _cassetteSse = new();
    private readonly List<(string Path, string PathAndQuery, CassetteEntry Entry)> _cassetteWs = new();
    private readonly Dictionary<string, int> _cassetteCursors = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, JsonElement> _schemas = new(StringComparer.Ordinal);
    private readonly List<JsonDocument> _ownedDocs = new();
    private readonly TwinOptions _options;
    private readonly Random _rng;
    private long _nextId = 1;

    public int RouteCount => _routes.Count;
    public int HarEntryCount => _harEntries.Count;
    public int CassetteEntryCount => _cassetteHttp.Count + _cassetteSse.Count + _cassetteWs.Count;
    public int CollectionCount { get { lock (_storeSync) return _collections.Count; } }
    public bool ReplayLatency => _options.ReplayLatency;

    public DigitalTwinEngine(TwinOptions? options = null)
    {
        _options = options ?? new TwinOptions();
        _rng = _options.Seed is { } s ? new Random(s) : new Random();
    }

    public void LoadOpenApiJson(string json)
    {
        var doc = JsonDocument.Parse(json);
        _ownedDocs.Add(doc);
        var root = doc.RootElement;
        if (!Has(root, "paths", out var paths, JsonValueKind.Object))
            throw new FormatException("it is not an OpenAPI document: missing \"paths\".");

        if (root.TryGetProperty("components", out var comp) && comp.TryGetProperty("schemas", out var schemas) && schemas.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in schemas.EnumerateObject())
                _schemas[prop.Name] = prop.Value;
        }
        else if (root.TryGetProperty("definitions", out var defs) && defs.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in defs.EnumerateObject())
                _schemas[prop.Name] = prop.Value;
        }

        var templateSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pathProp in paths.EnumerateObject())
        {
            string template = NormalizePath(pathProp.Name);
            templateSet.Add(template);
            string[] segments = SplitSegments(template);
            if (pathProp.Value.ValueKind != JsonValueKind.Object) continue;

            foreach (var opProp in pathProp.Value.EnumerateObject())
            {
                string method = opProp.Name.ToUpperInvariant();
                if (method is not ("GET" or "POST" or "PUT" or "PATCH" or "DELETE" or "HEAD" or "OPTIONS")) continue;
                int successStatus = method == "POST" ? 201 : method == "DELETE" ? 204 : 200;
                JsonElement? schema = null, example = null;
                if (opProp.Value.TryGetProperty("responses", out var responses) && responses.ValueKind == JsonValueKind.Object)
                {
                    JsonElement answer = default;
                    foreach (var rProp in responses.EnumerateObject())
                    {
                        if (int.TryParse(rProp.Name, out int code) && code is >= 200 and < 300)
                        {
                            successStatus = code;
                            answer = Resolved(rProp.Value);
                            break;
                        }
                    }
                    // Without a code of its own, a success is described by the range or by the rest.
                    if (answer.ValueKind == JsonValueKind.Undefined &&
                        (Has(responses, "2XX", out var other) || Has(responses, "2xx", out other) || Has(responses, "default", out other)))
                        answer = Resolved(other);
                    if (JsonContent(answer) is { } media)
                    {
                        if (Has(media, "schema", out var sch)) schema = sch;
                        else example = ExampleOf(media);
                    }
                    else if (Has(answer, "schema", out var swSch))
                        schema = swSch;
                }
                _routes.Add(new OpenApiRoute(method, template, segments, schema, example, successStatus));
            }
        }

        // Register stateful CRUD collections ONLY when the spec defines BOTH a collection path
        // (with POST /x) AND an item path (/x/{id}), so standalone RPC actions (POST /auth/login)
        // and read-only parameterized routes (GET /users/{id}) are never hijacked as empty CRUD stores.
        var postCollections = _routes.Where(r => r.Method == "POST" && !r.Segments.Any(IsParam))
            .Select(r => r.Template).ToHashSet(StringComparer.OrdinalIgnoreCase);
        lock (_storeSync)
        {
            foreach (var tmpl in templateSet)
            {
                var segs = SplitSegments(tmpl);
                if (segs.Length >= 2 && IsParam(segs[^1]))
                {
                    string parent = "/" + string.Join('/', segs[..^1]);
                    if (postCollections.Contains(parent))
                        _collections.TryAdd(parent, new Dictionary<string, JsonObject>(StringComparer.Ordinal));
                }
            }
        }
    }

    /// <summary>What a response describes as JSON: under its own name first, then as another JSON type
    /// (<c>application/hal+json</c>, one with a charset), then as any type.</summary>
    private static JsonElement? JsonContent(JsonElement answer)
    {
        if (!Has(answer, "content", out var content, JsonValueKind.Object)) return null;
        if (Has(content, "application/json", out var json, JsonValueKind.Object)) return json;
        JsonElement? any = null;
        foreach (var kind in content.EnumerateObject())
        {
            if (kind.Value.ValueKind != JsonValueKind.Object) continue;
            if (kind.Name.Contains("json", StringComparison.OrdinalIgnoreCase)) return kind.Value;
            if (kind.Name is "*/*" or "application/*") any ??= kind.Value;
        }
        return any;
    }

    private JsonElement? ExampleOf(JsonElement media)
    {
        if (Has(media, "example", out var one)) return one;
        if (Has(media, "examples", out var several, JsonValueKind.Object))
            foreach (var named in several.EnumerateObject())
                if (Has(Resolved(named.Value), "value", out one)) return one;
        return null;
    }

    public void LoadHarJson(string harJson)
    {
        using var doc = JsonDocument.Parse(harJson);
        if (!Has(doc.RootElement, "log", out var log) || !Has(log, "entries", out var entries, JsonValueKind.Array))
            throw new FormatException("it is not a HAR file: missing \"log\" or its \"entries\".");

        foreach (var e in entries.EnumerateArray())
        {
            if (!e.TryGetProperty("request", out var req) || !e.TryGetProperty("response", out var resp)) continue;
            string method = req.TryGetProperty("method", out var mEl) ? (mEl.GetString() ?? "GET").ToUpperInvariant() : "GET";
            SplitUrl(req.TryGetProperty("url", out var uEl) ? (uEl.GetString() ?? "/") : "/", out string path, out string pathAndQuery);
            int status = resp.TryGetProperty("status", out var sEl) && sEl.TryGetInt32(out int sc) ? sc : 200;
            if (status < 100) continue;   // blocked or cancelled: there was no answer
            int timeMs = e.TryGetProperty("time", out var tEl) && tEl.TryGetDouble(out double tm) ? Math.Clamp((int)tm, 0, 10_000) : 0;

            string contentType = "application/json";
            byte[] body = Array.Empty<byte>();
            bool isB64 = false;
            if (resp.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
            {
                if (content.TryGetProperty("mimeType", out var mt) && !string.IsNullOrWhiteSpace(mt.GetString()))
                    contentType = mt.GetString()!;
                if (content.TryGetProperty("text", out var txtEl) && txtEl.GetString() is { } txt)
                {
                    isB64 = content.TryGetProperty("encoding", out var encEl) &&
                        string.Equals(encEl.GetString(), "base64", StringComparison.OrdinalIgnoreCase);
                    body = isB64 ? Convert.FromBase64String(txt) : ResponseCharset.FromText(txt, contentType);
                }
            }
            var headers = new List<KeyValuePair<string, string>>();
            string? encoding = null;
            if (resp.TryGetProperty("headers", out var hs) && hs.ValueKind == JsonValueKind.Array)
                foreach (var h in hs.EnumerateArray())
                    // A name that starts with a colon is one of HTTP/2's own fields, which some browsers list too.
                    if (h.TryGetProperty("name", out var hName) && hName.GetString() is { Length: > 0 } name && name[0] != ':' &&
                        h.TryGetProperty("value", out var hValue) && hValue.GetString() is { } value)
                    {
                        if (IsReplayed(name)) headers.Add(new(name, value));
                        else if (name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)) encoding = value;
                    }
            if (isB64) body = WithoutEncoding(body, encoding, headers);
            _harEntries.Add(new CassetteHttpData(method, path, pathAndQuery, status, contentType, body, timeMs, headers));
        }
    }

    /// <summary>Used for the recorded address and for the one asked for: <see cref="Uri"/> writes a path in
    /// one way only (<c>%7E</c> as <c>~</c>, no dot segments), so the same request matches itself.</summary>
    private static void SplitUrl(string rawUrl, out string path, out string pathAndQuery)
    {
        if (rawUrl.StartsWith('/')) rawUrl = "http://localhost" + rawUrl;
        if (Uri.TryCreate(rawUrl, UriKind.Absolute, out var u))
        {
            path = NormalizePath(u.AbsolutePath);
            pathAndQuery = NormalizePathAndQuery(u.PathAndQuery);
            return;
        }
        int qi = rawUrl.IndexOf('?');
        path = NormalizePath(qi >= 0 ? rawUrl[..qi] : rawUrl);
        pathAndQuery = NormalizePathAndQuery(rawUrl);
    }

    /// <summary>A recorded base64 body, decoded: it may still be compressed, and its Content-Encoding is
    /// not sent again. One in an encoding that is not decoded here stays as it is and keeps the header.</summary>
    private static byte[] WithoutEncoding(byte[] body, string? encoding, List<KeyValuePair<string, string>>? headers)
    {
        if (encoding is null) return body;
        if (RecordedBody.Decode(body, encoding) is { } decoded) return decoded;
        if (RecordedBody.IsEncoded(body, encoding)) headers?.Add(new("Content-Encoding", encoding));
        return body;
    }

    /// <summary>The body of a cassette entry as a client is to read it.</summary>
    internal static byte[] CassetteBody(CassetteEntry entry, List<KeyValuePair<string, string>>? headers)
    {
        byte[] body = CassetteArchive.DecodeResponseBodyBytes(entry, includeSecrets: true);
        if (!string.Equals(entry.ResponseBodyEncoding, "base64", StringComparison.OrdinalIgnoreCase)) return body;
        string? encoding = null;
        foreach (var h in entry.ResponseHeaders)
            if (h.Name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)) encoding = h.Value;
        return WithoutEncoding(body, encoding, headers);
    }

    /// <summary>Whether a recorded header is sent again: not the ones that describe the connection, nor
    /// those of an encoded body, since the body is sent decoded.</summary>
    private static bool IsReplayed(string name) =>
        !IsHopByHopHeader(name) &&
        !name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) &&
        !name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) &&
        !name.Equals("Content-MD5", StringComparison.OrdinalIgnoreCase);

    public void LoadCassette(CassetteDocument cassette)
    {
        ArgumentNullException.ThrowIfNull(cassette);
        foreach (var e in cassette.Entries)
        {
            SplitUrl(e.Url ?? "/", out string path, out string pathAndQuery);

            string proto = (e.Protocol ?? "http1").Trim().ToLowerInvariant();
            if (proto == "sse")
            {
                _cassetteSse.Add((path, pathAndQuery, e));
                continue;
            }
            if (proto == "ws")
            {
                _cassetteWs.Add((path, pathAndQuery, e));
                continue;
            }

            string method = (e.Method ?? "GET").ToUpperInvariant();
            string ct = string.IsNullOrWhiteSpace(e.ResponseContentType) ? "application/json" : e.ResponseContentType!;
            int timeMs = Math.Clamp((int)Math.Round(e.ElapsedMs), 0, 10_000);
            var headers = e.ResponseHeaders
                .Where(h => IsReplayed(h.Name))
                .Select(h => new KeyValuePair<string, string>(h.Name, h.Value))
                .ToList();
            byte[] body = CassetteBody(e, headers);
            _cassetteHttp.Add(new CassetteHttpData(method, path, pathAndQuery, e.StatusCode > 0 ? e.StatusCode : 200, ct, body, timeMs, headers));
        }
    }

    public CassetteEntry? MatchSse(string pathAndQuery) => MatchStream(_cassetteSse, null, pathAndQuery);

    public CassetteEntry? MatchSse(string method, string pathAndQuery) => MatchStream(_cassetteSse, method, pathAndQuery);

    public CassetteEntry? MatchWebSocket(string pathAndQuery) => MatchStream(_cassetteWs, null, pathAndQuery);

    private static CassetteEntry? MatchStream(
        List<(string Path, string PathAndQuery, CassetteEntry Entry)> entries,
        string? method,
        string rawPathAndQuery)
    {
        if (entries.Count == 0) return null;
        SplitUrl(rawPathAndQuery, out string normPath, out string normPq);
        bool MethodMatches(CassetteEntry e) =>
            method is null || string.IsNullOrWhiteSpace(e.Method) ||
            e.Method.Equals(method, StringComparison.OrdinalIgnoreCase);

        foreach (var item in entries)
            if (MethodMatches(item.Entry) && item.PathAndQuery.Equals(normPq, StringComparison.OrdinalIgnoreCase))
                return item.Entry;
        foreach (var item in entries)
            if (MethodMatches(item.Entry) && item.Path.Equals(normPath, StringComparison.OrdinalIgnoreCase))
                return item.Entry;
        return null;
    }

    /// <summary>The recorded answer to this request, the cassette's before the HAR's, or null. Asking for it
    /// moves a repeated call on to its next answer.</summary>
    private TwinResponse? Recorded(string method, string pathAndQuery)
    {
        SplitUrl(pathAndQuery, out string path, out pathAndQuery);
        var found = MatchHttp(_cassetteHttp, method, path, pathAndQuery) ?? MatchHttp(_harEntries, method, path, pathAndQuery);
        return found is null ? null
            : new TwinResponse(found.Status, found.ContentType, found.Body, _options.ReplayLatency ? found.TimeMs : 0, found.Headers);
    }

    private CassetteHttpData? MatchHttp(List<CassetteHttpData> entries, string method, string path, string pathAndQuery)
    {
        if (entries.Count == 0) return null;
        var exactPq = entries.Where(c => c.Method == method && c.PathAndQuery.Equals(pathAndQuery, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exactPq.Count > 0)
            return NextSequential(entries, $"pq|{method}|{pathAndQuery}", exactPq);

        var exactPath = entries.Where(c => c.Method == method && c.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exactPath.Count > 0)
            return NextSequential(entries, $"p|{method}|{path}", exactPath);

        return null;
    }

    private CassetteHttpData NextSequential(List<CassetteHttpData> entries, string key, List<CassetteHttpData> matches)
    {
        if (matches.Count == 1) return matches[0];
        // A HAR stays at its last answer, as `mock --har` does with the same file: a job that was
        // recorded as done does not become pending again. A cassette starts over.
        bool har = ReferenceEquals(entries, _harEntries);
        if (har) key = "har|" + key;
        lock (_storeSync)
        {
            int idx = _cassetteCursors.TryGetValue(key, out int cur) ? cur : 0;
            _cassetteCursors[key] = idx + 1 < matches.Count ? idx + 1 : har ? idx : 0;
            return matches[idx];
        }
    }

    public TwinResponse Handle(string method, string pathAndQuery, ReadOnlySpan<byte> requestBody)
    {
        string m = method.ToUpperInvariant();
        int qIdx = pathAndQuery.IndexOf('?');
        string path = NormalizePath(qIdx >= 0 ? pathAndQuery[..qIdx] : pathAndQuery);

        // Deterministic / probabilistic chaos fault injection.
        if (_options.ChaosRate > 0)
        {
            double roll;
            lock (_rng) roll = _rng.NextDouble();
            if (roll < _options.ChaosRate)
            {
                byte[] err = Encoding.UTF8.GetBytes($"{{\"error\":\"injected chaos fault\",\"status\":{_options.ChaosStatus}}}");
                return new TwinResponse(_options.ChaosStatus, "application/json", err);
            }
        }

        var found = TryHandleCore(m, path, pathAndQuery, requestBody);
        if (found is null && m == "HEAD")
            found = TryHandleCore("GET", path, pathAndQuery, requestBody);
        if (found is not null)
            return found;

        return JsonResp(404, $"{{\"error\":\"route not found\",\"method\":{JsonValue.Create(m)!.ToJsonString()},\"path\":{JsonValue.Create(path)!.ToJsonString()}}}");
    }

    private TwinResponse? TryHandleCore(string m, string path, string pathAndQuery, ReadOnlySpan<byte> requestBody)
    {
        // 1. Exact static OpenAPI routes (non-parameterized) take precedence over parameterized
        //    collection lookups (e.g. GET /orders/summary vs /orders/{id}).
        var segs = SplitSegments(path);
        var exactStaticRoute = _routes.FirstOrDefault(r => r.Method == m && !r.Segments.Any(IsParam) &&
            r.Template.Equals(path, StringComparison.OrdinalIgnoreCase));

        // 2. Stateful CRUD collection routes (exact /collection or /collection/{id}).
        // Only move a recorded sequence on when a fallback actually serves the response.
        lock (_storeSync)
        {
            if (_collections.TryGetValue(path, out var items))
            {
                if (m == "GET")
                {
                    if (items.Count == 0 && Recorded(m, pathAndQuery) is { } recordedList)
                        return recordedList;
                    var arr = new JsonArray();
                    foreach (var item in items.Values) arr.Add(item.DeepClone());
                    return JsonResp(200, arr.ToJsonString());
                }
                if (m == "POST")
                {
                    JsonObject obj = ParseOrEmptyObject(requestBody);
                    string? id = obj["id"]?.ToString();
                    if (id is null)
                    {
                        // An item that was posted with an id of its own may have the next one.
                        do id = Interlocked.Increment(ref _nextId).ToString(CultureInfo.InvariantCulture);
                        while (items.ContainsKey(id));
                        obj["id"] = IdNode(id, numeric: IdType(path) is not "string");
                    }
                    items[id] = (JsonObject)obj.DeepClone();
                    return JsonResp(201, obj.ToJsonString());
                }
            }
            if (segs.Length >= 2 && exactStaticRoute is null)
            {
                string parent = "/" + string.Join('/', segs[..^1]);
                string id;
                try { id = Uri.UnescapeDataString(segs[^1]); }
                catch (UriFormatException) { id = segs[^1]; }
                if (_collections.TryGetValue(parent, out var parentItems))
                {
                    if (m == "GET")
                    {
                        if (parentItems.TryGetValue(id, out var found))
                            return JsonResp(200, found.ToJsonString());
                        if (Recorded(m, pathAndQuery) is { } recordedItem)
                            return recordedItem;
                        return JsonResp(404, $"{{\"error\":\"not found\",\"id\":{JsonValue.Create(id)!.ToJsonString()}}}");
                    }
                    if (m is "PUT" or "PATCH")
                    {
                        JsonObject incoming = ParseOrEmptyObject(requestBody);
                        parentItems.TryGetValue(id, out var existing);
                        // The id in the address names the item. It keeps the type it was sent or stored with.
                        if (incoming["id"]?.ToString() != id)
                            incoming["id"] = existing?["id"]?.DeepClone() ?? IdNode(id, numeric: IdType(parent) is "integer" or "number");
                        if (m == "PATCH" && existing is not null)
                        {
                            var merged = (JsonObject)existing.DeepClone();
                            foreach (var kv in incoming) merged[kv.Key] = kv.Value?.DeepClone();
                            parentItems[id] = merged;
                            return JsonResp(200, merged.ToJsonString());
                        }
                        parentItems[id] = (JsonObject)incoming.DeepClone();
                        return JsonResp(200, incoming.ToJsonString());
                    }
                    if (m == "DELETE")
                    {
                        if (parentItems.Remove(id))
                            return new TwinResponse(204, "application/json", Array.Empty<byte>());
                        return JsonResp(404, $"{{\"error\":\"not found\",\"id\":{JsonValue.Create(id)!.ToJsonString()}}}");
                    }
                }
            }
        }

        // 3. Cassette match (method + path[+query]), then HAR match.
        if (Recorded(m, pathAndQuery) is { } recorded)
            return recorded;

        // 4. OpenAPI schema-synthesized response (static routes preferred over parameterized).
        var route = exactStaticRoute ?? _routes.FirstOrDefault(r => r.Method == m && SegmentsMatch(r.Segments, segs));
        if (route is not null)
        {
            if (route.SuccessStatus == 204)
                return new TwinResponse(204, "application/json", Array.Empty<byte>());
            JsonNode? node = route.Example is { } example ? Copy(example)
                : route.ResponseSchema is { } sch
                ? SynthesizeFromSchema(sch)
                : new JsonObject { ["ok"] = true, ["path"] = path };
            return JsonResp(route.SuccessStatus, node?.ToJsonString() ?? "{}");
        }

        return null;
    }

    private static JsonNode IdNode(string id, bool numeric) =>
        numeric && long.TryParse(id, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n) &&
        n.ToString(CultureInfo.InvariantCulture) == id ? JsonValue.Create(n) : JsonValue.Create(id)!;

    /// <summary>The type the specification gives the <c>id</c> of a collection's items, or null when it
    /// gives none. Any route of the collection or of its items may be the one that says it.</summary>
    private string? IdType(string collection)
    {
        foreach (var r in _routes)
        {
            if (r.ResponseSchema is not { } schema || r.Segments.Length == 0) continue;
            var owner = IsParam(r.Segments[^1]) ? r.Segments[..^1] : r.Segments;
            if (("/" + string.Join('/', owner)).Equals(collection, StringComparison.OrdinalIgnoreCase) && IdType(schema, 0) is { } type)
                return type;
        }
        return null;
    }

    private string? IdType(JsonElement schema, int depth)
    {
        schema = Resolved(schema);
        if (depth > 8 || schema.ValueKind != JsonValueKind.Object) return null;
        if (schema.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object && props.TryGetProperty("id", out var id))
            return TypeOf(Resolved(id));
        if (schema.TryGetProperty("items", out var items)) return IdType(items, depth + 1);
        if (schema.TryGetProperty("allOf", out var parts) && parts.ValueKind == JsonValueKind.Array)
            foreach (var part in parts.EnumerateArray())
                if (IdType(part, depth + 1) is { } type) return type;
        return null;
    }

    private JsonElement Resolved(JsonElement schema)
    {
        for (int i = 0; i < 8 && schema.ValueKind == JsonValueKind.Object && schema.TryGetProperty("$ref", out var r) &&
             r.GetString() is { } reference && Referred(reference) is { } target; i++)
            schema = target;
        return schema;
    }

    private JsonElement? Referred(string reference)
    {
        // By its name first: several documents can share one set of schemas.
        if (reference.Split('/') is [_, "components", "schemas", _] or [_, "definitions", _] &&
            _schemas.TryGetValue(reference[(reference.LastIndexOf('/') + 1)..], out var shared)) return shared;
        foreach (var doc in _ownedDocs)
            if (JsonSchemaCheck.Resolve(doc.RootElement, reference) is { } place) return place;
        return null;
    }

    private static string? TypeOf(JsonElement schema)
    {
        if (schema.ValueKind != JsonValueKind.Object || !schema.TryGetProperty("type", out var t)) return null;
        if (t.ValueKind == JsonValueKind.String) return t.GetString();
        // OpenAPI 3.1 supports type arrays like ["string", "null"].
        if (t.ValueKind == JsonValueKind.Array)
            foreach (var item in t.EnumerateArray())
                if (item.ValueKind == JsonValueKind.String && !string.Equals(item.GetString(), "null", StringComparison.OrdinalIgnoreCase))
                    return item.GetString();
        return null;
    }

    /// <summary>An answer that fits the schema.</summary>
    private JsonNode SynthesizeFromSchema(JsonElement schema)
    {
        // Schemas that all refer to each other make millions of values at the usual depth.
        for (int most = 8; ; most -= 2)
        {
            int left = 10_000;
            var node = Synthesize([schema], 0, most, ref left);
            if (left > 0 || most == 2) return node ?? new JsonObject();
        }
    }

    /// <summary>A value that fits all of <paramref name="schemas"/>. Deeper than <paramref name="most"/> an
    /// object has only what it requires and a list has no items, so that a schema that refers to itself
    /// comes to an end. Null where it does not.</summary>
    /// <param name="left">How many more values the answer may have.</param>
    private JsonNode? Synthesize(List<JsonElement> schemas, int depth, int most, ref int left)
    {
        if (--left < 0) return null;
        var parts = new List<JsonElement>();
        int links = 0;
        foreach (var schema in schemas)
        {
            if (Has(schema, "$ref", out _)) links = 1;
            AddParts(schema, parts, 0);
        }
        depth += links;
        if (depth > most + 8) return null;

        string? type = null, format = null;
        JsonElement items = default;
        bool isObject = false;
        for (int i = 0; i < parts.Count; i++)
        {
            var part = parts[i];
            // The example of one part of an object is no example of the whole.
            if (Has(part, "example", out var value) && (i == 0 || value.ValueKind != JsonValueKind.Object)) return Copy(value) ?? new JsonObject();
            // In a choice of several, this is what tells one from the others.
            if (Has(part, "const", out value) && Copy(value) is { } constant) return constant;
            if (Has(part, "enum", out value, JsonValueKind.Array) && value.GetArrayLength() > 0) return Copy(value[0]) ?? JsonValue.Create("value");
            type ??= TypeOf(part);
            if (format is null && Has(part, "format", out value, JsonValueKind.String)) format = value.GetString();
            if (items.ValueKind == JsonValueKind.Undefined && Has(part, "items", out value)) items = value;
            isObject |= Has(part, "properties", out _);
        }

        type ??= items.ValueKind != JsonValueKind.Undefined && !isObject ? "array" : "object";
        return type switch
        {
            "string" => JsonValue.Create(format switch
            {
                "uuid" => "00000000-0000-4000-8000-000000000001",
                "date-time" => "2026-01-01T00:00:00Z",
                "date" => "2026-01-01",
                "email" => "user@example.com",
                "uri" => "https://example.com/resource",
                _ => "sample"
            }),
            "integer" => JsonValue.Create(42)!,
            "number" => JsonValue.Create(12.5)!,
            "boolean" => JsonValue.Create(true)!,
            "array" => items.ValueKind != JsonValueKind.Undefined && depth <= most && Synthesize([items], depth + 1, most, ref left) is { } item
                ? new JsonArray(item)
                : new JsonArray(),
            _ => BuildObject(parts, depth, most, ref left)
        };
    }

    /// <summary>The schema itself, what its allOf puts together with it, and the first choice of its oneOf
    /// and its anyOf, references followed.</summary>
    private void AddParts(JsonElement schema, List<JsonElement> parts, int depth)
    {
        schema = Resolved(schema);
        if (schema.ValueKind != JsonValueKind.Object || depth > 8 || parts.Count >= 100) return;
        parts.Add(schema);
        foreach (string way in (string[])["allOf", "oneOf", "anyOf"])
        {
            if (!Has(schema, way, out var inner, JsonValueKind.Array)) continue;
            foreach (var part in inner.EnumerateArray())
            {
                if (way != "allOf" && TypeOf(Resolved(part)) == "null") continue;   // "X or null", as OpenAPI 3.1 writes it
                AddParts(part, parts, depth + 1);
                if (way != "allOf") break;
            }
        }
    }

    private JsonObject BuildObject(List<JsonElement> parts, int depth, int most, ref int left)
    {
        var obj = new JsonObject();
        var names = new List<string>();
        var required = new HashSet<string>();
        foreach (var part in parts)
        {
            if (Has(part, "example", out var inner, JsonValueKind.Object))
                foreach (var p in inner.EnumerateObject()) obj[p.Name] = Copy(p.Value);
            if (Has(part, "required", out inner, JsonValueKind.Array))
                foreach (var name in inner.EnumerateArray())
                    if (name.ValueKind == JsonValueKind.String) required.Add(name.GetString()!);
            if (Has(part, "properties", out inner, JsonValueKind.Object))
                foreach (var p in inner.EnumerateObject())
                    if (!names.Contains(p.Name)) names.Add(p.Name);
        }
        foreach (string name in names)
        {
            bool given = obj.ContainsKey(name), needed = required.Contains(name);
            if (!given && (left < 0 || depth > most && !needed)) continue;
            // Every part that describes the property has a say in its value.
            var schemas = new List<JsonElement>();
            foreach (var part in parts)
                if (Has(part, "properties", out var properties) && Has(properties, name, out var schema)) schemas.Add(schema);
            if (schemas.Exists(IsWriteOnly)) obj.Remove(name);
            else if (!given && (Synthesize(schemas, depth + 1, most, ref left) ?? (needed ? new JsonObject() : null)) is { } value) obj[name] = value;
        }
        return obj;
    }

    /// <summary>A password, say: it is sent to the server and never comes back.</summary>
    private bool IsWriteOnly(JsonElement schema)
    {
        var parts = new List<JsonElement> { schema };   // the mark can be beside a $ref
        AddParts(schema, parts, 0);
        return parts.Exists(static part => Has(part, "writeOnly", out _, JsonValueKind.True));
    }

    private static bool Has(JsonElement schema, string name, out JsonElement value, JsonValueKind kind = JsonValueKind.Undefined) =>
        SdkSchemaModel.Has(schema, name, out value, kind);

    private static JsonNode? Copy(JsonElement value) => JsonNode.Parse(value.GetRawText());

    private static JsonObject ParseOrEmptyObject(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty) return new JsonObject();
        try
        {
            var node = JsonNode.Parse(body);
            if (node is JsonObject obj) return obj;
        }
        catch { }
        return new JsonObject();
    }

    private static TwinResponse JsonResp(int status, string json) =>
        new(status, "application/json", Encoding.UTF8.GetBytes(json));

    private static string NormalizePath(string p)
    {
        if (string.IsNullOrWhiteSpace(p)) return "/";
        string trimmed = p.Trim();
        if (!trimmed.StartsWith('/')) trimmed = "/" + trimmed;
        return trimmed.Length > 1 ? trimmed.TrimEnd('/') : trimmed;
    }

    private static string NormalizePathAndQuery(string pq)
    {
        if (string.IsNullOrWhiteSpace(pq)) return "/";
        int q = pq.IndexOf('?');
        if (q < 0) return NormalizePath(pq);
        return NormalizePath(pq[..q]) + pq[q..];
    }

    public static bool IsHopByHopHeader(string name) =>
        name.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("TE", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Trailer", StringComparison.OrdinalIgnoreCase);

    private static string[] SplitSegments(string path) =>
        path.Split('/', StringSplitOptions.RemoveEmptyEntries);

    private static bool IsParam(string seg) => seg.Length >= 2 && seg[0] == '{' && seg[^1] == '}';

    private static bool SegmentsMatch(string[] template, string[] actual)
    {
        if (template.Length != actual.Length) return false;
        for (int i = 0; i < template.Length; i++)
            if (!IsParam(template[i]) && !template[i].Equals(actual[i], StringComparison.OrdinalIgnoreCase))
                return false;
        return true;
    }

    public void Dispose()
    {
        foreach (var d in _ownedDocs) d.Dispose();
        _ownedDocs.Clear();
    }
}

/// <summary>Cross-platform loopback <see cref="TcpListener"/> server hosting a
/// <see cref="DigitalTwinEngine"/> with deterministic HTTP/1.1, flushed timed SSE streaming, and
/// RFC 6455 WebSocket cassette playback on Windows, Linux, and macOS.</summary>
public sealed class DigitalTwinServer : IAsyncDisposable
{
    private const int MaxHeaderBytes = 64 * 1024;
    private const int MaxBodyBytes = 16 * 1024 * 1024;
    private const int MaxStreamFrameDelayMs = 10_000;
    private const string WebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private readonly DigitalTwinEngine _engine;
    private readonly TrafficShadowEngine? _shadowDiff;
    private TcpListener? _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<int, Task> _active = new();
    private int _connSeq;
    private Task? _loop;

    public int Port { get; private set; }
    public string BaseUrl => $"http://127.0.0.1:{Port}";
    public TimeSpan RequestReadTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public DigitalTwinServer(DigitalTwinEngine engine, int port = 0, TrafficShadowEngine? shadowDiff = null)
    {
        _engine = engine;
        _shadowDiff = shadowDiff;
        Port = port;
    }

    public void Start()
    {
        _listener = new TcpListener(IPAddress.Loopback, Port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            // A connection reset while it waited to be accepted is that connection's problem.
            catch (System.Net.Sockets.SocketException ex) when (!ct.IsCancellationRequested &&
                ex.SocketErrorCode is System.Net.Sockets.SocketError.ConnectionReset or System.Net.Sockets.SocketError.ConnectionAborted) { continue; }
            catch { break; }

            int id = Interlocked.Increment(ref _connSeq);
            Task t = HandleClientAsync(client, ct);
            _active[id] = t;
            _ = t.ContinueWith(_ => _active.TryRemove(id, out Task? _), TaskScheduler.Default);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            client.NoDelay = true;
            using NetworkStream stream = client.GetStream();
            bool headersWritten = false;
            try
            {
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(RequestReadTimeout);
                var parsed = await ReadHttpRequestAsync(stream, readCts.Token).ConfigureAwait(false);
                if (parsed is null) return;
                if (parsed.ErrorStatus > 0)
                {
                    headersWritten = true;
                    await WriteSimpleResponseAsync(stream, parsed.ErrorStatus, "application/json",
                        Encoding.UTF8.GetBytes($"{{\"error\":\"{parsed.ErrorMessage}\"}}"), null, false, ct).ConfigureAwait(false);
                    await UnreadRequest.EndAsync(stream, ct).ConfigureAwait(false);
                    return;
                }

                // A page of another site can send a form POST to a loopback port without asking, and a
                // name of its own can lead here. Neither may change what the twin holds, and with
                // --diff each request goes on to the real site with the user's client certificate.
                var (refusedStatus, refused) = Refuse(parsed);
                if (refused is not null)
                {
                    headersWritten = true;
                    await WriteSimpleResponseAsync(stream, refusedStatus, "application/json",
                        Encoding.UTF8.GetBytes($"{{\"error\":{JsonValue.Create(refused)!.ToJsonString()}}}"), null, false, ct).ConfigureAwait(false);
                    return;
                }

                // 1. RFC 6455 WebSocket cassette playback (RFC 6455 §4.1 requires GET)
                if (parsed.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
                    IsWebSocketUpgrade(parsed.Headers, out string? wsKey) &&
                    _engine.MatchWebSocket(parsed.RawUrl) is { } wsEntry)
                {
                    headersWritten = true;
                    await ServeWebSocketCassetteAsync(stream, wsKey!, wsEntry, ct).ConfigureAwait(false);
                    return;
                }

                // 2. Flushed SSE cassette playback (supports GET, POST, etc.)
                if (_engine.MatchSse(parsed.Method, parsed.RawUrl) is { } sseEntry)
                {
                    headersWritten = true;
                    await ServeSseCassetteAsync(stream, sseEntry, ct).ConfigureAwait(false);
                    return;
                }

                // 3. Standard HTTP digital twin response
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var resp = _engine.Handle(parsed.Method, parsed.RawUrl, parsed.Body);
                if (resp.DelayMs > 0)
                    await Task.Delay(resp.DelayMs, ct).ConfigureAwait(false);
                sw.Stop();

                bool isHead = parsed.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
                headersWritten = true;
                await WriteSimpleResponseAsync(stream, resp.StatusCode, resp.ContentType, resp.Body, resp.Headers, isHead, ct)
                    .ConfigureAwait(false);

                if (_shadowDiff is not null && _shadowDiff.ShouldShadow(parsed.Headers, parsed.Body.Length))
                {
                    if (resp.Body.Length > _shadowDiff.MaxBodyBytes)
                    {
                        _shadowDiff.RecordSkippedOversized();
                    }
                    else
                    {
                        var twinHeaders = new List<KeyValuePair<string, string>> { new("Content-Type", resp.ContentType) };
                        if (resp.Headers is not null) twinHeaders.AddRange(resp.Headers);
                        var twinSnap = new ResponseSnapshot(resp.StatusCode, twinHeaders, resp.Body, resp.ContentType);
                        string? reqCt = parsed.Headers
                            .FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
                        _shadowDiff.TryEnqueue(new ShadowJob(
                            parsed.Method, parsed.RawUrl, parsed.Headers, reqCt, parsed.Body, twinSnap, sw.Elapsed.TotalMilliseconds));
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch
            {
                if (!headersWritten)
                {
                    try
                    {
                        await WriteSimpleResponseAsync(stream, 500, "application/json",
                            Encoding.UTF8.GetBytes("{\"error\":\"internal twin error\"}"), null, false, CancellationToken.None)
                            .ConfigureAwait(false);
                    }
                    catch { }
                }
            }
            finally
            {
                try { client.Client.Shutdown(SocketShutdown.Send); } catch { }
            }
        }
    }

    /// <summary>Why a request is not answered, as `certapi serve` decides it: 421 for a Host that is not
    /// this machine, 403 for a request a browser sent on behalf of another site.</summary>
    private (int Status, string? Reason) Refuse(ParsedTwinRequest request)
    {
        foreach (var h in request.Headers)
        {
            if (!h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) || h.Value.Length == 0) continue;
            string host = h.Value;
            int end = host.StartsWith('[') ? host.IndexOf(']') + 1 : host.LastIndexOf(':');
            if (end > 0) host = host[..end];
            if (!BrowserRewriter.IsLocalHostName(host)) return (421, $"Host '{host}' is not a name of this machine");
        }
        var browser = new BrowserOptions(false, null, false, false, false, new Uri(BaseUrl));
        return (403, BrowserRewriter.RefuseCrossSite(request.Method, request.Headers, browser));
    }

    private async Task ServeSseCassetteAsync(NetworkStream stream, CassetteEntry entry, CancellationToken ct)
    {
        var head = new StringBuilder();
        int status = entry.StatusCode > 0 ? entry.StatusCode : 200;
        head.Append("HTTP/1.1 ").Append(status).Append(' ')
            .Append(string.IsNullOrWhiteSpace(entry.StatusText) ? ReasonPhrase(status) : ApiResponse.Printable(entry.StatusText)).Append("\r\n");
        head.Append("Content-Type: text/event-stream; charset=utf-8\r\n");
        head.Append("Cache-Control: no-cache\r\n");
        if (entry.ResponseHeaders is { Count: > 0 })
        {
            foreach (var h in entry.ResponseHeaders)
            {
                if (DigitalTwinEngine.IsHopByHopHeader(h.Name) ||
                    h.Name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) ||
                    h.Name.Equals("Cache-Control", StringComparison.OrdinalIgnoreCase) ||
                    h.Name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) ||
                    h.Name.Equals("Content-MD5", StringComparison.OrdinalIgnoreCase))
                    continue;
                head.Append(SanitizeHeaderValue(h.Name)).Append(": ").Append(SanitizeHeaderValue(h.Value)).Append("\r\n");
            }
        }
        head.Append("Connection: close\r\n");
        head.Append("\r\n");
        await stream.WriteAsync(Encoding.UTF8.GetBytes(head.ToString()), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        long lastOffset = 0;
        if (entry.Frames is { Count: > 0 })
        {
            foreach (var f in entry.Frames)
            {
                if (!string.IsNullOrEmpty(f.Direction) &&
                    !string.Equals(f.Direction, "recv", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (_engine.ReplayLatency && f.OffsetMs > lastOffset)
                {
                    int delta = (int)Math.Clamp(f.OffsetMs - lastOffset, 0, MaxStreamFrameDelayMs);
                    if (delta > 0) await Task.Delay(delta, ct).ConfigureAwait(false);
                    lastOffset = f.OffsetMs;
                }

                var ev = new StringBuilder();
                if (!string.IsNullOrEmpty(f.Id))
                    ev.Append("id: ").Append(SanitizeHeaderValue(f.Id)).Append('\n');
                if (!string.IsNullOrEmpty(f.Event))
                    ev.Append("event: ").Append(SanitizeHeaderValue(f.Event)).Append('\n');
                string payload = (f.Payload ?? "").Replace("\r\n", "\n").Replace('\r', '\n');
                foreach (string line in payload.Split('\n'))
                    ev.Append("data: ").Append(line).Append('\n');
                ev.Append('\n');

                await stream.WriteAsync(Encoding.UTF8.GetBytes(ev.ToString()), ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        else if (!string.IsNullOrEmpty(entry.ResponseBody))
        {
            byte[] raw;
            try { raw = DigitalTwinEngine.CassetteBody(entry, null); }
            catch (FormatException) { raw = Array.Empty<byte>(); }
            if (raw.Length > 0)
            {
                await stream.WriteAsync(raw, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }
        }
    }

    private async Task ServeWebSocketCassetteAsync(NetworkStream stream, string secKey, CassetteEntry entry, CancellationToken ct)
    {
        byte[] acceptHash = SHA1.HashData(Encoding.ASCII.GetBytes(secKey.Trim() + WebSocketGuid));
        string accept = Convert.ToBase64String(acceptHash);
        string upgrade =
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Accept: {accept}\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(upgrade), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        // Drain any inbound masked client frames concurrently while replaying server -> client frames.
        using var wsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var drainTask = Task.Run(() => DrainClientWsFramesAsync(stream, wsCts.Token), CancellationToken.None);

        try
        {
            long lastOffset = 0;
            if (entry.Frames is { Count: > 0 })
            {
                foreach (var f in entry.Frames)
                {
                    if (!string.Equals(f.Direction, "recv", StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (_engine.ReplayLatency && f.OffsetMs > lastOffset)
                    {
                        int delta = (int)Math.Clamp(f.OffsetMs - lastOffset, 0, MaxStreamFrameDelayMs);
                        if (delta > 0) await Task.Delay(delta, ct).ConfigureAwait(false);
                        lastOffset = f.OffsetMs;
                    }

                    bool isBin = string.Equals(f.Opcode, "binary", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(f.Encoding, "base64", StringComparison.OrdinalIgnoreCase);
                    if (string.Equals(f.Opcode, "close", StringComparison.OrdinalIgnoreCase))
                        break;

                    byte[] payload;
                    if (isBin)
                    {
                        try { payload = Convert.FromBase64String(f.Payload ?? ""); }
                        catch (FormatException) { continue; }
                    }
                    else
                    {
                        payload = Encoding.UTF8.GetBytes(f.Payload ?? "");
                    }
                    await WriteServerWsFrameAsync(stream, isBin ? (byte)0x82 : (byte)0x81, payload, ct).ConfigureAwait(false);
                }
            }

            // Send clean RFC 6455 close frame (1000 Normal Closure), half-close write side, and let
            // the client finish sending any in-flight frames + close acknowledgement so Windows TCP
            // never turns unread inbound bytes into a connection-resetting RST.
            byte[] closePayload = [0x03, 0xE8];
            await WriteServerWsFrameAsync(stream, 0x88, closePayload, ct).ConfigureAwait(false);
            try { stream.Socket.Shutdown(SocketShutdown.Send); } catch { }
            try { await drainTask.WaitAsync(TimeSpan.FromMilliseconds(500), ct).ConfigureAwait(false); } catch { }
        }
        finally
        {
            try { wsCts.Cancel(); } catch { }
            try { await drainTask.WaitAsync(TimeSpan.FromMilliseconds(200)).ConfigureAwait(false); } catch { }
        }
    }

    private static async Task DrainClientWsFramesAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] hdr = new byte[2];
        byte[] lenBuf = new byte[8];
        byte[] maskKey = new byte[4];
        byte[] scratch = new byte[4096];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!await ReadExactAsync(stream, hdr, 2, ct).ConfigureAwait(false)) break;
                int opcode = hdr[0] & 0x0F;
                bool masked = (hdr[1] & 0x80) != 0;
                ulong payloadLen = (ulong)(hdr[1] & 0x7F);
                if (payloadLen == 126)
                {
                    if (!await ReadExactAsync(stream, lenBuf, 2, ct).ConfigureAwait(false)) break;
                    payloadLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                }
                else if (payloadLen == 127)
                {
                    if (!await ReadExactAsync(stream, lenBuf, 8, ct).ConfigureAwait(false)) break;
                    payloadLen = BinaryPrimitives.ReadUInt64BigEndian(lenBuf);
                }
                if (payloadLen > MaxBodyBytes) break;
                if (masked && !await ReadExactAsync(stream, maskKey, 4, ct).ConfigureAwait(false)) break;

                ulong remaining = payloadLen;
                while (remaining > 0)
                {
                    int toRead = (int)Math.Min((ulong)scratch.Length, remaining);
                    if (!await ReadExactAsync(stream, scratch, toRead, ct).ConfigureAwait(false)) return;
                    remaining -= (ulong)toRead;
                }
                if (opcode == 0x8) break; // Close frame
            }
        }
        catch { }
    }

    private static async Task WriteServerWsFrameAsync(NetworkStream stream, byte firstByte, byte[] payload, CancellationToken ct)
    {
        int len = payload.Length;
        byte[] header;
        if (len <= 125)
        {
            header = [firstByte, (byte)len];
        }
        else if (len <= ushort.MaxValue)
        {
            header = new byte[4];
            header[0] = firstByte;
            header[1] = 126;
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2, 2), (ushort)len);
        }
        else
        {
            header = new byte[10];
            header[0] = firstByte;
            header[1] = 127;
            BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(2, 8), (ulong)len);
        }
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        if (len > 0)
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private sealed class ParsedTwinRequest
    {
        public string Method { get; init; } = "GET";
        public string RawUrl { get; init; } = "/";
        public List<KeyValuePair<string, string>> Headers { get; init; } = new();
        public byte[] Body { get; init; } = Array.Empty<byte>();
        public int ErrorStatus { get; init; }
        public string? ErrorMessage { get; init; }
    }

    private static async Task<ParsedTwinRequest?> ReadHttpRequestAsync(NetworkStream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int headerEnd = -1;

        while (headerEnd < 0)
        {
            int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n <= 0) return ms.Length == 0 ? null : new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "incomplete request" };
            ms.Write(buf, 0, n);
            if (ms.Length > MaxHeaderBytes)
                return new ParsedTwinRequest { ErrorStatus = 431, ErrorMessage = "request headers too large" };

            byte[] arr = ms.GetBuffer();
            int len = (int)ms.Length;
            for (int i = 0; i <= len - 4; i++)
            {
                if (arr[i] == '\r' && arr[i + 1] == '\n' && arr[i + 2] == '\r' && arr[i + 3] == '\n')
                {
                    headerEnd = i;
                    break;
                }
            }
        }

        byte[] all = ms.GetBuffer();
        int totalLen = (int)ms.Length;
        string headerBlock = Encoding.ASCII.GetString(all, 0, headerEnd);
        string[] lines = headerBlock.Split("\r\n");
        if (lines.Length == 0)
            return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "empty request line" };

        // Reject bare CR or LF inside header lines
        foreach (var line in lines)
            if (line.IndexOfAny(new[] { '\r', '\n' }) >= 0)
                return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "malformed header line" };

        string[] reqParts = lines[0].Split(' ');
        if (reqParts.Length < 3 || string.IsNullOrWhiteSpace(reqParts[0]) || string.IsNullOrWhiteSpace(reqParts[1]))
            return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "malformed request line" };

        string method = reqParts[0].Trim().ToUpperInvariant();
        string rawUrl = reqParts[1].Trim();
        var headers = new List<KeyValuePair<string, string>>();
        long contentLength = 0;
        bool hasContentLength = false;
        bool isChunked = false;
        bool expectContinue = false;

        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0)
                return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "malformed header" };
            string name = lines[i][..colon].Trim();
            string val = lines[i][(colon + 1)..].Trim();
            headers.Add(new KeyValuePair<string, string>(name, val));
            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                if (!long.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out contentLength) || contentLength < 0)
                    return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "invalid Content-Length" };
                hasContentLength = true;
            }
            else if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     val.Contains("chunked", StringComparison.OrdinalIgnoreCase))
            {
                isChunked = true;
            }
            else if (name.Equals("Expect", StringComparison.OrdinalIgnoreCase) &&
                     val.Equals("100-continue", StringComparison.OrdinalIgnoreCase))
            {
                expectContinue = true;
            }
        }

        int bodyStart = headerEnd + 4;
        int bufferedBodyLen = totalLen - bodyStart;

        if (expectContinue && bufferedBodyLen == 0 && (isChunked || (hasContentLength && contentLength > 0 && contentLength <= MaxBodyBytes)))
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n"), ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }

        if (isChunked)
        {
            using var bodyOut = new MemoryStream();
            var reader = new BufferedSocketReader(stream, all, bodyStart, bufferedBodyLen);
            while (true)
            {
                string? sizeLine = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (sizeLine is null)
                    return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "truncated chunked body" };
                int semi = sizeLine.IndexOf(';');
                string hex = (semi >= 0 ? sizeLine[..semi] : sizeLine).Trim();
                if (!long.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long chunkSize) || chunkSize < 0)
                    return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "invalid chunk size" };
                if (chunkSize == 0)
                {
                    // Consume optional trailer headers up to MaxHeaderBytes until the terminating empty line.
                    int trailerBytes = 0;
                    while (true)
                    {
                        string? trailer = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                        if (trailer is null)
                            return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "truncated chunked trailers" };
                        if (trailer.Length == 0) break;
                        trailerBytes += trailer.Length + 2;
                        if (trailerBytes > MaxHeaderBytes)
                            return new ParsedTwinRequest { ErrorStatus = 431, ErrorMessage = "chunked trailers too large" };
                    }
                    break;
                }
                if (chunkSize > MaxBodyBytes || bodyOut.Length > MaxBodyBytes - chunkSize)
                    return new ParsedTwinRequest { ErrorStatus = 413, ErrorMessage = "request body too large" };
                byte[] chunk = new byte[chunkSize];
                if (!await reader.ReadExactAsync(chunk, (int)chunkSize, ct).ConfigureAwait(false))
                    return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "truncated chunk data" };
                bodyOut.Write(chunk, 0, chunk.Length);
                string? crlf = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (crlf is null || crlf.Length != 0)
                    return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "malformed chunk terminator" };
            }
            return new ParsedTwinRequest { Method = method, RawUrl = rawUrl, Headers = headers, Body = bodyOut.ToArray() };
        }

        if (hasContentLength && contentLength > MaxBodyBytes)
            return new ParsedTwinRequest { ErrorStatus = 413, ErrorMessage = "request body too large" };

        byte[] body = contentLength > 0 ? new byte[contentLength] : Array.Empty<byte>();
        if (contentLength > 0)
        {
            int copy = (int)Math.Min(bufferedBodyLen, contentLength);
            if (copy > 0) Buffer.BlockCopy(all, bodyStart, body, 0, copy);
            int offset = copy;
            while (offset < body.Length)
            {
                int n = await stream.ReadAsync(body.AsMemory(offset, body.Length - offset), ct).ConfigureAwait(false);
                if (n <= 0)
                    return new ParsedTwinRequest { ErrorStatus = 400, ErrorMessage = "truncated request body" };
                offset += n;
            }
        }

        return new ParsedTwinRequest { Method = method, RawUrl = rawUrl, Headers = headers, Body = body };
    }

    private static bool IsWebSocketUpgrade(List<KeyValuePair<string, string>> headers, out string? secKey)
    {
        secKey = null;
        bool hasUpgradeWs = false;
        foreach (var h in headers)
        {
            if (h.Key.Equals("Upgrade", StringComparison.OrdinalIgnoreCase) &&
                h.Value.Equals("websocket", StringComparison.OrdinalIgnoreCase))
                hasUpgradeWs = true;
            else if (h.Key.Equals("Sec-WebSocket-Key", StringComparison.OrdinalIgnoreCase))
                secKey = h.Value;
        }
        return hasUpgradeWs && !string.IsNullOrWhiteSpace(secKey);
    }

    private static async Task WriteSimpleResponseAsync(
        NetworkStream stream,
        int statusCode,
        string contentType,
        byte[] body,
        IReadOnlyList<KeyValuePair<string, string>>? extraHeaders,
        bool isHead,
        CancellationToken ct)
    {
        bool noBodyByStatus = statusCode is (>= 100 and < 200) or 204 or 304;
        bool suppressBody = isHead || noBodyByStatus;
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 ").Append(statusCode).Append(' ').Append(ReasonPhrase(statusCode)).Append("\r\n");
        sb.Append("Content-Type: ").Append(SanitizeHeaderValue(contentType)).Append("\r\n");
        // RFC 9110 §8.6: MUST NOT emit Content-Length on 1xx/204, and avoid emitting non-zero
        // Content-Length on 304 when body bytes are suppressed; HEAD preserves representation length.
        if (!noBodyByStatus)
            sb.Append("Content-Length: ").Append(body.Length).Append("\r\n");
        if (extraHeaders is not null)
        {
            foreach (var h in extraHeaders)
            {
                if (DigitalTwinEngine.IsHopByHopHeader(h.Key) ||
                    h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) ||
                    h.Key.Equals("Content-MD5", StringComparison.OrdinalIgnoreCase))
                    continue;
                sb.Append(SanitizeHeaderValue(h.Key)).Append(": ").Append(SanitizeHeaderValue(h.Value)).Append("\r\n");
            }
        }
        sb.Append("Connection: close\r\n\r\n");
        await stream.WriteAsync(Encoding.UTF8.GetBytes(sb.ToString()), ct).ConfigureAwait(false);
        if (!suppressBody && body.Length > 0)
            await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static string SanitizeHeaderValue(string? value) =>
        (value ?? "").Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);

    private static string ReasonPhrase(int code) => code switch
    {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status"
    };

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, int count, CancellationToken ct)
    {
        int read = 0;
        while (read < count)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, count - read), ct).ConfigureAwait(false);
            if (n <= 0) return false;
            read += n;
        }
        return true;
    }

    private sealed class BufferedSocketReader
    {
        private readonly Stream _stream;
        private readonly byte[] _buf = new byte[4096];
        private int _pos;
        private int _len;

        public BufferedSocketReader(Stream stream, byte[] initial, int offset, int count)
        {
            _stream = stream;
            if (count > 0)
            {
                if (count > _buf.Length)
                {
                    _buf = new byte[count];
                }
                Buffer.BlockCopy(initial, offset, _buf, 0, count);
                _len = count;
            }
        }

        public async Task<string?> ReadLineAsync(CancellationToken ct)
        {
            var sb = new StringBuilder();
            while (true)
            {
                if (_pos >= _len)
                {
                    _pos = 0;
                    _len = await _stream.ReadAsync(_buf, ct).ConfigureAwait(false);
                    // Premature EOF without a newline terminator is always an incomplete line.
                    if (_len <= 0) return null;
                }
                byte b = _buf[_pos++];
                if (b == '\n')
                {
                    if (sb.Length > 0 && sb[^1] == '\r') sb.Length--;
                    return sb.ToString();
                }
                sb.Append((char)b);
                if (sb.Length > 4096) return null;
            }
        }

        public async Task<bool> ReadExactAsync(byte[] target, int count, CancellationToken ct)
        {
            int filled = 0;
            while (filled < count)
            {
                if (_pos < _len)
                {
                    int take = Math.Min(_len - _pos, count - filled);
                    Buffer.BlockCopy(_buf, _pos, target, filled, take);
                    _pos += take;
                    filled += take;
                }
                else
                {
                    int n = await _stream.ReadAsync(target.AsMemory(filled, count - filled), ct).ConfigureAwait(false);
                    if (n <= 0) return false;
                    filled += n;
                }
            }
            return true;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { _cts.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        if (_loop is not null)
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        var running = _active.Values.ToArray();
        if (running.Length > 0)
            try { await Task.WhenAll(running).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _cts.Dispose();
    }
}
