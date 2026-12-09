using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ApiTester.Core;

public sealed record TwinResponse(int StatusCode, string ContentType, byte[] Body, int DelayMs = 0);

public sealed record TwinOptions(
    double ChaosRate = 0.0,
    int ChaosStatus = 503,
    bool ReplayLatency = false,
    int? Seed = null);

/// <summary>Stateful offline digital twin synthesized from an OpenAPI 3.x JSON specification
/// and/or a HAR 1.2 recording: supports inferred CRUD collections (<c>POST</c>/<c>GET</c>/<c>PUT</c>/<c>PATCH</c>/<c>DELETE</c>),
/// schema-aware JSON generation, HAR response/latency replay, and deterministic chaos fault injection.</summary>
public sealed class DigitalTwinEngine : IDisposable
{
    private sealed record HarEntryData(string Method, string Path, int Status, string ContentType, byte[] Body, int TimeMs);
    private sealed record OpenApiRoute(string Method, string Template, string[] Segments, JsonElement? ResponseSchema, int SuccessStatus);

    private readonly object _storeSync = new();
    private readonly Dictionary<string, Dictionary<string, JsonObject>> _collections = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<OpenApiRoute> _routes = new();
    private readonly List<HarEntryData> _harEntries = new();
    private readonly Dictionary<string, JsonElement> _schemas = new(StringComparer.Ordinal);
    private readonly List<JsonDocument> _ownedDocs = new();
    private readonly TwinOptions _options;
    private readonly Random _rng;
    private long _nextId = 1;

    public int RouteCount => _routes.Count;
    public int HarEntryCount => _harEntries.Count;
    public int CollectionCount { get { lock (_storeSync) return _collections.Count; } }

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

        if (!root.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object)
            return;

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
                if (method is not ("GET" or "POST" or "PUT" or "PATCH" or "DELETE")) continue;
                int successStatus = method == "POST" ? 201 : method == "DELETE" ? 204 : 200;
                JsonElement? schema = null;
                if (opProp.Value.TryGetProperty("responses", out var responses) && responses.ValueKind == JsonValueKind.Object)
                {
                    foreach (var rProp in responses.EnumerateObject())
                    {
                        if (int.TryParse(rProp.Name, out int code) && code is >= 200 and < 300)
                        {
                            successStatus = code;
                            if (rProp.Value.TryGetProperty("content", out var content) &&
                                content.TryGetProperty("application/json", out var appJson) &&
                                appJson.TryGetProperty("schema", out var sch))
                                schema = sch;
                            else if (rProp.Value.TryGetProperty("schema", out var swSch))
                                schema = swSch;
                            break;
                        }
                    }
                }
                _routes.Add(new OpenApiRoute(method, template, segments, schema, successStatus));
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

    public void LoadHarJson(string harJson)
    {
        using var doc = JsonDocument.Parse(harJson);
        if (!doc.RootElement.TryGetProperty("log", out var log) ||
            !log.TryGetProperty("entries", out var entries) ||
            entries.ValueKind != JsonValueKind.Array)
            return;

        foreach (var e in entries.EnumerateArray())
        {
            if (!e.TryGetProperty("request", out var req) || !e.TryGetProperty("response", out var resp)) continue;
            string method = req.TryGetProperty("method", out var mEl) ? (mEl.GetString() ?? "GET").ToUpperInvariant() : "GET";
            string rawUrl = req.TryGetProperty("url", out var uEl) ? (uEl.GetString() ?? "/") : "/";
            string path = Uri.TryCreate(rawUrl, UriKind.Absolute, out var u) ? NormalizePath(u.AbsolutePath) : NormalizePath(rawUrl);
            int status = resp.TryGetProperty("status", out var sEl) && sEl.TryGetInt32(out int sc) ? sc : 200;
            int timeMs = e.TryGetProperty("time", out var tEl) && tEl.TryGetDouble(out double tm) ? Math.Clamp((int)tm, 0, 10_000) : 0;

            string contentType = "application/json";
            byte[] body = Array.Empty<byte>();
            if (resp.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Object)
            {
                if (content.TryGetProperty("mimeType", out var mt) && !string.IsNullOrWhiteSpace(mt.GetString()))
                    contentType = mt.GetString()!;
                if (content.TryGetProperty("text", out var txtEl) && txtEl.GetString() is { } txt)
                {
                    bool isB64 = content.TryGetProperty("encoding", out var encEl) &&
                        string.Equals(encEl.GetString(), "base64", StringComparison.OrdinalIgnoreCase);
                    body = isB64 ? Convert.FromBase64String(txt) : Encoding.UTF8.GetBytes(txt);
                }
            }
            _harEntries.Add(new HarEntryData(method, path, status, contentType, body, timeMs));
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

        // 1. Exact static OpenAPI routes (non-parameterized) & exact HAR matches take precedence
        //    over parameterized collection lookups (e.g. GET /orders/summary vs /orders/{id}).
        var segs = SplitSegments(path);
        var exactStaticRoute = _routes.FirstOrDefault(r => r.Method == m && !r.Segments.Any(IsParam) &&
            r.Template.Equals(path, StringComparison.OrdinalIgnoreCase));
        var harExact = _harEntries.FirstOrDefault(h => h.Method == m && h.Path.Equals(path, StringComparison.OrdinalIgnoreCase));

        // 2. Stateful CRUD collection routes (exact /collection or /collection/{id}).
        lock (_storeSync)
        {
            if (_collections.TryGetValue(path, out var items))
            {
                if (m == "GET")
                {
                    if (items.Count == 0 && harExact is not null)
                        return new TwinResponse(harExact.Status, harExact.ContentType, harExact.Body, _options.ReplayLatency ? harExact.TimeMs : 0);
                    var arr = new JsonArray();
                    foreach (var item in items.Values) arr.Add(item.DeepClone());
                    return JsonResp(200, arr.ToJsonString());
                }
                if (m == "POST")
                {
                    JsonObject obj = ParseOrEmptyObject(requestBody);
                    string id = obj["id"]?.ToString() ?? Interlocked.Increment(ref _nextId).ToString(CultureInfo.InvariantCulture);
                    obj["id"] = id;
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
                        if (harExact is not null)
                            return new TwinResponse(harExact.Status, harExact.ContentType, harExact.Body, _options.ReplayLatency ? harExact.TimeMs : 0);
                        return JsonResp(404, $"{{\"error\":\"not found\",\"id\":{JsonValue.Create(id)!.ToJsonString()}}}");
                    }
                    if (m is "PUT" or "PATCH")
                    {
                        JsonObject incoming = ParseOrEmptyObject(requestBody);
                        if (m == "PATCH" && parentItems.TryGetValue(id, out var existing))
                        {
                            var merged = (JsonObject)existing.DeepClone();
                            foreach (var kv in incoming) merged[kv.Key] = kv.Value?.DeepClone();
                            merged["id"] = id;
                            parentItems[id] = merged;
                            return JsonResp(200, merged.ToJsonString());
                        }
                        incoming["id"] = id;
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

        // 3. HAR exact match (method + path).
        if (harExact is not null)
            return new TwinResponse(harExact.Status, harExact.ContentType, harExact.Body, _options.ReplayLatency ? harExact.TimeMs : 0);

        // 4. OpenAPI schema-synthesized response (static routes preferred over parameterized).
        var route = exactStaticRoute ?? _routes.FirstOrDefault(r => r.Method == m && SegmentsMatch(r.Segments, segs));
        if (route is not null)
        {
            if (route.SuccessStatus == 204)
                return new TwinResponse(204, "application/json", Array.Empty<byte>());
            JsonNode? node = route.ResponseSchema is { } sch
                ? SynthesizeFromSchema(sch, depth: 0)
                : new JsonObject { ["ok"] = true, ["path"] = path };
            return JsonResp(route.SuccessStatus, node?.ToJsonString() ?? "{}");
        }

        return JsonResp(404, $"{{\"error\":\"route not found\",\"method\":{JsonValue.Create(m)!.ToJsonString()},\"path\":{JsonValue.Create(path)!.ToJsonString()}}}");
    }

    private JsonNode SynthesizeFromSchema(JsonElement schema, int depth)
    {
        if (depth > 8) return new JsonObject();
        if (schema.TryGetProperty("$ref", out var refEl) && refEl.GetString() is { } refStr)
        {
            string name = refStr.Split('/')[^1];
            if (_schemas.TryGetValue(name, out var resolved))
                return SynthesizeFromSchema(resolved, depth + 1);
            return new JsonObject();
        }
        if (schema.TryGetProperty("example", out var ex))
            return JsonNode.Parse(ex.GetRawText()) ?? new JsonObject();
        if (schema.TryGetProperty("enum", out var en) && en.ValueKind == JsonValueKind.Array && en.GetArrayLength() > 0)
            return JsonNode.Parse(en[0].GetRawText()) ?? JsonValue.Create("value")!;

        // OpenAPI 3.1 supports type arrays like ["string", "null"].
        string type = "object";
        if (schema.TryGetProperty("type", out var tEl))
        {
            if (tEl.ValueKind == JsonValueKind.String)
                type = tEl.GetString() ?? "object";
            else if (tEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in tEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && !string.Equals(item.GetString(), "null", StringComparison.OrdinalIgnoreCase))
                    {
                        type = item.GetString()!;
                        break;
                    }
                }
            }
        }
        string format = schema.TryGetProperty("format", out var fEl) && fEl.ValueKind == JsonValueKind.String ? (fEl.GetString() ?? "") : "";
        return type switch
        {
            "string" => format switch
            {
                "uuid" => JsonValue.Create("00000000-0000-4000-8000-000000000001")!,
                "date-time" => JsonValue.Create("2026-01-01T00:00:00Z")!,
                "date" => JsonValue.Create("2026-01-01")!,
                "email" => JsonValue.Create("user@example.com")!,
                "uri" => JsonValue.Create("https://example.com/resource")!,
                _ => JsonValue.Create("sample")!
            },
            "integer" => JsonValue.Create(42)!,
            "number" => JsonValue.Create(12.5)!,
            "boolean" => JsonValue.Create(true)!,
            "array" => schema.TryGetProperty("items", out var items)
                ? new JsonArray(SynthesizeFromSchema(items, depth + 1))
                : new JsonArray(),
            _ => BuildObjectFromSchema(schema, depth)
        };
    }

    private JsonObject BuildObjectFromSchema(JsonElement schema, int depth)
    {
        var obj = new JsonObject();
        if (schema.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in props.EnumerateObject())
                obj[p.Name] = SynthesizeFromSchema(p.Value, depth + 1);
        }
        return obj;
    }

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

/// <summary>Local HTTP server hosting a <see cref="DigitalTwinEngine"/> on loopback.</summary>
public sealed class DigitalTwinServer : IAsyncDisposable
{
    private const int MaxBodyBytes = 16 * 1024 * 1024;
    private readonly DigitalTwinEngine _engine;
    private readonly TrafficShadowEngine? _shadowDiff;
    private HttpListener _listener = new();
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;

    public int Port { get; private set; }
    public string BaseUrl => $"http://127.0.0.1:{Port}";

    public DigitalTwinServer(DigitalTwinEngine engine, int port = 0, TrafficShadowEngine? shadowDiff = null)
    {
        _engine = engine;
        _shadowDiff = shadowDiff;
        Port = port;
    }

    public void Start()
    {
        if (Port == 0)
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                using var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                int candidate = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                var listener = new HttpListener();
                try
                {
                    listener.Prefixes.Add($"http://127.0.0.1:{candidate}/");
                    listener.Start();
                    try { _listener.Close(); } catch { }
                    _listener = listener;
                    Port = candidate;
                    break;
                }
                catch (HttpListenerException)
                {
                    try { listener.Close(); } catch { }
                    if (attempt >= 7) throw;
                }
            }
        }
        else
        {
            _listener.Prefixes.Add($"http://127.0.0.1:{Port}/");
            _listener.Start();
        }
        _loop = Task.Run(() => ServeLoopAsync(_cts.Token));
    }

    private async Task ServeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await _listener.GetContextAsync().WaitAsync(ct).ConfigureAwait(false); }
            catch { break; }
            _ = Task.Run(() => HandleAsync(ctx, ct), CancellationToken.None);
        }
    }

    private async Task HandleAsync(HttpListenerContext ctx, CancellationToken ct)
    {
        try
        {
            byte[] reqBody = Array.Empty<byte>();
            if (ctx.Request.HasEntityBody)
            {
                using var ms = new MemoryStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = await ctx.Request.InputStream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
                {
                    if (ms.Length + n > MaxBodyBytes)
                    {
                        ctx.Response.StatusCode = 413;
                        ctx.Response.Close();
                        return;
                    }
                    ms.Write(buf, 0, n);
                }
                reqBody = ms.ToArray();
            }

            string rawUrl = ctx.Request.RawUrl ?? "/";
            var reqHeaders = new List<KeyValuePair<string, string>>();
            foreach (string? key in ctx.Request.Headers.AllKeys)
            {
                if (key is null) continue;
                var vals = ctx.Request.Headers.GetValues(key);
                if (vals is null) continue;
                foreach (var v in vals) reqHeaders.Add(new(key, v));
            }
            string? reqCt = ctx.Request.ContentType;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = _engine.Handle(ctx.Request.HttpMethod, rawUrl, reqBody);
            if (resp.DelayMs > 0)
                await Task.Delay(resp.DelayMs, ct).ConfigureAwait(false);
            sw.Stop();

            ctx.Response.StatusCode = resp.StatusCode;
            ctx.Response.ContentType = resp.ContentType;
            ctx.Response.ContentLength64 = resp.Body.Length;
            if (resp.Body.Length > 0)
                await ctx.Response.OutputStream.WriteAsync(resp.Body, ct).ConfigureAwait(false);
            ctx.Response.Close();

            if (_shadowDiff is not null && _shadowDiff.ShouldShadow(reqHeaders, reqBody.Length))
            {
                if (resp.Body.Length > _shadowDiff.MaxBodyBytes)
                {
                    _shadowDiff.RecordSkippedOversized();
                }
                else
                {
                    var twinHeaders = new List<KeyValuePair<string, string>> { new("Content-Type", resp.ContentType) };
                    var twinSnap = new ResponseSnapshot(resp.StatusCode, twinHeaders, resp.Body, resp.ContentType);
                    _shadowDiff.TryEnqueue(new ShadowJob(
                        ctx.Request.HttpMethod, rawUrl, reqHeaders, reqCt, reqBody, twinSnap, sw.Elapsed.TotalMilliseconds));
                }
            }
        }
        catch { try { ctx.Response.StatusCode = 500; ctx.Response.Close(); } catch { } }
    }

    public async ValueTask DisposeAsync()
    {
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); _listener.Close(); } catch { }
        if (_loop is not null)
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _cts.Dispose();
    }
}
