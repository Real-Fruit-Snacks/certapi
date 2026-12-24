using System.Runtime.CompilerServices;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>What a Postman collection parsed to: the folder tree, the collection's own variables
/// as an environment (null when it declares none), and warnings for anything that could not be
/// carried across faithfully — named rather than silently dropped, so the operator knows exactly
/// what to check by hand.</summary>
public sealed record PostmanImportResult(CollectionNode Root, ApiEnvironment? Variables, IReadOnlyList<string> Warnings);

/// <summary>Reads a Postman Collection (format v2.0 / v2.1) into this product's collections tree.
/// Pure text-in, tree-out: no file or network access, so every mapping rule is testable as data.
/// `{{variable}}` syntax is shared between the two products, so request text imports unchanged;
/// collection-level variables become an environment named after the collection.</summary>
public static class PostmanImport
{
    /// <summary>Throws <see cref="FormatException"/> when the text is not a Postman collection at
    /// all; anything less total is a warning on the result instead.</summary>
    public static PostmanImportResult Parse(string json)
    {
        JsonElement root;
        try { root = JsonDocument.Parse(json).RootElement; }
        catch (JsonException ex) { throw new FormatException("Not JSON: " + ex.Message); }

        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("info", out var info) ||
            !root.TryGetProperty("item", out var items) || items.ValueKind != JsonValueKind.Array)
            throw new FormatException(
                "Not a Postman collection: expected an object with 'info' and 'item'. " +
                "(Postman's export calls this Collection v2.0/v2.1.)");

        string name = Str(info, "name") ?? "Postman import";
        var warnings = new List<string>();
        var collectionAuth = root.TryGetProperty("auth", out var ca) ? ca : default;

        WarnOfScriptsAndSettings("The collection", root, warnings);
        var rootNode = new CollectionNode { Name = name, IsFolder = true };
        var notes = new Notes();
        foreach (var item in items.EnumerateArray())
            if (ParseItem(item, collectionAuth, warnings, notes) is { } child)
                rootNode.Children.Add(child);
        if (notes.Examples + notes.Descriptions > 0)
            warnings.Add($"Saved example responses ({notes.Examples}) and descriptions ({notes.Descriptions}) of requests and folders were not imported.");

        ApiEnvironment? environment = null;
        if (root.TryGetProperty("variable", out var vars) && vars.ValueKind == JsonValueKind.Array)
        {
            environment = new ApiEnvironment { Name = name };
            foreach (var v in vars.EnumerateArray())
            {
                string? key = Str(v, "key");
                if (string.IsNullOrWhiteSpace(key)) continue;
                if (Bool(v, "disabled") == true)
                {
                    warnings.Add($"The collection's variable '{key}' is switched off and was not imported.");
                    continue;
                }
                environment.Variables.Add(new Variable
                {
                    Key = key!,
                    Value = ImportText.Text(v, "value") ?? "",
                    // Postman marks secrets with "type": "secret"; carrying that across means the
                    // value is encrypted at rest here exactly as it was masked there.
                    Secret = string.Equals(Str(v, "type"), "secret", StringComparison.OrdinalIgnoreCase)
                });
            }
            if (environment.Variables.Count == 0) environment = null;
            else ImportText.Expand(environment, warnings);
        }

        return new PostmanImportResult(rootNode, environment, warnings);
    }

    /// <summary>What an export holds beside the requests, counted for one line at the end.</summary>
    private sealed class Notes { public int Examples, Descriptions; }

    private static CollectionNode? ParseItem(JsonElement item, JsonElement collectionAuth, List<string> warnings, Notes notes)
    {
        if (item.ValueKind != JsonValueKind.Object) return null;
        string name = Str(item, "name") ?? "(unnamed)";

        // An entry with "item" is a folder, however else it is decorated.
        if (item.TryGetProperty("item", out var children) && children.ValueKind == JsonValueKind.Array)
        {
            var folder = new CollectionNode { Name = name, IsFolder = true };
            WarnOfScriptsAndSettings($"The folder '{name}'", item, warnings);
            if (HasText(item, "description")) notes.Descriptions++;
            if (item.TryGetProperty("variable", out var own) && own.ValueKind == JsonValueKind.Array && own.GetArrayLength() > 0)
                warnings.Add($"The folder '{name}' has variables of its own, which were not imported.");
            // A folder-level auth becomes the effective fallback for its children.
            var folderAuth = AuthOr(item, collectionAuth);
            foreach (var child in children.EnumerateArray())
                if (ParseItem(child, folderAuth, warnings, notes) is { } node)
                    folder.Children.Add(node);
            return folder;
        }

        if (!item.TryGetProperty("request", out var request) || request.ValueKind is not (JsonValueKind.String or JsonValueKind.Object))
        {
            warnings.Add($"'{name}' holds no request and was not imported.");
            return null;
        }
        WarnOfScriptsAndSettings($"'{name}'", item, warnings);
        if (HasText(request, "description") || HasText(item, "description")) notes.Descriptions++;
        if (item.TryGetProperty("response", out var examples) && examples.ValueKind == JsonValueKind.Array) notes.Examples += examples.GetArrayLength();
        // A request may be just a URL string — Postman allows it and so does this.
        if (request.ValueKind == JsonValueKind.String)
        {
            var get = new RequestModel { Method = "GET", Path = request.GetString()! };
            if (collectionAuth.ValueKind == JsonValueKind.Object) ApplyAuth(name, collectionAuth, get, warnings);
            ImportText.WarnOfMadeUpValues(name, get, warnings);
            return new CollectionNode { Name = name, IsFolder = false, Request = get };
        }
        foreach (string setting in (string[])["proxy", "certificate"])
            if (request.TryGetProperty(setting, out var set) && set.ValueKind == JsonValueKind.Object)
                warnings.Add($"'{name}': its {setting} settings were not imported.");

        var model = new RequestModel { Method = (Str(request, "method") ?? "GET").ToUpperInvariant() };

        // ---- URL: string form, or object form whose "raw" wins ---------------------------
        if (request.TryGetProperty("url", out var url))
        {
            if (url.ValueKind == JsonValueKind.String) model.Path = url.GetString() ?? "";
            else if (url.ValueKind == JsonValueKind.Object)
            {
                string raw = Str(url, "raw") ?? JoinUrl(url);
                if (url.TryGetProperty("variable", out var pathVariables) && pathVariables.ValueKind == JsonValueKind.Array)
                    raw = ImportText.FillPath(raw, name =>
                    {
                        foreach (var v in pathVariables.EnumerateArray())
                            if ((Str(v, "key") ?? Str(v, "id")) == name && Bool(v, "disabled") != true) return ImportText.Text(v, "value");
                        return null;
                    });
                // Query params come across as rows; the raw URL keeps them too, and the product
                // treats rows as additive — so strip the query from the path to avoid doubling. With no
                // params in the file the raw URL's query is the only one there is, and stays.
                bool rows = url.TryGetProperty("query", out var query) && query.ValueKind == JsonValueKind.Array && query.GetArrayLength() > 0;
                int q = rows ? raw.IndexOf('?') : -1;
                model.Path = q < 0 ? raw : raw[..q];
                if (rows)
                    foreach (var p in query.EnumerateArray())
                        model.QueryParams.Add(new ParamRow
                        {
                            Key = ImportText.Decoded(ImportText.Text(p, "key") ?? "", plusIsSpace: true),
                            Value = ImportText.Decoded(ImportText.Text(p, "value") ?? "", plusIsSpace: true),
                            Enabled = !(Bool(p, "disabled") ?? false)
                        });
            }
        }

        // ---- headers ----------------------------------------------------------------------
        if (request.TryGetProperty("header", out var headers) && headers.ValueKind == JsonValueKind.Array)
            foreach (var h in headers.EnumerateArray())
                model.Headers.Add(new HeaderRow
                {
                    Name = Str(h, "key") ?? "",
                    Value = ImportText.Text(h, "value") ?? "",
                    Enabled = !(Bool(h, "disabled") ?? false)
                });
        else if (headers.ValueKind == JsonValueKind.String)   // v2.0 also allows the header block as text
            foreach (string line in headers.GetString()!.Split('\n'))
                if (line.IndexOf(':') is var colon and > 0)
                    model.Headers.Add(new HeaderRow { Name = line[..colon].Trim(), Value = line[(colon + 1)..].Trim() });

        // ---- body ---------------------------------------------------------------------------
        if (request.TryGetProperty("body", out var body) && body.ValueKind == JsonValueKind.Object)
        {
            if (Bool(body, "disabled") != true) ApplyBody(name, body, model, warnings);
            else if (Str(body, "mode") is not null) warnings.Add($"'{name}': its body is switched off and was not imported.");
        }

        // ---- auth: request-level wins, else the folder/collection fallback -----------------
        var auth = AuthOr(request, collectionAuth);
        if (auth.ValueKind == JsonValueKind.Object) ApplyAuth(name, auth, model, warnings);
        ImportText.WarnOfMadeUpValues(name, model, warnings);

        return new CollectionNode { Name = name, IsFolder = false, Request = model };
    }

    /// <summary>The auth of a request or folder, or the one it inherits: as in Postman, a null and one
    /// without a type say nothing of their own.</summary>
    private static JsonElement AuthOr(JsonElement owner, JsonElement inherited) =>
        owner.TryGetProperty("auth", out var auth) && Str(auth, "type") is not null ? auth : inherited;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool HasText(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) &&
        !string.IsNullOrWhiteSpace(Str(v, "content") ?? (v.ValueKind == JsonValueKind.String ? v.GetString() : null));

    /// <summary>Names the scripts and per-request settings of a collection, folder or request. Postman
    /// writes an empty script block for everything a script tab was opened on; that says nothing.</summary>
    private static void WarnOfScriptsAndSettings(string owner, JsonElement o, List<string> warnings)
    {
        if (o.TryGetProperty("event", out var events) && events.ValueKind == JsonValueKind.Array)
            foreach (var e in events.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("script", out var script)) continue;
                bool any = script.ValueKind == JsonValueKind.String ? !string.IsNullOrWhiteSpace(script.GetString())
                    : script.ValueKind == JsonValueKind.Object && (Str(script, "src") is not null || script.TryGetProperty("exec", out var exec) &&
                        (exec.ValueKind == JsonValueKind.String ? !string.IsNullOrWhiteSpace(exec.GetString())
                         : exec.ValueKind == JsonValueKind.Array && exec.EnumerateArray().Any(l => !string.IsNullOrWhiteSpace(ImportText.Text(l)))));
                if (any)
                    warnings.Add($"{owner}: its {(Str(e, "listen") == "prerequest" ? "pre-request" : "test")} script is JavaScript and was not imported.");
            }
        if (o.TryGetProperty("protocolProfileBehavior", out var settings) && settings.ValueKind == JsonValueKind.Object)
        {
            var names = settings.EnumerateObject().Select(p => p.Name).ToList();
            if (names.Count > 0) warnings.Add($"{owner}: its settings were not imported ({string.Join(", ", names)}).");
        }
    }

    private static void ApplyBody(string name, JsonElement body, RequestModel model, List<string> warnings)
    {
        switch (Str(body, "mode"))
        {
            case "raw":
                model.Body = Str(body, "raw") ?? "";
                // The language colours the editor and gives a request its type only when it names none.
                model.ContentType = ImportText.ContentTypeOf(model, RawLanguage(body) switch
                {
                    "xml" => "application/xml",
                    "text" => "text/plain",
                    "html" => "text/html",
                    "javascript" => "application/javascript",
                    _ => "application/json"
                });
                break;

            case "urlencoded":
                if (body.TryGetProperty("urlencoded", out var fields) && fields.ValueKind == JsonValueKind.Array)
                    model.Body = string.Join("&", fields.EnumerateArray()
                        .Where(f => !(Bool(f, "disabled") ?? false))
                        // {{variables}} stay as written so they still resolve; the text around them is encoded.
                        .Select(f => $"{Esc(ImportText.Text(f, "key") ?? "")}={Esc(ImportText.Text(f, "value") ?? "")}"));
                model.ContentType = ImportText.ContentTypeOf(model, "application/x-www-form-urlencoded");
                break;

            case "formdata":
                model.IsMultipart = true;
                if (body.TryGetProperty("formdata", out var parts) && parts.ValueKind == JsonValueKind.Array)
                    foreach (var p in parts.EnumerateArray())
                    {
                        bool isFile = string.Equals(Str(p, "type"), "file", StringComparison.OrdinalIgnoreCase);
                        // A file part imports disabled: the path came from someone else's machine,
                        // and silently uploading whatever happens to sit there would be worse than
                        // asking the operator to point it somewhere real first.
                        if (isFile) warnings.Add($"'{name}': file part '{Str(p, "key")}' imported disabled — set its path before sending.");
                        // One field can name several files; each is a part of its own.
                        var values = new List<string>();
                        if (!isFile) values.Add(ImportText.Text(p, "value") ?? "");
                        else if (p.TryGetProperty("src", out var src) && src.ValueKind == JsonValueKind.Array && src.GetArrayLength() > 0)
                            foreach (var file in src.EnumerateArray()) values.Add(ImportText.Text(file) ?? "");
                        else values.Add(Str(p, "src") ?? "");
                        foreach (string value in values)
                            model.FormParts.Add(new FormPart
                            {
                                Name = Str(p, "key") ?? "",
                                Value = value,
                                IsFile = isFile,
                                ContentType = Str(p, "contentType") is { Length: > 0 } partType ? partType : null,
                                Enabled = !isFile && !(Bool(p, "disabled") ?? false)
                            });
                    }
                break;

            case null:
                break;

            case var other:
                warnings.Add($"'{name}': body mode '{other}' is not supported — the request imported without a body.");
                break;
        }
    }

    private static void ApplyAuth(string name, JsonElement auth, RequestModel model, List<string> warnings)
    {
        string? type = Str(auth, "type");
        switch (type)
        {
            case "bearer":
                model.AuthType = "Bearer";
                model.AuthSecret = AuthValue(auth, "bearer", "token");
                break;
            case "basic":
                model.AuthType = "Basic";
                model.AuthUser = AuthValue(auth, "basic", "username");
                model.AuthSecret = AuthValue(auth, "basic", "password");
                break;
            case "digest":
                model.AuthType = "Digest";
                model.AuthUser = AuthValue(auth, "digest", "username");
                model.AuthSecret = AuthValue(auth, "digest", "password");
                break;
            case "awsv4":
            {
                model.AuthType = "AwsSigV4";
                model.AuthUser = AuthValue(auth, "awsv4", "accessKey");
                model.AuthSecret = AuthValue(auth, "awsv4", "secretKey");
                string region = AuthValue(auth, "awsv4", "region") ?? "";
                string service = AuthValue(auth, "awsv4", "service") ?? "";
                model.AuthScope = region.Length == 0 && service.Length == 0 ? null : $"{region}/{service}";
                if (AuthValue(auth, "awsv4", "sessionToken") is { Length: > 0 } token)
                    model.Headers.Add(new HeaderRow { Name = "X-Amz-Security-Token", Value = token });
                break;
            }
            case "apikey":
            {
                // An API key is a header or query row, whichever Postman said; there is no
                // dedicated auth slot for it here, and a row is exactly what gets sent anyway.
                string key = AuthValue(auth, "apikey", "key") ?? "X-Api-Key";
                string value = AuthValue(auth, "apikey", "value") ?? "";
                if (string.Equals(AuthValue(auth, "apikey", "in"), "query", StringComparison.OrdinalIgnoreCase))
                    model.QueryParams.Add(new ParamRow { Key = key, Value = value });
                else
                    model.Headers.Add(new HeaderRow { Name = key, Value = value });
                break;
            }
            case null:
                break;   // nothing said: the product's own default (Auto) stands
            case "noauth":
                // An explicit "no auth" must not become Auto, which would attach a captured token.
                model.AuthType = "None";
                break;
            default:
                model.AuthType = "None";
                warnings.Add($"'{name}': auth type '{type}' is not supported — the request imported without auth.");
                break;
        }
    }

    /// <summary>Postman writes auth parameters two ways: v2.1 as an array of {key,value} under the
    /// type's name, v2.0 as a plain object. Both are read.</summary>
    private static string? AuthValue(JsonElement auth, string section, string key)
    {
        if (!auth.TryGetProperty(section, out var s)) return null;
        if (s.ValueKind == JsonValueKind.Object) return ImportText.Text(s, key);
        if (s.ValueKind == JsonValueKind.Array)
            foreach (var entry in s.EnumerateArray())
                if (string.Equals(Str(entry, "key"), key, StringComparison.OrdinalIgnoreCase))
                    return ImportText.Text(entry, "value");
        return null;
    }

    private static string? RawLanguage(JsonElement body) =>
        body.TryGetProperty("options", out var o) && o.ValueKind == JsonValueKind.Object &&
        o.TryGetProperty("raw", out var r) && r.ValueKind == JsonValueKind.Object
            ? Str(r, "language") : null;

    /// <summary>The object form without a raw: protocol + host segments + path segments, the way
    /// Postman assembles it.</summary>
    private static string JoinUrl(JsonElement url)
    {
        string protocol = Str(url, "protocol") ?? "https";
        string host = url.TryGetProperty("host", out var h) && h.ValueKind == JsonValueKind.Array
            ? string.Join(".", h.EnumerateArray().Select(Segment))
            : Str(url, "host") ?? "";
        string path = url.TryGetProperty("path", out var p) && p.ValueKind == JsonValueKind.Array
            ? "/" + string.Join("/", p.EnumerateArray().Select(Segment))
            : Str(url, "path") is { } sp ? "/" + sp.TrimStart('/') : "";
        string port = ImportText.Text(url, "port") is { Length: > 0 } pt ? ":" + pt : "";
        return $"{protocol}://{host}{port}{path}";
    }

    /// <summary>A host or path segment: a string, or (as the v2.0 schema also allows) an object
    /// whose "value" is the segment.</summary>
    private static string Segment(JsonElement x) => x.ValueKind switch
    {
        JsonValueKind.String => x.GetString() ?? "",
        JsonValueKind.Object => Str(x, "value") ?? "",
        _ => x.ToString()
    };

    // These are called dozens of times: inlined, they cost the released exe tens of KB.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string? Str(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool? Bool(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) &&
        v.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? v.GetBoolean() : null;

    private static string Esc(string s) => VariableResolver.EscapeOutsideTokens(s, Uri.EscapeDataString);
}
