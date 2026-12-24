using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>What an Insomnia export parsed to: the folder tree, its environments, and warnings for
/// anything that could not be carried across faithfully — named rather than silently dropped.</summary>
public sealed record InsomniaImportResult(
    CollectionNode Root, IReadOnlyList<ApiEnvironment> Environments, IReadOnlyList<string> Warnings);

/// <summary>Reads an Insomnia v4 export (`_type: "export"`, `__export_format: 4`) into this
/// product's collections tree. Pure text-in, tree-out: no file or network access, so every mapping
/// rule is testable as data — the same shape <see cref="PostmanImport"/> takes.
/// <para>Insomnia's export is a flat <c>resources</c> array whose entries point at their parent by
/// id, so the tree is rebuilt here rather than read off the file. Its template syntax
/// <c>{{ _.name }}</c> is translated to this product's <c>{{name}}</c>; a tag template
/// (<c>{% … %}</c>, used for generated values and response chaining) has no equivalent and is
/// reported as a warning naming the request it was found in.</para>
/// <para>An environment inherits from its parent and a request from its folders. This product has
/// neither, so an environment holds its parent's variables too, and a request what its folders
/// give it.</para></summary>
public static class InsomniaImport
{
    private static readonly Regex TagTemplate = TagTemplateRegex();
    // Made at run time: compiled into the program, an expression takes several KB and is no faster here.
    private static Regex? _tagTemplateRegex;
    private static Regex TagTemplateRegex() => _tagTemplateRegex ??= new Regex(@"\{%.*?%\}", RegexOptions.Singleline);

    /// <summary>Throws <see cref="FormatException"/> when the text is not an Insomnia export at
    /// all; anything less total is a warning on the result instead.</summary>
    public static InsomniaImportResult Parse(string json)
    {
        JsonElement root;
        try { root = JsonDocument.Parse(json).RootElement; }
        catch (JsonException ex) { throw new FormatException("Not JSON: " + ex.Message); }

        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("resources", out var resources) ||
            resources.ValueKind != JsonValueKind.Array)
            throw new FormatException(
                "Not an Insomnia export: expected an object with a 'resources' array. " +
                "(Insomnia's menu calls this Export Data → Insomnia v4 (JSON).)");

        var warnings = new List<string>();
        var all = resources.EnumerateArray().Where(r => r.ValueKind == JsonValueKind.Object).ToList();

        // The workspace names the import. An export can carry more than one; the first names the
        // root, and everything else still lands inside it, so nothing is dropped either way.
        var workspace = all.FirstOrDefault(r => TypeOf(r) == "workspace");
        string rootName = Str(workspace, "name") ?? "Insomnia import";

        var rootNode = new CollectionNode { Name = rootName, IsFolder = true };

        // Folders first, so a request can be attached to one; parentage is by id, and a parent that
        // is a workspace (or missing entirely) lands at the root.
        var folders = new Dictionary<string, CollectionNode>(StringComparer.Ordinal);
        var scopes = new Dictionary<string, Scope>(StringComparer.Ordinal);
        int descriptions = 0;
        foreach (var group in all.Where(r => TypeOf(r) == "request_group"))
        {
            string? id = Str(group, "_id");
            if (id is null) continue;
            scopes[id] = new Scope { Folder = group };
            if (!string.IsNullOrWhiteSpace(Str(group, "description"))) descriptions++;
            WarnOfScripts($"the folder '{Str(group, "name")}'", group, warnings);
            folders[id] = new CollectionNode { Name = Str(group, "name") ?? "(unnamed folder)", IsFolder = true };
        }
        // Attach folders to their parents after they all exist, so nesting order in the file does
        // not matter — Insomnia does not guarantee parents come first.
        foreach (var group in all.Where(r => TypeOf(r) == "request_group"))
        {
            string? id = Str(group, "_id");
            if (id is null || !folders.TryGetValue(id, out var node)) continue;
            string? parent = Str(group, "parentId");
            if (parent is not null && folders.TryGetValue(parent, out var parentNode)) parentNode.Children.Add(node);
            else rootNode.Children.Add(node);
        }

        foreach (var request in all.Where(r => TypeOf(r) == "request"))
        {
            if (!string.IsNullOrWhiteSpace(Str(request, "description"))) descriptions++;
            var node = ParseRequest(request, ScopeOf(Str(request, "parentId"), scopes, warnings), warnings);
            string? parent = Str(request, "parentId");
            if (parent is not null && folders.TryGetValue(parent, out var parentNode)) parentNode.Children.Add(node);
            else rootNode.Children.Add(node);
        }

        var environments = new List<ApiEnvironment>();
        foreach (var env in all.Where(r => TypeOf(r) == "environment"))
        {
            string envName = Str(env, "name") ?? "Insomnia";
            // Every workspace has a "Base Environment", and an environment here is known by its name alone.
            if (environments.Any(e => e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase)))
            {
                string first = envName;
                if (all.FirstOrDefault(r => TypeOf(r) == "workspace" && Str(r, "_id") == Str(env, "parentId")) is { ValueKind: JsonValueKind.Object } owner)
                    envName = $"{envName} ({Str(owner, "name")})";
                for (int n = 2; environments.Any(e => e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase)); n++) envName = $"{first} {n}";
            }
            var apiEnv = new ApiEnvironment { Name = envName };
            foreach (var (key, value) in VariablesOf(env, all, warnings)) apiEnv.Variables.Add(new Variable { Key = key, Value = value });
            if (apiEnv.Variables.Count == 0) continue;
            ImportText.Expand(apiEnv, warnings);
            environments.Add(apiEnv);
        }

        var others = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var r in all)
            switch (TypeOf(r))
            {
                case null or "export" or "workspace" or "request_group" or "request" or "environment":
                    break;
                case "websocket_request" or "grpc_request" or "socketio_request" or "mcp_request":
                    warnings.Add($"'{Str(r, "name")}': a {TypeOf(r)![..^"_request".Length]} request has no equivalent here and was not imported.");
                    break;
                case "cookie_jar" when !r.TryGetProperty("cookies", out var c) || c.ValueKind != JsonValueKind.Array || c.GetArrayLength() == 0:
                case "api_spec" when string.IsNullOrWhiteSpace(Str(r, "contents")):
                    break;   // Insomnia writes an empty one for every workspace
                case var other:
                    others[other] = others.TryGetValue(other, out int n) ? n + 1 : 1;
                    break;
            }
        foreach (var (type, count) in others) warnings.Add($"{count} resource(s) of the type '{type}' were not imported.");
        if (descriptions > 0) warnings.Add($"The descriptions of {descriptions} request(s) and folder(s) were not imported.");

        return new InsomniaImportResult(rootNode, environments, warnings);
    }

    /// <summary>An environment's variables on top of its parent's. A value that names its own variable means
    /// the parent's value of it.</summary>
    private static List<KeyValuePair<string, string>> VariablesOf(JsonElement env, List<JsonElement> all, List<string> warnings, int depth = 0)
    {
        var variables = new List<KeyValuePair<string, string>>();
        if (depth < 20 && Str(env, "parentId") is { } parent)
            foreach (var r in all)
                if (TypeOf(r) == "environment" && Str(r, "_id") == parent) { variables = VariablesOf(r, all, new(), depth + 1); break; }
        if (env.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object)
            Overlay(variables, Flatten(data, $"environment '{Str(env, "name")}'", warnings));
        return variables;
    }

    private static void Overlay(List<KeyValuePair<string, string>> variables, List<KeyValuePair<string, string>> own)
    {
        foreach (var (key, value) in own)
        {
            int at = variables.FindIndex(v => v.Key == key);
            if (at < 0) variables.Add(new(key, value));
            else variables[at] = new(key, ImportText.Fill(value, new Dictionary<string, string> { [key] = variables[at].Value }));
        }
    }

    /// <summary>The variables of an environment's data. A nested value is one variable as its JSON text (it
    /// is still the value the user set, and dropping it would lose it), and one for each value in it by
    /// the path a template uses: <c>api.host</c>, <c>hosts[0]</c>.</summary>
    private static List<KeyValuePair<string, string>> Flatten(JsonElement data, string owner, List<string> warnings)
    {
        var variables = new List<KeyValuePair<string, string>>();
        void Add(string key, JsonElement value)
        {
            if (variables.Any(v => v.Key == key)) return;
            bool nested = value.ValueKind is JsonValueKind.Object or JsonValueKind.Array;
            // What is wrong in a nested value is reported once, for the value itself.
            string text = value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : value.GetRawText();
            variables.Add(new(key, Translate(text, owner, nested ? new() : warnings)));
            if (value.ValueKind == JsonValueKind.Object)
                foreach (var p in value.EnumerateObject()) Add(key + "." + p.Name, p.Value);
            else if (value.ValueKind == JsonValueKind.Array)
            {
                int i = 0;
                foreach (var v in value.EnumerateArray()) Add($"{key}[{i++}]", v);
            }
        }
        foreach (var property in data.EnumerateObject()) Add(property.Name, property.Value);
        return variables;
    }

    /// <summary>What a request takes over from the folders it is in.</summary>
    private sealed class Scope
    {
        public JsonElement Folder;
        public bool Read;
        public List<KeyValuePair<string, string>> Variables = new();
        public List<HeaderRow> Headers = new();
        public JsonElement? Auth;
    }

    private static Scope ScopeOf(string? folder, Dictionary<string, Scope> scopes, List<string> warnings)
    {
        if (folder is null || !scopes.TryGetValue(folder, out var scope)) return new Scope();
        if (scope.Read) return scope;
        scope.Read = true;   // first, so folders that name each other as their parents come to an end
        var group = scope.Folder;
        var outer = ScopeOf(Str(group, "parentId"), scopes, warnings);
        (scope.Variables, scope.Headers, scope.Auth) = (outer.Variables.ToList(), outer.Headers.ToList(), outer.Auth);
        string owner = $"folder '{Str(group, "name")}'";
        if (group.TryGetProperty("environment", out var environment) && environment.ValueKind == JsonValueKind.Object &&
            Flatten(environment, owner, warnings) is { Count: > 0 } own)
        {
            Overlay(scope.Variables, own);
            var variables = scope.Variables.Select(v => new Variable { Key = v.Key, Value = v.Value }).ToList();
            ImportText.Expand(variables);
            scope.Variables = variables.Select(v => new KeyValuePair<string, string>(v.Key, v.Value)).ToList();
            warnings.Add($"{owner}: its own variables ({ImportText.Listed(own.Select(v => v.Key).ToList())}) are filled in where its requests use them; " +
                         "a folder here has none.");
        }
        foreach (var header in HeadersOf(group, owner, warnings).Where(h => h.Enabled))
        {
            scope.Headers.RemoveAll(h => h.Name.Equals(header.Name, StringComparison.OrdinalIgnoreCase));
            scope.Headers.Add(header);
        }
        if (AuthOf(group) is { } auth) scope.Auth = auth;
        return scope;
    }

    /// <summary>A request's or folder's own auth. A switched-off block, which Insomnia marks rather than
    /// removes, and an empty one leave it to the folder around it.</summary>
    private static JsonElement? AuthOf(JsonElement resource) =>
        resource.TryGetProperty("authentication", out var auth) && Str(auth, "type") is not null && Bool(auth, "disabled") != true ? auth : null;

    private static List<HeaderRow> HeadersOf(JsonElement resource, string owner, List<string> warnings)
    {
        var rows = new List<HeaderRow>();
        if (resource.TryGetProperty("headers", out var headers) && headers.ValueKind == JsonValueKind.Array)
            foreach (var h in headers.EnumerateArray())
                rows.Add(new HeaderRow
                {
                    Name = Translate(Str(h, "name") ?? "", owner, warnings),
                    Value = Translate(Str(h, "value") ?? "", owner, warnings),
                    Enabled = !(Bool(h, "disabled") ?? false)
                });
        return rows;
    }

    private static void WarnOfScripts(string owner, JsonElement resource, List<string> warnings)
    {
        if (!string.IsNullOrWhiteSpace(Str(resource, "preRequestScript"))) warnings.Add($"{owner}: its pre-request script is JavaScript and was not imported.");
        if (!string.IsNullOrWhiteSpace(Str(resource, "afterResponseScript"))) warnings.Add($"{owner}: its after-response script is JavaScript and was not imported.");
    }

    private static CollectionNode ParseRequest(JsonElement request, Scope scope, List<string> warnings)
    {
        string title = Str(request, "name") ?? "(unnamed)";
        string name = $"'{title}'";
        var model = new RequestModel { Method = (Str(request, "method") ?? "GET").ToUpperInvariant() };
        if (Str(request, "settingFollowRedirects") == "off") model.Transport.FollowRedirects = false;
        WarnOfScripts(name, request, warnings);

        string url = Translate(Str(request, "url") ?? "", name, warnings);
        if (request.TryGetProperty("pathParameters", out var pathParameters) && pathParameters.ValueKind == JsonValueKind.Array)
            url = ImportText.FillPath(url, wanted =>
            {
                foreach (var p in pathParameters.EnumerateArray())
                    if (Str(p, "name") == wanted && ImportText.Text(p, "value") is { Length: > 0 } value)
                        return VariableResolver.EscapeOutsideTokens(Translate(value, name, warnings), Uri.EscapeDataString);
                return null;
            });
        (model.Path, var typed) = RequestUrl.SplitForEditing(url);

        var rows = new List<(string Key, string Value, bool Enabled)>();
        if (request.TryGetProperty("parameters", out var parameters) && parameters.ValueKind == JsonValueKind.Array)
            foreach (var p in parameters.EnumerateArray())
                rows.Add((Translate(Str(p, "name") ?? "", name, warnings), Translate(ImportText.Text(p, "value") ?? "", name, warnings), Bool(p, "disabled") != true));
        ImportText.AddQuery(model, rows, plusIsSpace: false);   // Insomnia leaves a part that is percent-encoded already as it is
        // A query typed into the URL itself is the request's query too, beside the parameter rows.
        foreach (var kv in typed)
            if (!model.QueryParams.Any(p => p.Enabled && p.Key == kv.Key && p.Value == kv.Value))
                model.QueryParams.Add(new ParamRow { Key = kv.Key, Value = kv.Value });

        model.Headers.AddRange(HeadersOf(request, name, warnings));
        foreach (var h in scope.Headers)
            if (!model.Headers.Any(own => own.Enabled && own.Name.Equals(h.Name, StringComparison.OrdinalIgnoreCase)))
                model.Headers.Add(new HeaderRow { Name = h.Name, Value = h.Value });

        if (request.TryGetProperty("body", out var body) && body.ValueKind == JsonValueKind.Object)
            ApplyBody(name, body, model, warnings);

        if ((AuthOf(request) ?? scope.Auth) is { } auth) ApplyAuth(name, auth, model, warnings);

        ImportText.Fill(model, scope.Variables.ToDictionary(v => v.Key, v => v.Value, StringComparer.Ordinal));
        ImportText.WarnOfMadeUpValues(title, model, warnings);
        return new CollectionNode { Name = title, IsFolder = false, Request = model };
    }

    private static void ApplyBody(string name, JsonElement body, RequestModel model, List<string> warnings)
    {
        string? mimeType = Str(body, "mimeType");
        if (body.TryGetProperty("params", out var formParams) && formParams.ValueKind == JsonValueKind.Array)
        {
            bool multipart = mimeType is not null &&
                mimeType.Contains("multipart", StringComparison.OrdinalIgnoreCase);
            if (multipart)
            {
                model.IsMultipart = true;
                foreach (var p in formParams.EnumerateArray())
                {
                    bool isFile = Str(p, "type") == "file";
                    if (isFile) warnings.Add($"{name}: file part '{Str(p, "name")}' imported disabled — set its path before sending.");
                    model.FormParts.Add(new FormPart
                    {
                        Name = Translate(Str(p, "name") ?? "", name, warnings),
                        Value = isFile ? (Str(p, "fileName") ?? "") : Translate(ImportText.Text(p, "value") ?? "", name, warnings),
                        IsFile = isFile,
                        // A text part over several lines names its type here; "true" is one without.
                        ContentType = !isFile && Str(p, "multiline") is { Length: > 0 } partType ? partType : null,
                        Enabled = !isFile && !(Bool(p, "disabled") ?? false)
                    });
                }
            }
            else
            {
                model.Body = string.Join("&", formParams.EnumerateArray()
                    .Where(p => !(Bool(p, "disabled") ?? false))
                    // {{variables}} stay as written so they still resolve; the text around them is encoded.
                    .Select(p => $"{VariableResolver.EscapeOutsideTokens(Translate(Str(p, "name") ?? "", name, warnings), Uri.EscapeDataString)}=" +
                                 $"{VariableResolver.EscapeOutsideTokens(Translate(ImportText.Text(p, "value") ?? "", name, warnings), Uri.EscapeDataString)}"));
                model.ContentType = ImportText.ContentTypeOf(model, "application/x-www-form-urlencoded");
            }
            return;
        }

        if (Str(body, "text") is { } text)
        {
            model.Body = Translate(text, name, warnings);
            // Insomnia's name for a GraphQL body, whose text is the JSON that is sent.
            if (mimeType == "application/graphql") mimeType = "application/json";
            model.ContentType = ImportText.ContentTypeOf(model, mimeType is { Length: > 0 } ? mimeType : "application/json");
            return;
        }

        if (Str(body, "fileName") is { } fileName)
            warnings.Add($"{name}: body is a file upload ('{fileName}') — the file itself is not imported.");
    }

    private static void ApplyAuth(string name, JsonElement auth, RequestModel model, List<string> warnings)
    {
        switch (Str(auth, "type"))
        {
            case "bearer" when Str(auth, "prefix")?.Trim() is { Length: > 0 } prefix && !prefix.Equals("Bearer", StringComparison.OrdinalIgnoreCase):
                model.Headers.Add(new HeaderRow { Name = "Authorization", Value = Translate($"{prefix} {Str(auth, "token")}", name, warnings) });
                break;
            case "bearer":
                model.AuthType = "Bearer";
                model.AuthSecret = Translate(Str(auth, "token") ?? "", name, warnings);
                break;
            case "basic":
                model.AuthType = "Basic";
                model.AuthUser = Translate(Str(auth, "username") ?? "", name, warnings);
                model.AuthSecret = Translate(Str(auth, "password") ?? "", name, warnings);
                break;
            case "digest":
                model.AuthType = "Digest";
                model.AuthUser = Translate(Str(auth, "username") ?? "", name, warnings);
                model.AuthSecret = Translate(Str(auth, "password") ?? "", name, warnings);
                break;
            case "iam":
            {
                model.AuthType = "AwsSigV4";
                model.AuthUser = Translate(Str(auth, "accessKeyId") ?? "", name, warnings);
                model.AuthSecret = Translate(Str(auth, "secretAccessKey") ?? "", name, warnings);
                string region = Translate(Str(auth, "region") ?? "", name, warnings);
                string service = Translate(Str(auth, "service") ?? "", name, warnings);
                model.AuthScope = region.Length == 0 && service.Length == 0 ? null : $"{region}/{service}";
                if (Str(auth, "sessionToken") is { Length: > 0 } token)
                    model.Headers.Add(new HeaderRow { Name = "X-Amz-Security-Token", Value = Translate(token, name, warnings) });
                break;
            }
            case null or "none":
                break;
            case var other:
                model.AuthType = "None";
                warnings.Add($"{name}: authentication type '{other}' is not supported — the request imported without auth.");
                break;
        }
    }

    /// <summary>Insomnia's template syntax to this product's. <c>{{ _.name }}</c> becomes
    /// <c>{{name}}</c>, <c>{{ _.api.host }}</c> and <c>{{ _['api'].host }}</c> become
    /// <c>{{api.host}}</c>; an expression that computes something (<c>{{ _.x | upper }}</c>) and a tag template (<c>{% … %}</c>) has no equivalent here — it is a small
    /// program, not a value — so it is left in the text verbatim and reported once per request,
    /// which is more useful than a silent drop that would fail at send time instead.</summary>
    /// <param name="owner">What the text belongs to, as a warning names it: <c>'Get user'</c>.</param>
    private static string Translate(string value, string owner, List<string> warnings)
    {
        if (string.IsNullOrEmpty(value)) return value ?? "";

        string translated = value.Contains("{{", StringComparison.Ordinal) ? TranslateTokens(value, owner, warnings) : value;
        if (TagTemplate.IsMatch(translated))
        {
            string warning = $"{owner}: contains an Insomnia tag template ({{% … %}}) that has no equivalent here — " +
                             "it is left as text and must be replaced by hand.";
            if (!warnings.Contains(warning)) warnings.Add(warning);
        }
        return translated;
    }

    private static string TranslateTokens(string value, string owner, List<string> warnings)
    {
        var text = new StringBuilder();
        int at = 0;
        while (value.IndexOf("{{", at, StringComparison.Ordinal) is var open and >= 0 &&
               value.IndexOf("}}", open, StringComparison.Ordinal) is var close and >= 0)
        {
            text.Append(value, at, open - at);
            string token = value[open..(close + 2)];
            string expression = value[(open + 2)..close].Trim();
            // Insomnia 4 writes _.name, older exports the bare name; both read a variable. A bare name
            // with nothing around it means the same here and stays as it is.
            if (VariableOf(expression) is { } name) text.Append(name == expression ? token : "{{" + name + "}}");
            else
            {
                text.Append(token);
                if (expression.StartsWith('_') || expression.IndexOfAny(['|', '(']) >= 0)
                {
                    string warning = $"{owner}: contains the expression {token}, which has no equivalent here — it is left as text and must be replaced by hand.";
                    if (!warnings.Contains(warning)) warnings.Add(warning);
                }
            }
            at = close + 2;
        }
        return text.Append(value, at, value.Length - at).ToString();
    }

    /// <summary>The variable an expression reads, by its name here: <c>_.api.host</c>,
    /// <c>_['api'].host</c>, <c>api.host</c>. Null for an expression that does more.</summary>
    private static string? VariableOf(string expression)
    {
        var name = new StringBuilder();
        int i = 0;
        int EndOfName(int from)
        {
            while (from < expression.Length && (char.IsLetterOrDigit(expression[from]) || expression[from] is '_' or '-' or '$')) from++;
            return from;
        }
        if (expression.StartsWith("_.", StringComparison.Ordinal) || expression.StartsWith("_[", StringComparison.Ordinal)) i = 1;
        else name.Append(expression, 0, i = EndOfName(0));
        if (i == 0) return null;
        while (i < expression.Length)
        {
            if (expression[i] == '.')
            {
                int end = EndOfName(i + 1);
                if (end == i + 1) return null;
                if (name.Length > 0) name.Append('.');
                name.Append(expression, i + 1, end - i - 1);
                i = end;
            }
            else if (expression[i] == '[' && expression.IndexOf(']', i) is var close and > 0)
            {
                string key = expression[(i + 1)..close].Trim();
                if (key.Length > 0 && key.All(char.IsAsciiDigit)) name.Append('[').Append(key).Append(']');
                else if (key.Length > 2 && key[0] is '\'' or '"' && key[^1] == key[0] && key.IndexOfAny(['{', '}']) < 0)
                {
                    if (name.Length > 0) name.Append('.');
                    name.Append(key, 1, key.Length - 2);
                }
                else return null;
                i = close + 1;
            }
            else return null;
        }
        return name.ToString();
    }

    private static string? TypeOf(JsonElement resource) => Str(resource, "_type");

    // These are called dozens of times: inlined, they cost the released exe tens of KB.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string? Str(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    /// <summary>As <see cref="Str(JsonElement,string)"/>, for an element that may not exist at all
    /// (<c>default</c>), which is what <c>FirstOrDefault</c> hands back for an export with no
    /// workspace resource.</summary>
    private static string? Str(JsonElement? o, string name) =>
        o is { } element ? Str(element, name) : null;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool? Bool(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) &&
        v.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? v.GetBoolean() : null;
}
