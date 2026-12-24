using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>What a Bruno collection parsed to: the folder tree, its environments, and a warning
/// for everything that could not be carried across.</summary>
public sealed record BrunoImportResult(
    CollectionNode Root, IReadOnlyList<ApiEnvironment> Environments, IReadOnlyList<string> Warnings);

/// <summary>Reads a Bruno collection — the folder of <c>.bru</c> files Bruno keeps on disk, or the
/// JSON its Export Collection writes — into this product's collections tree.
/// <para>Pure text-in, tree-out, like <see cref="PostmanImport"/>: the caller reads the files.
/// Bruno's <c>{{variables}}</c> share this product's syntax and pass through unchanged. Its
/// <c>assert</c> block becomes assertions and <c>vars:post-response</c> becomes captures where they
/// have an equivalent here; scripts and tests are programs and are named in a warning.</para>
/// <para>A request inherits headers, variables and auth from its folders and the collection. Requests
/// here inherit nothing, so each gets what it would have used.</para></summary>
public static class BrunoImport
{
    private static readonly HashSet<string> Methods = new(StringComparer.OrdinalIgnoreCase)
        { "get", "post", "put", "delete", "patch", "options", "head", "trace", "connect" };

    // ------------------------------------------------------------------ the .bru format

    /// <summary>One block of a .bru file: <c>name { … }</c> holding either <c>key: value</c> pairs
    /// (a leading <c>~</c> marks a disabled one) or, for bodies, scripts and docs, raw text.</summary>
    internal sealed record BruBlock(string Name, List<(string Key, string Value, bool Enabled)> Pairs, string? Text);

    /// <summary>Blocks whose content is text, not pairs.</summary>
    private static bool IsTextBlock(string name) =>
        name.StartsWith("body", StringComparison.Ordinal) && !name.StartsWith("body:form-urlencoded", StringComparison.Ordinal)
            && !name.StartsWith("body:multipart-form", StringComparison.Ordinal)
        || name.StartsWith("script", StringComparison.Ordinal) || name is "tests" or "docs";

    internal static List<BruBlock> ParseBru(string text)
    {
        var blocks = new List<BruBlock>();
        var lines = text.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].TrimEnd();
            if (line.Length == 0 || char.IsWhiteSpace(line[0])) continue;
            bool list = line.EndsWith('[');
            if (!line.EndsWith('{') && !list) continue;
            string name = line[..^1].Trim();
            char close = list ? ']' : '}';
            var body = new List<string>();
            for (i++; i < lines.Length && lines[i].TrimEnd() != close.ToString(); i++) body.Add(lines[i]);

            if (list)
            {
                blocks.Add(new BruBlock(name, body.Select(l => l.Trim()).Where(l => l.Length > 0)
                    .Select(l => (l.TrimStart('~').TrimEnd(','), "", !l.StartsWith('~'))).ToList(), null));
            }
            else if (IsTextBlock(name))
            {
                blocks.Add(new BruBlock(name, new(), Dedent(body, 2)));
            }
            else
            {
                var pairs = new List<(string, string, bool)>();
                for (int j = 0; j < body.Count; j++)
                {
                    string raw = body[j].Trim();
                    if (raw.Length == 0) continue;
                    bool enabled = !raw.StartsWith('~');
                    if (!enabled) raw = raw[1..];
                    // A name with a colon or a space in it is written in quotes.
                    int quote = raw.StartsWith('"') ? 1 : 0;
                    while (quote > 0 && quote < raw.Length && raw[quote] != '"') quote += raw[quote] == '\\' ? 2 : 1;
                    int colon = raw.IndexOf(':', Math.Min(quote, raw.Length));
                    if (colon <= 0) continue;
                    string key = raw[..colon].Trim();
                    if (quote > 0 && key.Length > 1 && key[^1] == '"') key = key[1..^1].Replace("\\\"", "\"");
                    string value = raw[(colon + 1)..].Trim();
                    if (value == "'''")
                    {
                        // A multi-line value, newer Bruno: indented lines up to a closing '''.
                        var multi = new List<string>();
                        for (j++; j < body.Count && !body[j].TrimStart().StartsWith("'''", StringComparison.Ordinal); j++) multi.Add(body[j]);
                        // What follows the closing quotes, "@contentType(…)", belongs to the value.
                        string rest = j < body.Count ? body[j].Trim()[3..].Trim() : "";
                        value = Dedent(multi, 4) + (rest.Length > 0 ? " " + rest : "");
                    }
                    pairs.Add((key, value, enabled));
                }
                blocks.Add(new BruBlock(name, pairs, null));
            }
        }
        return blocks;
    }

    private static string Dedent(List<string> lines, int by)
    {
        while (lines.Count > 0 && lines[^1].Trim().Length == 0) lines.RemoveAt(lines.Count - 1);
        return string.Join("\n", lines.Select(l =>
        {
            int n = 0;
            while (n < by && n < l.Length && l[n] == ' ') n++;
            return l[n..];
        }));
    }

    /// <summary>A collection from its files: every path relative to the collection folder, with
    /// '/' separators. <c>bruno.json</c> names it, <c>collection.bru</c> and each
    /// <c>folder.bru</c> carry auth a request may inherit, and <c>environments/*.bru</c> are its
    /// environments.</summary>
    public static BrunoImportResult ParseFolder(IReadOnlyList<(string Path, string Text)> files, string fallbackName)
    {
        var warnings = new List<string>();
        string name = fallbackName;
        if (files.FirstOrDefault(f => f.Path.Equals("bruno.json", StringComparison.OrdinalIgnoreCase)) is { Text: { } config })
        {
            try
            {
                using var doc = JsonDocument.Parse(config);
                if (doc.RootElement.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String) name = n.GetString()!;
            }
            catch (JsonException) { warnings.Add("bruno.json is not valid JSON; the folder name is used instead."); }
        }
        var root = new CollectionNode { Name = name, IsFolder = true };
        var environments = new List<ApiEnvironment>();

        // What a request inherits, by folder path ("" is the collection itself).
        var folderAuth = new Dictionary<string, List<BruBlock>>(StringComparer.OrdinalIgnoreCase);
        var folderNames = new Dictionary<string, (string Name, int Seq)>(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, text) in files)
        {
            string file = System.IO.Path.GetFileName(path);
            string dir = DirOf(path);
            if (file.Equals("collection.bru", StringComparison.OrdinalIgnoreCase) && dir.Length == 0)
                folderAuth[""] = ParseBru(text);
            else if (file.Equals("folder.bru", StringComparison.OrdinalIgnoreCase))
            {
                var blocks = ParseBru(text);
                folderAuth[dir] = blocks;
                var meta = Block(blocks, "meta");
                folderNames[dir] = (Pair(meta, "name") ?? System.IO.Path.GetFileName(dir),
                                    int.TryParse(Pair(meta, "seq"), out int s) ? s : int.MaxValue);
            }
        }
        var inherited = new Inheritance(warnings);
        var scopes = new Dictionary<string, Scope>(StringComparer.OrdinalIgnoreCase);
        Scope ScopeFor(string dir)
        {
            if (scopes.TryGetValue(dir, out var known)) return known;
            var outer = dir.Length == 0 ? new Scope() : ScopeFor(DirOf(dir));
            if (!folderAuth.TryGetValue(dir, out var own)) return scopes[dir] = outer;
            string owner = dir.Length == 0 ? "the collection" : $"folder '{(folderNames.TryGetValue(dir, out var named) ? named.Name : dir)}'";
            foreach (var b in own.Where(IsProgram)) warnings.Add($"{owner}: its {b.Name} block is JavaScript and was not imported.");
            if (Block(own, "docs") is { Text: { } docs } && docs.Trim().Length > 0) inherited.Docs++;
            return scopes[dir] = inherited.Open(outer, owner, dir.Length == 0, Block(own, "headers")?.Pairs, Block(own, "vars:pre-request")?.Pairs,
                Block(own, "vars:post-response")?.Pairs);
        }

        var folders = new Dictionary<string, CollectionNode>(StringComparer.OrdinalIgnoreCase) { [""] = root };
        var order = new Dictionary<CollectionNode, int>();
        CollectionNode FolderFor(string dir)
        {
            if (folders.TryGetValue(dir, out var existing)) return existing;
            var parent = FolderFor(DirOf(dir));
            var (folderName, seq) = folderNames.TryGetValue(dir, out var named) ? named : (System.IO.Path.GetFileName(dir), int.MaxValue);
            var node = new CollectionNode { Name = folderName, IsFolder = true };
            parent.Children.Add(node);
            order[node] = seq;
            return folders[dir] = node;
        }

        foreach (var (path, text) in files.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase))
        {
            if (!path.EndsWith(".bru", StringComparison.OrdinalIgnoreCase)) continue;
            string file = System.IO.Path.GetFileName(path);
            string dir = DirOf(path);
            if (dir.Equals("environments", StringComparison.OrdinalIgnoreCase))
            {
                if (EnvironmentFrom(System.IO.Path.GetFileNameWithoutExtension(file), ParseBru(text), warnings) is { } env) environments.Add(env);
                continue;
            }
            if (file.Equals("collection.bru", StringComparison.OrdinalIgnoreCase) || file.Equals("folder.bru", StringComparison.OrdinalIgnoreCase))
                continue;

            var blocks = ParseBru(text);
            var meta = Block(blocks, "meta");
            string requestName = Pair(meta, "name") ?? System.IO.Path.GetFileNameWithoutExtension(file);
            if (Pair(meta, "type") is { } type && type is not ("http" or "graphql"))
            {
                warnings.Add($"'{requestName}': a Bruno '{type}' request has no equivalent here and was not imported.");
                continue;
            }
            var model = FromBru(requestName, blocks, dir, folderAuth, warnings);
            if (model is null) continue;
            if (Block(blocks, "docs") is { Text: { } docs } && docs.Trim().Length > 0) inherited.Docs++;
            inherited.Give(requestName, model, ScopeFor(dir), Block(blocks, "vars:pre-request")?.Pairs);
            var node = new CollectionNode { Name = requestName, IsFolder = false, Request = model };
            FolderFor(dir).Children.Add(node);
            order[node] = int.TryParse(Pair(meta, "seq"), out int seq) ? seq : int.MaxValue;
        }

        SortBySeq(root, order);
        inherited.FillVariables(environments);
        ImportText.AddScheme(root);
        return new BrunoImportResult(root, environments, warnings);
    }

    /// <summary>One <c>.bru</c> request file on its own, in a folder named after it.</summary>
    public static BrunoImportResult ParseFile(string text, string fallbackName) =>
        ParseFolder(new[] { (fallbackName + ".bru", text) }, fallbackName);

    /// <summary>What the requests of one folder inherit: the headers, and the variables of the folders. The
    /// collection's own variables are apart, since an environment's come before them.</summary>
    private sealed class Scope
    {
        public List<HeaderRow> Headers = new();
        public Dictionary<string, string> Variables = new(StringComparer.Ordinal);
    }

    /// <summary>Hands the collection's and folders' headers and variables down to the requests. The
    /// variables wait until every request and environment is read: which of them can be filled in depends
    /// on what an environment sets and a response captures.</summary>
    private sealed class Inheritance(List<string> warnings)
    {
        private readonly Dictionary<string, string> _collection = new(StringComparer.Ordinal);
        private readonly List<Pending> _requests = new();
        private readonly List<string> _names = new();
        public int Docs;

        /// <summary>A request with the variables it can use. A class: a list of tuples costs the released exe
        /// 25 KB of its own code.</summary>
        private sealed class Pending(string name, RequestModel model, Dictionary<string, string> variables)
        {
            public string Name => name;
            public RequestModel Model => model;
            public Dictionary<string, string> Variables => variables;
        }

        private void Note(string name) { if (!_names.Contains(name)) _names.Add(name); }

        public Scope Open(Scope outer, string owner, bool collection, List<(string Key, string Value, bool Enabled)>? headers,
            List<(string Key, string Value, bool Enabled)>? variables, List<(string Key, string Value, bool Enabled)>? captures)
        {
            var scope = new Scope { Headers = outer.Headers.ToList(), Variables = new(outer.Variables, StringComparer.Ordinal) };
            foreach (var (k, v, on) in headers ?? new())
            {
                if (!on) continue;
                scope.Headers.RemoveAll(h => h.Name.Equals(k, StringComparison.OrdinalIgnoreCase));
                scope.Headers.Add(new HeaderRow { Name = k, Value = v });
            }
            foreach (var (k, v, on) in variables ?? new())
            {
                if (!on) continue;
                (collection ? _collection : scope.Variables)[k] = v;
                if (!collection) Note(k);
            }
            if (captures?.Where(c => c.Enabled).Select(c => c.Key).ToList() is { Count: > 0 } names)
                warnings.Add($"{owner}: its post-response variables ({ImportText.Listed(names)}) were not imported. Capture them in the request that returns them.");
            return scope;
        }

        public void Give(string name, RequestModel model, Scope scope, List<(string Key, string Value, bool Enabled)>? variables)
        {
            foreach (var h in scope.Headers)
                if (!model.Headers.Any(own => own.Enabled && own.Name.Equals(h.Name, StringComparison.OrdinalIgnoreCase)))
                    model.Headers.Add(new HeaderRow { Name = h.Name, Value = h.Value });
            // The body's mode gives a request its type only when no header names one.
            if (model.Body is not null) model.ContentType = ImportText.ContentTypeOf(model, model.ContentType);
            var own = new Dictionary<string, string>(scope.Variables, StringComparer.Ordinal);
            foreach (var (k, v, on) in variables ?? new())
                if (on) { own[k] = v; Note(k); }
            _requests.Add(new(name, model, own));
        }

        public void FillVariables(List<ApiEnvironment> environments)
        {
            // A value that a response sets comes before all of these, and only the token can take it.
            var captured = _requests.SelectMany(r => r.Model.Captures).Where(c => c.Enabled).Select(c => c.Variable).ToHashSet(StringComparer.Ordinal);
            var set = environments.SelectMany(e => e.Variables).Select(v => v.Key).ToHashSet(StringComparer.Ordinal);
            var filled = new Dictionary<string, string>(StringComparer.Ordinal);
            var moved = new List<string>();
            var lost = new List<string>();
            foreach (var (name, value) in _collection)
            {
                if (!set.Contains(name) && !captured.Contains(name)) { filled[name] = value; Note(name); continue; }
                foreach (var env in environments)
                    if (!env.Variables.Any(v => v.Key == name)) env.Variables.Add(new Variable { Key = name, Value = value });
                (environments.Count > 0 ? moved : lost).Add(name);
            }
            foreach (string name in captured)
                if (_requests.Any(r => r.Variables.TryGetValue(name, out var value) && value.Length > 0)) lost.Add(name);

            var forEnvironments = Expanded(filled);
            foreach (var env in environments)
            {
                foreach (var v in env.Variables) v.Value = ImportText.Fill(v.Value, forEnvironments);
                ImportText.Expand(env, warnings);
            }
            foreach (var request in _requests)
            {
                var values = new Dictionary<string, string>(filled, StringComparer.Ordinal);
                foreach (var (k, v) in request.Variables)
                    if (!captured.Contains(k)) values[k] = v;
                ImportText.Fill(request.Model, Expanded(values));
                ImportText.WarnOfMadeUpValues(request.Name, request.Model, warnings);
            }
            if (_names.Where(n => !captured.Contains(n)).ToList() is { Count: > 0 } names)
                warnings.Add($"Variables of the collection, its folders and its requests ({ImportText.Listed(names)}) are filled in where a request uses them: " +
                             "a workspace keeps variables in environments only.");
            if (moved.Count > 0)
                warnings.Add($"Variables of the collection that an environment or a response sets too ({ImportText.Listed(moved)}) are in the environments. Run with --env to use them.");
            if (lost.Distinct().ToList() is { Count: > 0 } starts)
                warnings.Add($"The starting value of {ImportText.Listed(starts)} was not imported: a request captures it from its response.");
            if (Docs > 0) warnings.Add($"The docs of {Docs} request(s) and folder(s) were not imported.");
        }

        private static Dictionary<string, string> Expanded(Dictionary<string, string> values)
        {
            var variables = values.Select(v => new Variable { Key = v.Key, Value = v.Value }).ToList();
            ImportText.Expand(variables);
            return variables.ToDictionary(v => v.Key, v => v.Value, StringComparer.Ordinal);
        }
    }

    private static bool IsProgram(BruBlock b) =>
        (b.Name.StartsWith("script", StringComparison.Ordinal) || b.Name == "tests") && !string.IsNullOrWhiteSpace(b.Text);

    /// <summary>The query as Bruno sends it: a value goes out as typed, so one that is percent-encoded
    /// already is taken back to what it says. With "encode URL" on, Bruno encodes what is typed.</summary>
    private static void AddQuery(RequestModel model, List<(string Key, string Value, bool Enabled)> rows, bool encodes, string url)
    {
        // A row cannot say that a name has no '=', as in ?wsdl; the address, which is what Bruno sends, does.
        bool inAddress = QueryString.HasBareName(QueryString.Split(url).Query);
        if (inAddress) SplitQuery(model, url);
        else if (!encodes) { ImportText.AddQuery(model, rows!, plusIsSpace: true); return; }
        foreach (var (key, value, enabled) in rows)
            if (!inAddress || !enabled) model.QueryParams.Add(new ParamRow { Key = key, Value = value, Enabled = enabled });
    }

    /// <summary>A request without a list of parameters has them in its address only.</summary>
    private static void SplitQuery(RequestModel model, string url)
    {
        (model.Path, var query) = RequestUrl.SplitForEditing(url);
        foreach (var kv in query) model.QueryParams.Add(new ParamRow { Key = kv.Key, Value = kv.Value });
    }

    private static void SortBySeq(CollectionNode folder, Dictionary<CollectionNode, int> order)
    {
        var sorted = folder.Children.OrderBy(c => order.TryGetValue(c, out int s) ? s : int.MaxValue).ToList();   // stable
        folder.Children.Clear();
        foreach (var c in sorted)
        {
            folder.Children.Add(c);
            if (c.IsFolder) SortBySeq(c, order);
        }
    }

    private static string DirOf(string path)
    {
        int slash = path.Replace('\\', '/').LastIndexOf('/');
        return slash < 0 ? "" : path.Replace('\\', '/')[..slash];
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static BruBlock? Block(List<BruBlock> blocks, string name) =>
        blocks.FirstOrDefault(b => b.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string? Pair(BruBlock? block, string key) =>
        block?.Pairs.Where(p => p.Enabled && p.Key.Equals(key, StringComparison.OrdinalIgnoreCase)).Select(p => p.Value).FirstOrDefault();

    private static RequestModel? FromBru(string name, List<BruBlock> blocks, string dir,
        Dictionary<string, List<BruBlock>> folderAuth, List<string> warnings)
    {
        var methodBlock = blocks.FirstOrDefault(b => Methods.Contains(b.Name));
        if (methodBlock is null)
        {
            warnings.Add($"'{name}': no method block (get {{ … }}, post {{ … }}); not imported.");
            return null;
        }
        var model = new RequestModel { Method = methodBlock.Name.ToUpperInvariant() };
        string url = Pair(methodBlock, "url") ?? "";
        if (Block(blocks, "params:path") is { Pairs.Count: > 0 } pathParams)
            url = ImportText.FillPath(url, wanted => Pair(pathParams, wanted), inParentheses: true);
        int q = url.IndexOf('?');
        model.Path = q < 0 ? url : url[..q];
        var settings = Block(blocks, "settings");
        if (Pair(settings, "followRedirects") == "false") model.Transport.FollowRedirects = false;

        var query = Block(blocks, "params:query") ?? Block(blocks, "query");
        if (query is not null)
            AddQuery(model, query.Pairs, encodes: Pair(settings, "encodeUrl") == "true", url);
        else if (q >= 0) SplitQuery(model, url);

        if (Block(blocks, "headers") is { } headers)
            foreach (var (k, v, on) in headers.Pairs) model.Headers.Add(new HeaderRow { Name = k, Value = v, Enabled = on });

        ApplyBody(name, Pair(methodBlock, "body") ?? "none", mode => Block(blocks, "body:" + mode), model, warnings);

        // Auth: the request's own, or — "inherit" — the nearest folder's, then the collection's.
        // No auth line at all leaves this product's default (Auto); Bruno itself writes "none".
        string authMode = Pair(methodBlock, "auth") ?? "";
        var authBlocks = blocks;
        if (authMode == "inherit")
        {
            authMode = "none";
            for (string d = dir; ; d = DirOf(d))
            {
                if (folderAuth.TryGetValue(d, out var inherited) && Pair(Block(inherited, "auth"), "mode") is { } m && m != "inherit")
                {
                    authMode = m;
                    authBlocks = inherited;
                    break;
                }
                if (d.Length == 0) break;
            }
        }
        if (authMode.Length > 0)
            ApplyAuth(name, authMode, key => Block(authBlocks, "auth:" + key) is { } b ? (field => Pair(b, field)) : null, model, warnings);

        if (Block(blocks, "assert") is { } asserts)
            foreach (var (k, v, on) in asserts.Pairs)
                if (Assertion(k, v) is { } rule) { rule.Enabled = on; model.Assertions.Add(rule); }
                else warnings.Add($"'{name}': assertion '{k}: {v}' has no equivalent here and was not imported.");

        if (Block(blocks, "vars:post-response") is { } post)
            foreach (var (k, v, on) in post.Pairs)
                if (Capture(k, v) is { } capture) { capture.Enabled = on; model.Captures.Add(capture); }
                else warnings.Add($"'{name}': post-response variable '{k}' is an expression, not a path, and was not imported.");

        foreach (var b in blocks.Where(IsProgram))
            warnings.Add($"'{name}': its {b.Name} block is JavaScript and was not imported.");
        return model;
    }

    // ------------------------------------------------------------------ shared mapping

    /// <summary>A body by Bruno's mode name; <paramref name="block"/> finds the body block for a mode.</summary>
    private static void ApplyBody(string name, string mode, Func<string, BruBlock?> block, RequestModel model, List<string> warnings)
    {
        switch (mode)
        {
            case "none": return;
            case "json": SetText(block("json")?.Text, "application/json"); return;
            case "text": SetText(block("text")?.Text, "text/plain"); return;
            case "xml": SetText(block("xml")?.Text, "application/xml"); return;
            case "sparql": SetText(block("sparql")?.Text, "application/sparql-query"); return;
            case "graphql":
            {
                string queryText = block("graphql")?.Text ?? "";
                string? vars = block("graphql:vars")?.Text;
                JsonDocument? varsDoc = null;
                if (!string.IsNullOrWhiteSpace(vars))
                {
                    try { varsDoc = JsonDocument.Parse(vars); }
                    catch (JsonException) { warnings.Add($"'{name}': GraphQL variables are not valid JSON and were left out."); }
                }
                using (varsDoc)
                {
                    using var ms = new MemoryStream();
                    using (var w = new Utf8JsonWriter(ms))
                    {
                        w.WriteStartObject();
                        w.WriteString("query", queryText);
                        if (varsDoc is not null)
                        {
                            w.WritePropertyName("variables");
                            varsDoc.RootElement.WriteTo(w);
                        }
                        w.WriteEndObject();
                    }
                    SetText(Encoding.UTF8.GetString(ms.ToArray()), "application/json");
                }
                return;
            }
            case "formUrlEncoded" or "form-urlencoded":
            {
                var pairs = block("form-urlencoded")?.Pairs ?? new();
                model.Body = string.Join("&", pairs.Where(p => p.Enabled).Select(p =>
                    VariableResolver.EscapeOutsideTokens(p.Key, Uri.EscapeDataString) + "=" +
                    VariableResolver.EscapeOutsideTokens(p.Value, Uri.EscapeDataString)));
                model.ContentType = "application/x-www-form-urlencoded";
                return;
            }
            case "multipartForm" or "multipart-form":
            {
                model.IsMultipart = true;
                foreach (var (k, written, on) in block("multipart-form")?.Pairs ?? new())
                {
                    // The part's type stands behind its value: {"a":1} @contentType(application/json)
                    const string typeMark = "@contentType(";
                    string v = written;
                    string? type = null;
                    int at = v.EndsWith(')') ? v.LastIndexOf(typeMark, StringComparison.Ordinal) : -1;
                    if (at == 0 || at > 0 && (char.IsWhiteSpace(v[at - 1]) || v[at - 1] == ')'))
                    {
                        type = v[(at + typeMark.Length)..^1].Trim();
                        v = v[..at].TrimEnd();
                    }
                    bool isFile = v.StartsWith("@file(", StringComparison.Ordinal);
                    if (isFile) warnings.Add($"'{name}': file part '{k}' imported disabled — set its path before sending.");
                    // One field can name several files; each is a part of its own.
                    foreach (string value in isFile ? (v.EndsWith(')') ? v[6..^1] : v[6..]).Split('|') : [v])
                        model.FormParts.Add(new FormPart
                        {
                            Name = k, IsFile = isFile, Enabled = on && !isFile,
                            Value = value, ContentType = type is { Length: > 0 } ? type : null
                        });
                }
                return;
            }
            default:
                warnings.Add($"'{name}': body mode '{mode}' is not supported — the request imported without a body.");
                return;
        }

        void SetText(string? text, string type)
        {
            if (text is null) return;
            model.Body = text;
            model.ContentType = type;
        }
    }

    /// <summary>Auth by Bruno's mode name; <paramref name="section"/> gives the fields of a mode's
    /// block (null when the file has none).</summary>
    private static void ApplyAuth(string name, string mode, Func<string, Func<string, string?>?> section, RequestModel model, List<string> warnings)
    {
        string F(string key, string field) => section(key)?.Invoke(field) ?? "";
        switch (mode)
        {
            case "none":
                model.AuthType = "None";
                break;
            case "bearer":
                model.AuthType = "Bearer";
                model.AuthSecret = F("bearer", "token");
                break;
            case "basic":
                model.AuthType = "Basic";
                model.AuthUser = F("basic", "username");
                model.AuthSecret = F("basic", "password");
                break;
            case "digest":
                model.AuthType = "Digest";
                model.AuthUser = F("digest", "username");
                model.AuthSecret = F("digest", "password");
                break;
            case "ntlm":
            {
                model.AuthType = "Windows";
                string domain = F("ntlm", "domain");
                string user = F("ntlm", "username");
                model.AuthUser = domain.Length > 0 ? domain + "\\" + user : user;
                model.AuthSecret = F("ntlm", "password");
                break;
            }
            case "awsv4":
            {
                model.AuthType = "AwsSigV4";
                model.AuthUser = F("awsv4", "accessKeyId");
                model.AuthSecret = F("awsv4", "secretAccessKey");
                string region = F("awsv4", "region"), service = F("awsv4", "service");
                model.AuthScope = region.Length == 0 && service.Length == 0 ? null : region + "/" + service;
                if (F("awsv4", "sessionToken") is { Length: > 0 } token)
                    model.Headers.Add(new HeaderRow { Name = "X-Amz-Security-Token", Value = token });
                if (F("awsv4", "profileName").Length > 0)
                    warnings.Add($"'{name}': an AWS profile name is not read; give the keys themselves.");
                break;
            }
            case "apikey":
            {
                string key = F("apikey", "key"), value = F("apikey", "value");
                if (F("apikey", "placement").Equals("queryparams", StringComparison.OrdinalIgnoreCase))
                    model.QueryParams.Add(new ParamRow { Key = key, Value = value });
                else
                    model.Headers.Add(new HeaderRow { Name = key, Value = value });
                break;
            }
            default:
                model.AuthType = "None";
                warnings.Add($"'{name}': auth mode '{mode}' is not supported — the request imported without auth.");
                break;
        }
    }

    /// <summary>Bruno's <c>res.status: eq 200</c> and friends, where this product has the same check.</summary>
    internal static AssertionRule? Assertion(string subject, string expression)
    {
        string expr = expression.Trim();
        int space = expr.IndexOf(' ');
        string op = space < 0 ? expr : expr[..space];
        string value = space < 0 ? "" : expr[(space + 1)..].Trim().Trim('"');
        AssertOp? mapped = op switch
        {
            "eq" => AssertOp.Equals, "neq" => AssertOp.NotEquals,
            "gt" => AssertOp.GreaterThan, "lt" => AssertOp.LessThan,
            "contains" => AssertOp.Contains, "matches" => AssertOp.Matches,
            "isDefined" => AssertOp.Exists, "isUndefined" => AssertOp.NotExists,
            _ => null
        };
        if (mapped is null) return null;
        var rule = new AssertionRule { Op = mapped.Value, Value = value };
        string s = subject.Trim();
        if (s == "res.status") rule.Target = AssertTarget.Status;
        else if (s == "res.responseTime") rule.Target = AssertTarget.Time;
        else if (s.StartsWith("res.headers.", StringComparison.Ordinal) || s.StartsWith("res.headers[", StringComparison.Ordinal))
        {
            rule.Target = AssertTarget.Header;
            rule.Path = s["res.headers".Length..].TrimStart('.').Trim('[', ']', '"', '\'');
        }
        else if (s == "res.body") { rule.Target = rule.Op is AssertOp.Contains or AssertOp.Matches ? AssertTarget.BodyText : AssertTarget.Body; rule.Path = "$"; }
        else if (s.StartsWith("res.body.", StringComparison.Ordinal) || s.StartsWith("res.body[", StringComparison.Ordinal))
        {
            rule.Target = AssertTarget.Body;
            rule.Path = s["res.body".Length..].TrimStart('.');
        }
        else return null;
        if (rule.Target is AssertTarget.Status or AssertTarget.Time && rule.Op is AssertOp.Exists or AssertOp.NotExists) return null;
        return rule;
    }

    /// <summary><c>token: res.body.access_token</c> is a capture; anything that computes is not.</summary>
    internal static CaptureRule? Capture(string variable, string expression)
    {
        string e = expression.Trim();
        if (e.StartsWith("res.body.", StringComparison.Ordinal) && e[9..].All(c => char.IsLetterOrDigit(c) || c is '_' or '.' or '[' or ']' or '-'))
            return new CaptureRule { Variable = variable, Source = CaptureSource.Body, Path = e[9..] };
        if (e.StartsWith("res.headers.", StringComparison.Ordinal) && e[12..].All(c => char.IsLetterOrDigit(c) || c is '-' or '_'))
            return new CaptureRule { Variable = variable, Source = CaptureSource.Header, Path = e[12..] };
        if (e.StartsWith("res(\"", StringComparison.Ordinal) && e.EndsWith("\")", StringComparison.Ordinal))
            return new CaptureRule { Variable = variable, Source = CaptureSource.Body, Path = e[5..^2] };
        return null;
    }

    private static ApiEnvironment? EnvironmentFrom(string name, List<BruBlock> blocks, List<string> warnings)
    {
        var env = new ApiEnvironment { Name = name };
        if (Block(blocks, "vars") is { } vars)
            foreach (var (k, v, on) in vars.Pairs)
                if (on) env.Variables.Add(new Variable { Key = k, Value = v });
        if (Block(blocks, "vars:secret") is { } secrets && secrets.Pairs.Count > 0)
        {
            foreach (var (k, _, _) in secrets.Pairs) env.Variables.Add(new Variable { Key = k, Value = "", Secret = true });
            warnings.Add($"environment '{name}': Bruno keeps secret values out of its files, so {secrets.Pairs.Count} secret variable(s) came across empty — fill them in.");
        }
        return env.Variables.Count > 0 ? env : null;
    }

    // ------------------------------------------------------------------ the JSON export

    /// <summary>Bruno's Export Collection JSON (<c>{"name", "version", "items": […]}</c>).</summary>
    public static BrunoImportResult ParseJson(string json)
    {
        var root = ImportText.ParseJson(json);
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
            throw new FormatException("Not a Bruno collection export: expected an object with an 'items' array.");

        var warnings = new List<string>();
        var rootNode = new CollectionNode { Name = Str(root, "name") ?? "Bruno import", IsFolder = true };
        var defaults = Defaults(root);
        var inherited = new Inheritance(warnings);
        AddItems(items, rootNode, Member(defaults, "auth"), Open(inherited, new Scope(), "the collection", true, defaults, warnings), inherited, warnings);

        var environments = new List<ApiEnvironment>();
        if (root.TryGetProperty("environments", out var envs) && envs.ValueKind == JsonValueKind.Array)
            foreach (var e in envs.EnumerateArray())
            {
                var env = new ApiEnvironment { Name = Str(e, "name") ?? "Bruno" };
                if (e.TryGetProperty("variables", out var vars) && vars.ValueKind == JsonValueKind.Array)
                    foreach (var v in vars.EnumerateArray())
                        if (Bool(v, "enabled") != false)
                            env.Variables.Add(new Variable { Key = Str(v, "name") ?? "", Value = ImportText.Text(v, "value") ?? "", Secret = Bool(v, "secret") == true });
                if (env.Variables.Count > 0) environments.Add(env);
            }
        inherited.FillVariables(environments);
        ImportText.AddScheme(rootNode);
        return new BrunoImportResult(rootNode, environments, warnings);
    }

    /// <summary>What a collection or folder of the export sets for its requests: <c>root.request</c>.</summary>
    private static JsonElement Defaults(JsonElement owner) => Member(Member(owner, "root"), "request");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static JsonElement Member(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) ? v : default;

    private static Scope Open(Inheritance inherited, Scope outer, string owner, bool collection, JsonElement defaults, List<string> warnings)
    {
        WarnOfPrograms(owner, defaults, warnings);
        var variables = Member(defaults, "vars");
        return inherited.Open(outer, owner, collection, Pairs(defaults, "headers"), Pairs(variables, "req"), Pairs(variables, "res"));
    }

    private static void WarnOfPrograms(string owner, JsonElement request, List<string> warnings)
    {
        if (request.ValueKind != JsonValueKind.Object) return;
        if (request.TryGetProperty("script", out var script) && script.ValueKind == JsonValueKind.Object &&
            script.EnumerateObject().Any(p => p.Value.ValueKind == JsonValueKind.String && p.Value.GetString()!.Trim().Length > 0))
            warnings.Add($"{owner}: its scripts are JavaScript and were not imported.");
        if (Str(request, "tests") is { Length: > 0 } tests && tests.Trim().Length > 0)
            warnings.Add($"{owner}: its tests are JavaScript and were not imported.");
    }

    private static void AddItems(JsonElement items, CollectionNode into, JsonElement inheritedAuth, Scope scope, Inheritance inherited, List<string> warnings)
    {
        var ordered = items.EnumerateArray().Where(i => i.ValueKind == JsonValueKind.Object)
            .OrderBy(x => x.TryGetProperty("seq", out var s) && s.TryGetInt32(out int n) ? n : int.MaxValue);   // stable
        foreach (var item in ordered)
        {
            string type = Str(item, "type") ?? "";
            string name = Str(item, "name") ?? "(unnamed)";
            if (type == "folder")
            {
                var folder = new CollectionNode { Name = name, IsFolder = true };
                var defaults = Defaults(item);
                var folderAuth = Member(defaults, "auth") is var fa && Str(fa, "mode") is { } fm && fm != "inherit" ? fa : inheritedAuth;
                var folderScope = Open(inherited, scope, $"folder '{name}'", false, defaults, warnings);
                if (item.TryGetProperty("items", out var children) && children.ValueKind == JsonValueKind.Array)
                    AddItems(children, folder, folderAuth, folderScope, inherited, warnings);
                into.Children.Add(folder);
                continue;
            }
            if (type is not ("http-request" or "graphql-request" or "http" or "graphql"))
            {
                warnings.Add($"'{name}': a Bruno '{type}' item has no equivalent here and was not imported.");
                continue;
            }
            if (!item.TryGetProperty("request", out var req) || req.ValueKind != JsonValueKind.Object) continue;
            // The settings are beside the request in some versions and inside it in others.
            var settings = Member(item, "settings") is { ValueKind: JsonValueKind.Object } beside ? beside : Member(req, "settings");
            var model = FromJson(name, req, inheritedAuth, Bool(settings, "encodeUrl") == true, warnings);
            if (Bool(settings, "followRedirects") == false) model.Transport.FollowRedirects = false;
            if (!string.IsNullOrWhiteSpace(Str(req, "docs"))) inherited.Docs++;
            inherited.Give(name, model, scope, Pairs(Member(req, "vars"), "req"));
            into.Children.Add(new CollectionNode { Name = name, IsFolder = false, Request = model });
        }
    }

    private static RequestModel FromJson(string name, JsonElement req, JsonElement inheritedAuth, bool encodes, List<string> warnings)
    {
        var model = new RequestModel { Method = (Str(req, "method") ?? "GET").ToUpperInvariant() };
        string url = ImportText.FillPath(Str(req, "url") ?? "", wanted => Array(req, "params")
            .Where(p => Str(p, "type") == "path" && Str(p, "name") == wanted).Select(p => ImportText.Text(p, "value")).FirstOrDefault(), inParentheses: true);
        int q = url.IndexOf('?');
        model.Path = q < 0 ? url : url[..q];
        var query = new List<(string Key, string Value, bool Enabled)>();
        foreach (var p in Array(req, "params"))
            if (Str(p, "type") != "path") query.Add((Str(p, "name") ?? "", Str(p, "value") ?? "", Bool(p, "enabled") != false));
        if (query.Count > 0) AddQuery(model, query, encodes, url);
        else if (q >= 0) SplitQuery(model, url);
        foreach (var h in Array(req, "headers"))
            model.Headers.Add(new HeaderRow { Name = Str(h, "name") ?? "", Value = Str(h, "value") ?? "", Enabled = Bool(h, "enabled") != false });

        if (req.TryGetProperty("body", out var body) && body.ValueKind == JsonValueKind.Object)
        {
            string mode = Str(body, "mode") ?? "none";
            ApplyBody(name, mode, m => m switch
            {
                "graphql" => body.TryGetProperty("graphql", out var g) ? new BruBlock(m, new(), Str(g, "query")) : null,
                "graphql:vars" => body.TryGetProperty("graphql", out var g) ? new BruBlock(m, new(), Str(g, "variables")) : null,
                "form-urlencoded" => new BruBlock(m, Pairs(body, "formUrlEncoded"), null),
                "multipart-form" => new BruBlock(m, Array(body, "multipartForm").Select(p =>
                    (Str(p, "name") ?? "", (Str(p, "type") == "file" ? "@file(" + FileValue(p) + ")" : Str(p, "value") ?? "") +
                        (Str(p, "contentType") is { Length: > 0 } partType ? $" @contentType({partType})" : ""), Bool(p, "enabled") != false)).ToList(), null),
                _ => Str(body, m) is { } text ? new BruBlock(m, new(), text) : null
            }, model, warnings);
        }

        var auth = req.TryGetProperty("auth", out var a) && a.ValueKind == JsonValueKind.Object ? a : default;
        if (auth.ValueKind == JsonValueKind.Object && Str(auth, "mode") == "inherit") auth = inheritedAuth;
        if (auth.ValueKind == JsonValueKind.Object)
        {
            var source = auth;
            ApplyAuth(name, Str(source, "mode") ?? "none",
                key => source.TryGetProperty(key, out var s) && s.ValueKind == JsonValueKind.Object ? (field => Str(s, field)) : null,
                model, warnings);
        }

        foreach (var x in Array(req, "assertions"))
            if (Assertion(Str(x, "name") ?? "", Str(x, "value") ?? "") is { } rule) { rule.Enabled = Bool(x, "enabled") != false; model.Assertions.Add(rule); }
            else warnings.Add($"'{name}': assertion '{Str(x, "name")}: {Str(x, "value")}' has no equivalent here and was not imported.");
        if (req.TryGetProperty("vars", out var vars) && vars.ValueKind == JsonValueKind.Object)
            foreach (var v in Array(vars, "res"))
                if (Capture(Str(v, "name") ?? "", Str(v, "value") ?? "") is { } c) { c.Enabled = Bool(v, "enabled") != false; model.Captures.Add(c); }
                else warnings.Add($"'{name}': post-response variable '{Str(v, "name")}' is an expression, not a path, and was not imported.");
        WarnOfPrograms($"'{name}'", req, warnings);
        return model;
    }

    private static string FileValue(JsonElement p) =>
        p.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.Array
            ? string.Join("|", v.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()))
            : Str(p, "value") ?? "";

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static List<(string, string, bool)> Pairs(JsonElement o, string name) =>
        Array(o, name).Select(p => (Str(p, "name") ?? "", Str(p, "value") ?? "", Bool(p, "enabled") != false)).ToList();

    private static IEnumerable<JsonElement> Array(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array
            ? a.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object) : Enumerable.Empty<JsonElement>();

    // These are called dozens of times: inlined, they cost the released exe tens of KB.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static string? Str(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool? Bool(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? v.GetBoolean() : null;
}
