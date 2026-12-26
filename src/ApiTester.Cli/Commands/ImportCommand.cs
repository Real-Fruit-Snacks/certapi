using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class ImportCommand
{
    public static string Help => HelpText.For("import");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? into = args.Value("--into");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        var positionals = args.Positionals();
        if (positionals.Count != 2) throw new CliUsageException(Help);

        // Read now so a workspace that cannot be read fails before the import is parsed (and its
        // secret warnings show). Importing may target a brand-new workspace file, created on save.
        if (workspace is null || WorkspaceStore.Exists(workspace))
            CliWorkspace.Load(workspace, services.LiveStatePath, stderr);

        int added;
        string what;
        // What the import adds, applied when it saves to the workspace as it is then: parsing a large
        // file takes a while, and a save another process made meanwhile is kept.
        var changes = new List<Action<AppState>>();
        void add(CollectionNode node, bool hasVariables = true)
        {
            CheckEnvironmentTokens(node, leaveOut: !hasVariables, stderr);
            changes.Add(s =>
            {
                var siblings = Target(s, into);
                if (node.IsFolder && siblings.Any(n => n.IsFolder && n.Name.Equals(node.Name, StringComparison.OrdinalIgnoreCase)))
                    stderr.WriteLine($"warning: there is a folder named '{node.Name}' already, and commands refuse a name that two folders have. Rename or remove one of them.");
                siblings.Add(node);
            });
        }
        void warn(IEnumerable<string> warnings)
        {
            foreach (var warning in warnings) stderr.WriteLine("warning: " + warning);
        }
        void addEnvironment(ApiEnvironment env) => changes.Add(s =>
        {
            // Merged by name, not duplicated: re-importing the same collection updates the
            // environment it created rather than growing a second copy. What the environment holds
            // besides is the user's own, and so is a value filled in where the file has none.
            var existing = s.Environments.FirstOrDefault(
                e => e.Name.Equals(env.Name, StringComparison.OrdinalIgnoreCase));
            if (existing is null) { s.Environments.Add(env); return; }
            var changed = new List<string>();
            foreach (var incoming in env.Variables)
            {
                var own = existing.Variables.FirstOrDefault(v => v.Key.Trim().Equals(incoming.Key.Trim(), StringComparison.OrdinalIgnoreCase));
                if (own is null) { existing.Variables.Add(incoming); continue; }
                own.Secret |= incoming.Secret;
                if (incoming.Value.Length == 0 || incoming.Value == own.Value) continue;
                if (own.Value.Length > 0) changed.Add(own.Key);
                own.Value = incoming.Value;
            }
            stderr.WriteLine($"Merged into your environment '{existing.Name}'" +
                (changed.Count == 0 ? "." : $"; replaced the value of {string.Join(", ", changed)}."));
        });
        switch (positionals[0].ToLowerInvariant())
        {
            case "curl":
            {
                if (File.Exists(positionals[1]))
                    throw new CliDataException($"'{positionals[1]}' is a file. import curl takes the command itself, quoted as one argument: certapi import curl \"curl https://api.example.com/items\"");
                ParsedRequest parsed;
                try { parsed = CurlParser.Parse(positionals[1], ReadNamedFile); }
                catch (Exception ex) { throw new CliDataException($"Could not parse the curl command: {ex.Message}"); }
                if (!CurlParser.IsRequest(positionals[1], parsed))
                    throw new CliDataException("That is not a curl command with an address to send to. Quote the whole command as one argument: certapi import curl \"curl https://api.example.com/items\"");
                var model = RequestModel.FromParsed(parsed);
                // Without a query: one that stays in the address can hold a token, and a name is shown everywhere.
                var name = string.IsNullOrWhiteSpace(parsed.Name) ? $"{model.Method} {QueryString.Split(model.Path).Path}" : parsed.Name!;
                add(new CollectionNode { Name = name, IsFolder = false, Request = model });
                warn(parsed.Warnings);
                added = 1; what = name;
                break;
            }
            case "openapi":
            {
                string document = ReadInput(positionals[1]);
                ParsedCollection pc;
                try { pc = OpenApiImporter.Parse(document); }
                catch (Exception ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                OpenApiImporter.NameThePathParameters(pc);
                if (OpenApiImporter.NameTheServer(pc) is { } start)
                    warn([$"the document names no server{(start.Trim('/').Length > 0 ? $" beyond '{MarkdownSecrets.RedactUrl(start)}'" : "")}, so the requests start with {OpenApiImporter.ServerVariable}. Give it a value in an environment, or with --var baseUrl=https://…"]);
                var node = CollectionNode.FromParsed(pc);
                add(node, hasVariables: false);
                warn(pc.Warnings);
                added = CountRequests(node); what = node.Name;
                break;
            }
            case "har":
            {
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                Har har;
                try { har = HarReader.ParseFile(positionals[1]); }
                catch (HarFormatException ex) { throw new CliDataException(ex.Message); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new CliDataException($"Could not read HAR file '{positionals[1]}': {ex.Message}"); }
                var pc = new ParsedCollection { Name = Path.GetFileNameWithoutExtension(positionals[1]) };
                int others = 0;
                for (int i = 0; i < har.Log.Entries.Count; i++)
                {
                    if (CassetteCommand.IsOtherScheme(har.Log.Entries[i].Request.Url)) { others++; continue; }
                    var request = HarReader.ToParsedRequest(har.Log.Entries[i]);
                    pc.Requests.Add(request);
                    string? lost = HarReader.MissingBody(har.Log.Entries[i])
                        ?? (request.BodyBytes is null ? null : "it is not text, and a saved request keeps its body as text. certapi run <file.har> sends it as it was recorded");
                    if (lost is not null) warn([$"entry {i + 1}, {request.Method} {MarkdownSecrets.RedactUrl(request.Url)}, is saved without its body: {lost}."]);
                }
                if (others > 0 && pc.Requests.Count == 0) throw new CliDataException("Nothing to import: no entry of the archive has an http(s) address.");
                if (others > 0) warn([others + " entry(ies) not imported: not an http(s) address."]);
                var node = CollectionNode.FromParsed(pc);
                add(node, hasVariables: false);
                added = CountRequests(node); what = node.Name;
                break;
            }
            case "postman":
            {
                PostmanImportResult result;
                try { result = PostmanImport.Parse(ReadInput(positionals[1])); }
                catch (FormatException ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                add(result.Root);
                if (result.Variables is { } env)
                {
                    addEnvironment(env);
                    stderr.WriteLine($"Imported environment '{env.Name}' ({env.Variables.Count} variable{(env.Variables.Count == 1 ? "" : "s")}).");
                }
                warn(result.Warnings);
                added = CountRequests(result.Root); what = result.Root.Name;
                break;
            }
            case "insomnia":
            {
                InsomniaImportResult result;
                try { result = InsomniaImport.Parse(ReadInput(positionals[1])); }
                catch (FormatException ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                add(result.Root);
                foreach (var env in result.Environments)
                {
                    addEnvironment(env);
                    stderr.WriteLine($"Imported environment '{env.Name}' ({env.Variables.Count} variable{(env.Variables.Count == 1 ? "" : "s")}).");
                }
                warn(result.Warnings);
                added = CountRequests(result.Root); what = result.Root.Name;
                break;
            }
            case "bruno":
            {
                BrunoImportResult result;
                try { result = ReadBruno(positionals[1]); }
                catch (FormatException ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                add(result.Root);
                foreach (var env in result.Environments)
                {
                    addEnvironment(env);
                    stderr.WriteLine($"Imported environment '{env.Name}' ({env.Variables.Count} variable{(env.Variables.Count == 1 ? "" : "s")}).");
                }
                warn(result.Warnings);
                added = CountRequests(result.Root); what = result.Root.Name;
                break;
            }
            case "wsdl":
            {
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                WsdlImportResult result;
                try { result = WsdlImport.Parse(InputFile.ReadXml(positionals[1])); }
                catch (FormatException ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                add(result.Root, hasVariables: false);
                warn(result.Warnings);
                added = CountRequests(result.Root); what = result.Root.Name;
                break;
            }
            case "http":
            {
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                ParsedCollection pc;
                // As the editors that run such files do: a file a request names is looked for beside it.
                // One elsewhere on this machine is not for a file that came from someone else to send.
                string folder = Path.GetDirectoryName(Path.GetFullPath(positionals[1])) ?? ".";
                byte[]? ReadBeside(string path)
                {
                    try { path = Path.GetFullPath(Path.Combine(folder, path)); }
                    catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException) { return null; }
                    return path.StartsWith(Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar,
                        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal) ? ReadNamedFile(path) : null;
                }
                try
                {
                    pc = HttpFileImporter.Parse(InputFile.ReadText(positionals[1]), Path.GetFileNameWithoutExtension(positionals[1]), ReadBeside);
                }
                catch (FormatException ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                var node = CollectionNode.FromParsed(pc);
                add(node);
                warn(pc.Warnings);
                added = CountRequests(node); what = node.Name;
                break;
            }
            default: throw new CliUsageException(Help);
        }

        CliWorkspace.Update(workspace, services.LiveStatePath, fresh =>
        {
            foreach (var change in changes) change(fresh);
        }, stderr, createIfMissing: workspace is not null);
        stderr.WriteLine($"Imported {added} request{(added == 1 ? "" : "s")} ({what}) into {(workspace is null ? "the live workspace" : workspace)}.");
        return ExitCodes.Ok;
    }

    private static string ReadInput(string path) =>
        File.Exists(path) ? InputFile.ReadText(path) : throw new CliDataException($"File not found: {path}");

    /// <summary>A file that an imported request names; null when it cannot be read.</summary>
    private static byte[]? ReadNamedFile(string path)
    {
        try { return File.ReadAllBytes(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
    }

    /// <summary>A Bruno collection folder, one .bru file, or Bruno's JSON export.</summary>
    private static BrunoImportResult ReadBruno(string path)
    {
        if (Directory.Exists(path))
        {
            string full = Path.GetFullPath(path);
            var files = new List<(string, string)>();
            foreach (var file in Directory.EnumerateFiles(full, "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(full, file).Replace('\\', '/');
                // A collection folder is often a git checkout, sometimes with packages for scripts.
                if (relative.Split('/').Any(part => part is "node_modules" or ".git")) continue;
                if (relative.EndsWith(".bru", StringComparison.OrdinalIgnoreCase) || relative.Equals("bruno.json", StringComparison.OrdinalIgnoreCase))
                    files.Add((relative, InputFile.ReadText(file)));
            }
            if (!files.Any(f => f.Item1.EndsWith(".bru", StringComparison.OrdinalIgnoreCase)))
                throw new CliDataException($"'{path}' has no .bru files: give a Bruno collection folder.");
            return BrunoImport.ParseFolder(files, Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar)));
        }
        string text = ReadInput(path);
        return path.EndsWith(".bru", StringComparison.OrdinalIgnoreCase)
            ? BrunoImport.ParseFile(text, Path.GetFileNameWithoutExtension(path))
            : BrunoImport.ParseJson(text);
    }

    /// <summary>Where new nodes go: the collections root, or a root folder found/created by name.</summary>
    private static List<CollectionNode> Target(AppState state, string? into)
    {
        if (into is null) return state.Collections;
        var folder = state.Collections.FirstOrDefault(
            n => n.IsFolder && n.Name.Equals(into, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            folder = new CollectionNode { Name = into, IsFolder = true };
            state.Collections.Add(folder);
        }
        return folder.Children;
    }

    /// <summary>Names the requests that hold an <c>{{env:NAME}}</c>: it is read from the environment of whoever
    /// runs the request, and goes to the host that the imported file names. A person who writes Postman or .http
    /// files may mean that; in a format without such variables it is text that would not stay text, so the
    /// request is left out.</summary>
    internal static void CheckEnvironmentTokens(CollectionNode node, bool leaveOut, TextWriter stderr)
    {
        if (!node.IsFolder) { Uses(node.Name, Texts(node.Request!)); return; }
        if (Uses(node.Name, [node.DefaultBaseUrl], "the address of ") && leaveOut) node.DefaultBaseUrl = null;
        for (int i = 0; i < node.Children.Count; i++)
        {
            var child = node.Children[i];
            if (child.IsFolder) CheckEnvironmentTokens(child, leaveOut, stderr);
            else if (Uses(child.Name, Texts(child.Request!)) && leaveOut) node.Children.RemoveAt(i--);
        }

        bool Uses(string name, List<string?> texts, string what = "")
        {
            var found = VariableResolver.EnvironmentTokens(texts);
            if (found.Count == 0) return false;
            string said = what + "'" + name + (leaveOut ? "' was not imported: it holds " : "' holds ") + string.Join(", ", found) +
                          (leaveOut ? ". Running it would send the value of " : ". Running it sends the value of ") +
                          (found.Count == 1 ? "that environment variable" : "those environment variables") + " to the server.";
            // The names are the file's, and go to a terminal.
            stderr.WriteLine("warning: " + string.Concat(said.Select(ch => char.IsControl(ch) ? '?' : ch)));
            return true;
        }
    }

    /// <summary>The texts of a request in which variables are filled in when it is run.</summary>
    private static List<string?> Texts(RequestModel m)
    {
        List<string?> texts = [m.Method, m.BaseUrl, m.Path, m.Body, m.AuthUser, m.AuthSecret, m.AuthScope];
        foreach (var p in m.QueryParams) texts.AddRange([p.Key, p.Value]);
        foreach (var h in m.Headers) texts.AddRange([h.Name, h.Value]);
        foreach (var f in m.FormParts) texts.AddRange([f.Name, f.Value, f.FileName]);
        // Nothing is filled in in a schema.
        foreach (var a in m.Assertions) if (a.Op != AssertOp.MatchesSchema) texts.AddRange([a.Path, a.Value]);
        return texts;
    }

    private static int CountRequests(CollectionNode n) =>
        n.IsFolder ? n.Children.Sum(CountRequests) : 1;
}
