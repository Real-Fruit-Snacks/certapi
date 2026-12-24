using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class ImportCommand
{
    public static string Help => HelpText.For("import");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? into = args.Value("--into");
        string? workspace = args.Value("--workspace");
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
        void add(CollectionNode node) => changes.Add(s => Target(s, into)(node));
        void warn(IEnumerable<string> warnings)
        {
            foreach (var warning in warnings) stderr.WriteLine("warning: " + warning);
        }
        void addEnvironment(ApiEnvironment env) => changes.Add(s =>
        {
            // Merged by name, not duplicated: re-importing the same collection updates the
            // environment it created rather than growing a second copy.
            var existing = s.Environments.FirstOrDefault(
                e => e.Name.Equals(env.Name, StringComparison.OrdinalIgnoreCase));
            if (existing is not null) s.Environments.Remove(existing);
            s.Environments.Add(env);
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
                var name = string.IsNullOrWhiteSpace(parsed.Name) ? $"{model.Method} {model.Path}" : parsed.Name!;
                add(new CollectionNode { Name = name, IsFolder = false, Request = model });
                warn(parsed.Warnings);
                added = 1; what = name;
                break;
            }
            case "openapi":
            {
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                ParsedCollection pc;
                try { pc = OpenApiImporter.Parse(File.ReadAllText(positionals[1])); }
                catch (Exception ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                if (OpenApiImporter.NameTheServer(pc) is { } start)
                    warn([$"the document names no server{(start.Trim('/').Length > 0 ? $" beyond '{start}'" : "")}, so the requests start with {OpenApiImporter.ServerVariable}. Give it a value in an environment, or with --var baseUrl=https://…"]);
                var node = CollectionNode.FromParsed(pc);
                add(node);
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
                for (int i = 0; i < har.Log.Entries.Count; i++)
                {
                    var request = HarReader.ToParsedRequest(har.Log.Entries[i]);
                    pc.Requests.Add(request);
                    string? lost = HarReader.MissingBody(har.Log.Entries[i])
                        ?? (request.BodyBytes is null ? null : "it is not text, and a saved request keeps its body as text. certapi run <file.har> sends it as it was recorded");
                    if (lost is not null) warn([$"entry {i + 1}, {request.Method} {MarkdownSecrets.RedactUrl(request.Url)}, is saved without its body: {lost}."]);
                }
                var node = CollectionNode.FromParsed(pc);
                add(node);
                added = CountRequests(node); what = node.Name;
                break;
            }
            case "postman":
            {
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                PostmanImportResult result;
                try { result = PostmanImport.Parse(File.ReadAllText(positionals[1])); }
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
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                InsomniaImportResult result;
                try { result = InsomniaImport.Parse(File.ReadAllText(positionals[1])); }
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
                try { result = WsdlImport.Parse(File.ReadAllText(positionals[1])); }
                catch (FormatException ex) { throw new CliDataException($"Could not parse '{positionals[1]}': {ex.Message}"); }
                add(result.Root);
                warn(result.Warnings);
                added = CountRequests(result.Root); what = result.Root.Name;
                break;
            }
            case "http":
            {
                if (!File.Exists(positionals[1])) throw new CliDataException($"File not found: {positionals[1]}");
                ParsedCollection pc;
                // As the editors that run such files do: a file a request names is looked for beside it.
                string folder = Path.GetDirectoryName(Path.GetFullPath(positionals[1])) ?? ".";
                try
                {
                    pc = HttpFileImporter.Parse(File.ReadAllText(positionals[1]), Path.GetFileNameWithoutExtension(positionals[1]),
                        path => ReadNamedFile(Path.Combine(folder, path)));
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
                    files.Add((relative, File.ReadAllText(file)));
            }
            if (!files.Any(f => f.Item1.EndsWith(".bru", StringComparison.OrdinalIgnoreCase)))
                throw new CliDataException($"'{path}' has no .bru files: give a Bruno collection folder.");
            return BrunoImport.ParseFolder(files, Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar)));
        }
        if (!File.Exists(path)) throw new CliDataException($"File not found: {path}");
        string text = File.ReadAllText(path);
        return path.EndsWith(".bru", StringComparison.OrdinalIgnoreCase)
            ? BrunoImport.ParseFile(text, Path.GetFileNameWithoutExtension(path))
            : BrunoImport.ParseJson(text);
    }

    /// <summary>Where new nodes go: the collections root, or a root folder found/created by name.</summary>
    private static Action<CollectionNode> Target(AppState state, string? into)
    {
        if (into is null) return n => state.Collections.Add(n);
        var folder = state.Collections.FirstOrDefault(
            n => n.IsFolder && n.Name.Equals(into, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            folder = new CollectionNode { Name = into, IsFolder = true };
            state.Collections.Add(folder);
        }
        return n => folder.Children.Add(n);
    }

    private static int CountRequests(CollectionNode n) =>
        n.IsFolder ? n.Children.Sum(CountRequests) : 1;
}
