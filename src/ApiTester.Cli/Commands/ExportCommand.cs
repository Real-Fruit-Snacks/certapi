using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class ExportCommand
{
    public static string Help => HelpText.For("export");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? fromHar = args.Value("--from-har");
        string? fromOpenApi = args.Value("--from-openapi");
        string? fromCassette = args.Value("--from-cassette");
        string? fromBin = args.Value("--from-bin");
        string? protoPackage = args.Value("--package");
        string? protoMessage = args.Value("--message");
        string? host = args.Value("--host");
        bool noTemplateIds = args.Flag("--no-template-ids");
        bool includeSecrets = args.Flag("--include-secrets");
        string? typedWorkspace = args.Value("--workspace");
        string? workspace = typedWorkspace ?? services.Profile?.Workspace;
        string? envName = args.Value("--env");
        string? into = args.Value("--into");
        bool index = args.Flag("--index");
        string? outFile = args.Value("-o", "--output");
        var positionals = args.Positionals();
        if (positionals.Count == 0) throw new CliUsageException(Help);
        string kind = positionals[0].ToLowerInvariant();
        if (kind == "code")
        {
            if (positionals.Count != 3) throw new CliUsageException(Help);
            if (fromHar is not null || fromOpenApi is not null || fromCassette is not null ||
                fromBin is not null || protoPackage is not null || protoMessage is not null ||
                host is not null || noTemplateIds || includeSecrets || into is not null || index)
                throw new CliUsageException("Those options do not apply to 'export code'.");
            var codeState = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
            return ExportCode(codeState, positionals[1], positionals[2], envName, outFile, stdout, stderr);
        }
        if (kind == "sdk")
        {
            if (positionals.Count != 2) throw new CliUsageException(Help);
            if (envName is not null || typedWorkspace is not null || includeSecrets || into is not null || index || noTemplateIds ||
                fromBin is not null || protoPackage is not null || protoMessage is not null)
                throw new CliUsageException("Those options do not apply to 'export sdk'.");
            return ExportSdk(positionals[1], fromOpenApi, fromHar, fromCassette, host, outFile, stdout, stderr);
        }
        if (kind == "proto")
        {
            if (positionals.Count != 1) throw new CliUsageException(Help);
            if (envName is not null || typedWorkspace is not null || includeSecrets || into is not null || index || noTemplateIds ||
                fromOpenApi is not null)
                throw new CliUsageException("Those options do not apply to 'export proto'.");
            return ExportProto(fromHar, fromCassette, fromBin, protoPackage, protoMessage, host, outFile, stdout, stderr);
        }
        if (fromOpenApi is not null || fromCassette is not null || fromBin is not null ||
            protoPackage is not null || protoMessage is not null)
            throw new CliUsageException("--from-openapi, --from-cassette, --from-bin, --package, and --message only apply to 'export sdk' or 'export proto'.");
        if (envName is not null)
            throw new CliUsageException("--env only applies to 'export code'.");
        if (positionals.Count is < 1 or > 2 || outFile is null) throw new CliUsageException(Help);

        if (includeSecrets && (fromHar is not null || kind is not ("workspace" or "markdown")))
            throw new CliUsageException(
                "--include-secrets only applies to 'export workspace' and 'export markdown'.");
        if ((into is not null || index) && kind != "markdown")
            throw new CliUsageException("--into and --index only apply to 'export markdown'.");

        if (fromHar is not null)
        {
            if (kind != "openapi")
                throw new CliUsageException("--from-har only applies to 'export openapi'.");
            if (positionals.Count != 1)
                throw new CliUsageException("--from-har exports the archive itself, so it takes no folder name.");
            return ExportOpenApiFromHar(fromHar, outFile, host, templateIds: !noTemplateIds, stderr);
        }
        if (host is not null || noTemplateIds)
            throw new CliUsageException("--host and --no-template-ids only apply together with --from-har.");

        if (CliWorkspace.SameFile(outFile, workspace ?? services.LiveStatePath))
            throw new CliDataException($"-o {outFile} is the workspace that is being exported. Nothing was written; name another file.");
        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);

        switch (kind)
        {
            case "openapi":
            {
                CollectionNode wrapper;
                if (positionals.Count == 2)
                {
                    var named = state.Collections.Where(n =>
                        n.IsFolder && n.Name.Equals(positionals[1], StringComparison.OrdinalIgnoreCase)).ToList();
                    if (named.Count == 0) throw new CliDataException($"No folder named '{positionals[1]}' at the collections root.");
                    if (named.Count > 1) throw new CliDataException($"'{positionals[1]}' is ambiguous: more than one folder at the collections root has that name.");
                    wrapper = named[0];
                }
                else
                {
                    wrapper = new CollectionNode { Name = "API collection", IsFolder = true };
                    foreach (var n in state.Collections) wrapper.Children.Add(n);
                }
                var pc = wrapper.ToParsed();
                if (pc.Requests.Count == 0 && pc.Folders.Count == 0)
                    throw new CliDataException("Nothing to export — no saved requests found.");
                var export = OpenApiExporter.Export(pc);
                File.WriteAllText(outFile, export.Json);
                stderr.WriteLine($"Exported OpenAPI to {outFile}.");
                ReportLeftOut(export, "export one folder at a time: certapi export openapi <folder> -o <file>", stderr);
                return ExitCodes.Ok;
            }
            case "workspace":
            {
                if (positionals.Count != 1) throw new CliUsageException(Help);
                if (includeSecrets)
                {
                    var result = state.SaveTo(outFile, SecretProtection.Default, stripWindowGeometry: true);
                    int typed = StateSecrets.Strip(state.SnapshotForSave(stripWindowGeometry: true)).RequestCredentials;
                    stderr.WriteLine($"Workspace exported to {outFile} — it includes auth values and history, so treat it as private. " +
                        "Auth values, secret variables and tokens in it are encrypted for your Windows user, so another user or another machine will not be able to read them." +
                        (typed == 0 ? "" : $" {typed} credential(s) typed into headers, addresses, parameters or bodies are in it as PLAIN TEXT."));
                    CliWorkspace.ReportSaveResult(result, outFile, stderr);
                }
                else
                {
                    var clone = state.SnapshotForSave(stripWindowGeometry: true);
                    var summary = StateSecrets.Strip(clone);
                    var result = clone.SaveTo(outFile);
                    stderr.WriteLine(summary.Any
                        ? $"Workspace exported to {outFile} — stripped {summary.Describe()}. Pass --include-secrets to keep them."
                        : $"Workspace exported to {outFile} — it contained no secrets to strip.");
                    CliWorkspace.ReportSaveResult(result, outFile, stderr);
                }
                return ExitCodes.Ok;
            }
            case "markdown":
            {
                if (positionals.Count != 1) throw new CliUsageException(Help);
                var files = MarkdownExport.Build(state, new MarkdownExportOptions
                {
                    Into = into ?? "certapi",
                    Index = index,
                    IncludeSecrets = includeSecrets,
                });
                if (files.Count == 0)
                    throw new CliDataException("Nothing to export — no saved requests, environments or chains.");

                string baseDir = Path.GetFullPath(outFile);
                string basePrefix = baseDir.EndsWith(Path.DirectorySeparatorChar)
                    ? baseDir
                    : baseDir + Path.DirectorySeparatorChar;
                WikiCommand.AssertNoReparsePointAncestors(baseDir);

                var resolvedWrites = new Dictionary<string, (string ParentDir, string Content)>(files.Count, StringComparer.OrdinalIgnoreCase);
                var checkedDirs = new HashSet<string>(StringComparer.Ordinal);
                foreach (var file in files)
                {
                    // The builder returns forward-slash relative paths; validate containment and every
                    // ancestor directory against symlinks/junctions before writing a single note.
                    string fullPath = Path.GetFullPath(Path.Combine(baseDir, file.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
                    if (!fullPath.StartsWith(basePrefix, StringComparison.OrdinalIgnoreCase))
                        throw new CliDataException($"Refusing to write exported note outside '{baseDir}': '{file.RelativePath}'.");
                    string parentDir = Path.GetDirectoryName(fullPath)!;
                    if (checkedDirs.Add(parentDir)) WikiCommand.AssertNoReparsePointAncestors(parentDir);
                    if (WikiCommand.IsReparsePointOrLink(fullPath))
                        throw new CliDataException($"Refusing to overwrite symlink or reparse point '{file.RelativePath}'.");
                    resolvedWrites[fullPath] = (parentDir, file.Content);
                }

                checkedDirs.Clear();   // each folder is checked again, once, just before the first write into it
                foreach (var (fullPath, (parentDir, content)) in resolvedWrites)
                {
                    if (checkedDirs.Add(parentDir))
                    {
                        WikiCommand.AssertNoReparsePointAncestors(parentDir);
                        Directory.CreateDirectory(parentDir);
                    }
                    if (WikiCommand.IsReparsePointOrLink(fullPath))
                        throw new CliDataException($"Refusing to overwrite symlink or reparse point '{fullPath}'.");
                    string tmpPath = Path.Combine(parentDir, $".certapi-md-{Guid.NewGuid():N}.tmp");
                    ExportFiles.WriteText(fullPath, tmpPath, content);
                }

                stderr.WriteLine($"Exported {files.Count} note(s) to {outFile}"
                    + (includeSecrets
                        ? " — WITH secrets. Vaults sync, so treat this folder as private."
                        : " — credential values are redacted; pass --include-secrets to keep them."));
                return ExitCodes.Ok;
            }
            default: throw new CliUsageException(Help);
        }
    }

    private static int ExportOpenApiFromHar(string harFile, string outFile, string? host, bool templateIds, TextWriter stderr)
    {
        if (!File.Exists(harFile)) throw new CliDataException($"No such file: {harFile}");

        Har har;
        try
        {
            har = HarReader.ParseFile(harFile);
        }
        catch (HarFormatException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CliDataException($"Could not read HAR file '{harFile}': {ex.Message}");
        }

        var pc = HarToCollection.Group(har, new HarGroupOptions { Host = host, TemplateIds = templateIds });
        if (CountRequests(pc) == 0)
        {
            string reason = host is not null
                ? $"the --host '{host}' filter matched nothing, and/or every matching entry had a response status of 400 or above (those are skipped)."
                : "every entry had a response status of 400 or above (those are skipped).";
            throw new CliDataException($"Nothing to export from {Path.GetFileName(harFile)} — {reason}");
        }

        var export = OpenApiExporter.Export(pc);
        File.WriteAllText(outFile, export.Json);
        stderr.WriteLine($"Exported {export.Operations} operation(s) from {Path.GetFileName(harFile)} to {outFile}.");
        ReportLeftOut(export, "export one host at a time with --host <h>", stderr);
        return ExitCodes.Ok;
    }

    /// <summary>Names every request the document has no place for. The way out is suggested only where
    /// it is one: a request that shares its method and path with another.</summary>
    private static void ReportLeftOut(OpenApiExport export, string wayOut, TextWriter stderr)
    {
        foreach (var request in export.LeftOut) stderr.WriteLine($"warning: left out {request}.");
        if (export.LeftOut.Any(l => l.Contains(": the document already has ", StringComparison.Ordinal)))
            stderr.WriteLine($"note: an OpenAPI document holds one operation per method and path; to get them all, {wayOut}.");
    }

    private static int ExportCode(
        AppState state, string language, string targetPath, string? envName,
        string? outFile, TextWriter stdout, TextWriter stderr)
    {
        var targets = CliWorkspace.ResolveTargets(state, targetPath, all: false);
        if (targets.Count != 1)
            throw new CliUsageException($"'{targetPath}' matched {targets.Count} saved requests; name one request.");
        var model = targets[0].Node.Request!;
        var vars = CliWorkspace.BuildVars(state, envName, Array.Empty<string>());
        string R(string s) => VariableResolver.Resolve(s, vars).Result;

        string url = model.ExportUrl(vars.Count > 0 ? R : null);
        var headers = new List<KeyValuePair<string, string>>();
        foreach (var h in model.Headers)
            if (h.Enabled && !string.IsNullOrWhiteSpace(h.Name))
                headers.Add(new(R(h.Name.Trim()), R(h.Value ?? "")));
        switch (model.AuthType)
        {
            case "Bearer" when !string.IsNullOrWhiteSpace(model.AuthSecret):
                headers.Add(new("Authorization", "Bearer " + R(model.AuthSecret!.Trim())));
                break;
            case "Basic":
                headers.Add(new("Authorization", "Basic " + Convert.ToBase64String(
                    System.Text.Encoding.UTF8.GetBytes($"{R(model.AuthUser ?? "")}:{R(model.AuthSecret ?? "")}"))));
                break;
        }
        string? body = model.IsMultipart || string.IsNullOrEmpty(model.Body) ? null : R(model.Body!);
        string? contentType = model.ContentType == "(none)" ? "" : model.ContentType;   // "" sends none

        var limits = new List<string>();
        var (signIn, aws, hmac) = SavedAuth.For(model, R, url, out var authProblem);
        if (authProblem is not null) limits.Add($"does not carry the saved auth, which cannot be used as it is ({authProblem.TrimEnd('.')})");
        if (hmac is not null) limits.Add("does not carry the HMAC signature: it is computed anew for every request, by certapi run");
        // What a run adds from the workspace belongs to this machine's sessions, not to the request,
        // so the snippet names it rather than handing a live session on.
        if (model.AuthType == "Auto" && TokenService.AutoAttach(state, url, [.. headers], out _) is not null)
            limits.Add($"does not carry the captured token for {TokenService.HostOf(url)}, which certapi run adds");
        if (CookieService.CookiesFor(state, url).Any())
            limits.Add($"does not carry the captured session cookies for {TokenService.HostOf(url)}, which certapi run adds");

        var codeReq = new CodeRequest(RequestRunner.MethodOf(model.Method, R) ?? model.Method, url, headers, body, model.IgnoreServerCert, model.CertThumbprint, contentType)
        {
            Parts = model.IsMultipart
                ? model.EnabledParts().Select(p => p with { Name = R(p.Name), Value = p.Value is null ? null : R(p.Value) }).ToList()
                : null,
            SignIn = signIn,
            Aws = aws,
            Transport = model.Transport.ToOptions(model.IgnoreServerCert),
            TimeoutSeconds = model.TimeoutSeconds,
            Limits = limits
        };
        CodeSnippet snippet;
        try { snippet = CodeGenerator.Snippet(language, codeReq); }
        catch (ArgumentException ex) { throw new CliUsageException(ex.Message); }
        foreach (var limit in snippet.Limits) stderr.WriteLine($"warning: this {language} snippet {limit}");

        if (outFile is not null)
        {
            // Windows PowerShell 5.1 reads a script without a byte order mark in the machine's own
            // code page, which turns every letter outside ASCII into two others.
            bool mark = language.ToLowerInvariant() is "powershell" or "ps";
            File.WriteAllText(outFile, snippet.Text + "\n", new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: mark));
            stderr.WriteLine($"Exported {language} snippet to {outFile}.");
        }
        else stdout.WriteLine(snippet.Text);
        return ExitCodes.Ok;
    }

    private static int ExportSdk(
        string language, string? fromOpenApi, string? fromHar, string? fromCassette,
        string? host, string? outFile, TextWriter stdout, TextWriter stderr)
    {
        string normLang;
        try { normLang = SdkGenerator.NormalizeLanguage(language); }
        catch (ArgumentException ex) { throw new CliUsageException(ex.Message); }

        int sources = (fromOpenApi is not null ? 1 : 0) + (fromHar is not null ? 1 : 0) + (fromCassette is not null ? 1 : 0);
        if (sources != 1)
            throw new CliUsageException("export sdk requires exactly one of --from-openapi, --from-har, or --from-cassette.");
        if (host is not null && fromHar is null)
            throw new CliUsageException("--host only applies with --from-har.");

        SdkSchema schema;
        try
        {
            if (fromOpenApi is not null)
            {
                if (!File.Exists(fromOpenApi)) throw new CliDataException($"No such file: {fromOpenApi}");
                schema = SdkSchemaModel.FromOpenApi(InputFile.ReadText(fromOpenApi));
            }
            else if (fromHar is not null)
            {
                if (!File.Exists(fromHar)) throw new CliDataException($"No such file: {fromHar}");
                var har = HarReader.ParseFile(fromHar);
                schema = SdkSchemaModel.FromHar(har, host);
            }
            else
            {
                if (!File.Exists(fromCassette!)) throw new CliDataException($"No such file: {fromCassette}");
                var cas = CassetteArchive.Load(fromCassette!);
                if (cas.SecretsIncluded) cas = CassetteArchive.RedactDocument(cas);
                schema = SdkSchemaModel.FromCassette(cas);
            }
        }
        catch (CliDataException) { throw; }
        catch (Exception ex) when (ex is FormatException or JsonException or HarFormatException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            throw new CliDataException($"Could not load schema source: {ex.Message}");
        }

        foreach (var warning in schema.Warnings) stderr.WriteLine($"warning: {warning}.");
        string code = SdkGenerator.Generate(normLang, schema);
        if (outFile is not null)
        {
            string? parent = Path.GetDirectoryName(Path.GetFullPath(outFile));
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            File.WriteAllText(outFile, code, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            stderr.WriteLine($"[ok] Exported {normLang} SDK ({schema.Types.Count} type(s), {schema.Operations.Count} operation(s)) to {outFile}.");
        }
        else
        {
            stdout.Write(code);
        }
        return ExitCodes.Ok;
    }

    private static int ExportProto(
        string? fromHar, string? fromCassette, string? fromBin, string? packageName, string? messageName,
        string? host, string? outFile, TextWriter stdout, TextWriter stderr)
    {
        int sources = (fromHar is not null ? 1 : 0) + (fromCassette is not null ? 1 : 0) + (fromBin is not null ? 1 : 0);
        if (sources != 1)
            throw new CliUsageException("export proto requires exactly one of --from-har, --from-cassette, or --from-bin.");
        if (host is not null && fromHar is null)
            throw new CliUsageException("--host only applies with --from-har.");

        string protoText;
        try
        {
            if (fromHar is not null)
            {
                if (!File.Exists(fromHar)) throw new CliDataException($"No such file: {fromHar}");
                var har = HarReader.ParseFile(fromHar);
                protoText = ProtoSchemaInferrer.InferFromHar(har, host, packageName, messageName);
            }
            else if (fromCassette is not null)
            {
                if (!File.Exists(fromCassette)) throw new CliDataException($"No such file: {fromCassette}");
                var cas = CassetteArchive.Load(fromCassette);
                protoText = ProtoSchemaInferrer.InferFromCassette(cas, packageName, messageName);
            }
            else
            {
                if (!File.Exists(fromBin!)) throw new CliDataException($"No such file: {fromBin}");
                var fi = new FileInfo(fromBin!);
                if (fi.Length > 16L * 1024 * 1024)
                    throw new CliDataException($"Binary file '{fromBin}' exceeds the 16 MiB limit.");
                protoText = ProtoSchemaInferrer.InferFromBinary(File.ReadAllBytes(fromBin!), null, packageName, messageName);
            }
        }
        catch (CliDataException) { throw; }
        catch (Exception ex) when (ex is FormatException or HarFormatException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            throw new CliDataException($"Could not infer .proto schema: {ex.Message}");
        }

        if (outFile is not null)
        {
            string? parent = Path.GetDirectoryName(Path.GetFullPath(outFile));
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            File.WriteAllText(outFile, protoText, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            stderr.WriteLine($"[ok] Exported inferred proto3 schema to {outFile}.");
        }
        else
        {
            stdout.Write(protoText);
        }
        return ExitCodes.Ok;
    }

    private static int CountRequests(ParsedCollection pc) =>
        pc.Requests.Count + pc.Folders.Sum(CountRequests);
}
