using System.Text.Json;
using ApiTester.Core;
using ApiTester.Grpc;

namespace ApiTester.Cli.Commands;

public static class ExportCommand
{
    public const string Help = """
        Usage: certapi export openapi [<folder>] -o <file> [--workspace <file>]
               certapi export openapi --from-har <file.har> -o <file> [--host <h>] [--no-template-ids]
               certapi export workspace -o <file> [--workspace <file>] [--include-secrets]
               certapi export markdown -o <folder> [--workspace <file>] [--into <name>]
                                       [--index] [--include-secrets]
               certapi export code <curl|powershell|python|csharp> <Collection/Request>
                                   [-o <file>] [--env <name>] [--workspace <file>]
               certapi export sdk <csharp|typescript|python>
                                  (--from-openapi <file> | --from-proto <file> | --from-har <file> | --from-cassette <file>)
                                  [--proto-path <dir>] [--host <h>] [-o <file>]
               certapi export proto (--from-har <file> | --from-cassette <file> | --from-bin <file>)
                                    [--package <pkg>] [--message <name>] [--host <h>] [-o <file.proto>]

        openapi: writes collections (optionally one root folder) as an OpenAPI 3.0
        document — auth is exported as a security scheme only, never the secrets.
        --from-har turns a captured HTTP Archive (HAR) session into an OpenAPI document instead of
        reading saved collections: repeated calls to the same endpoint collapse into one operation,
        identifier-looking path segments become {id}, responses of 400 and above are skipped, and
        redacted header values are never written.
          --host <h>          keep only entries for this host (case-insensitive)
          --no-template-ids   keep identifier-looking path segments literal instead of {id}
        -o (long form --output) names the file to write in every form above (optional for code/sdk).
        workspace: writes the whole workspace as a portable JSON file (window geometry stripped).
        Secrets — captured tokens and cookies, saved auth values, secret environment
        variables, stored response bodies (history and known-good), and credentials typed into
        requests (secret header values, secret query values, password and secret fields in
        JSON, form and multipart bodies, user:password@ in addresses) — are stripped by default,
        since an exported workspace is a file people email to each other.
          --include-secrets   Keep secrets in the export instead of stripping them; they are
                               written encrypted for the current Windows user, same as a saved
                               workspace, so another user or machine still cannot read them.
        markdown: writes the workspace as a folder of linked markdown notes — one note per saved
        request, plus environments and chains, with YAML frontmatter and [[wikilinks]]. An Obsidian
        vault is just a folder of markdown, so -o can point straight at one; the same output works
        in Logseq, Foam, a docs repository or a plain wiki. Re-exporting overwrites the same notes
        in place, so a note you edited by hand is overwritten too — that is why the generated tree
        lives in its own subfolder.
          --into <name>       Subfolder to write into (default "certapi")
          --index             Also write index.md, a table of every request
          --include-secrets   Keep credential values. Off by default, and the default matters here
                               more than anywhere else: vaults sync (Obsidian Sync, iCloud,
                               OneDrive, git), so a note is likely to leave the machine
        sdk: generates a strongly-typed, mTLS-ready client in csharp, typescript, or python from
        an OpenAPI 3.x / Swagger 2.0 JSON spec, .proto file/directory, HAR archive, or .certsnap
        cassette, with strict identifier and string-literal escaping.
          --from-openapi <f>  OpenAPI 3.x or Swagger 2.0 JSON specification file
          --from-proto <f>    .proto source file or directory (repeatable --proto-path for imports)
          --from-cassette <f> .certsnap session cassette file
          --proto-path <dir>  Import search directory for --from-proto (repeatable)
        proto: infers a clean, compilable proto3 schema directly from binary Protocol Buffers,
        gRPC, or gRPC-Web wire frames captured in a raw binary file, HAR archive, or .certsnap
        cassette — no existing .proto schema required.
          --from-bin <file>   Raw binary protobuf or gRPC-framed file
          --package <pkg>     Package name for the inferred proto3 file (default "inferred.v1")
          --message <name>    Root message name (default "InferredMessage")

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi export openapi -o api.json
          certapi export openapi --from-har session.har -o api.json
          certapi export workspace -o workspace.json
          certapi export workspace -o workspace.json --include-secrets
          certapi export markdown -o C:\Users\me\Vault --index
          certapi export sdk csharp --from-openapi api.json -o ApiClient.cs
          certapi export sdk typescript --from-proto .\service.proto -o client.ts
          certapi export sdk python --from-cassette session.certsnap -o client.py
          certapi export proto --from-bin response.bin --package acme.v1 --message Order -o order.proto
          certapi export proto --from-cassette grpc.certsnap -o inferred.proto
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? fromHar = args.Value("--from-har");
        string? fromOpenApi = args.Value("--from-openapi");
        string? fromProto = args.Value("--from-proto");
        string? fromCassette = args.Value("--from-cassette");
        string? fromBin = args.Value("--from-bin");
        var protoPaths = args.Values("--proto-path");
        string? protoPackage = args.Value("--package");
        string? protoMessage = args.Value("--message");
        string? host = args.Value("--host");
        bool noTemplateIds = args.Flag("--no-template-ids");
        bool includeSecrets = args.Flag("--include-secrets");
        string? workspace = args.Value("--workspace");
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
            if (fromHar is not null || fromOpenApi is not null || fromProto is not null || fromCassette is not null ||
                fromBin is not null || protoPaths.Count > 0 || protoPackage is not null || protoMessage is not null ||
                host is not null || noTemplateIds || includeSecrets || into is not null || index)
                throw new CliUsageException("Those options do not apply to 'export code'.");
            var codeState = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
            return ExportCode(codeState, positionals[1], positionals[2], envName, outFile, stdout, stderr);
        }
        if (kind == "sdk")
        {
            if (positionals.Count != 2) throw new CliUsageException(Help);
            if (envName is not null || workspace is not null || includeSecrets || into is not null || index || noTemplateIds ||
                fromBin is not null || protoPackage is not null || protoMessage is not null)
                throw new CliUsageException("Those options do not apply to 'export sdk'.");
            return ExportSdk(positionals[1], fromOpenApi, fromProto, fromHar, fromCassette, protoPaths, host, outFile, stdout, stderr);
        }
        if (kind == "proto")
        {
            if (positionals.Count != 1) throw new CliUsageException(Help);
            if (envName is not null || workspace is not null || includeSecrets || into is not null || index || noTemplateIds ||
                fromOpenApi is not null || fromProto is not null || protoPaths.Count > 0)
                throw new CliUsageException("Those options do not apply to 'export proto'.");
            return ExportProto(fromHar, fromCassette, fromBin, protoPackage, protoMessage, host, outFile, stdout, stderr);
        }
        if (fromOpenApi is not null || fromProto is not null || fromCassette is not null || fromBin is not null ||
            protoPaths.Count > 0 || protoPackage is not null || protoMessage is not null)
            throw new CliUsageException("--from-openapi, --from-proto, --from-cassette, --from-bin, --proto-path, --package, and --message only apply to 'export sdk' or 'export proto'.");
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

        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);

        switch (kind)
        {
            case "openapi":
            {
                CollectionNode wrapper;
                if (positionals.Count == 2)
                {
                    wrapper = state.Collections.FirstOrDefault(n =>
                            n.IsFolder && n.Name.Equals(positionals[1], StringComparison.OrdinalIgnoreCase))
                        ?? throw new CliDataException($"No folder named '{positionals[1]}' at the collections root.");
                }
                else
                {
                    wrapper = new CollectionNode { Name = "API collection", IsFolder = true };
                    foreach (var n in state.Collections) wrapper.Children.Add(n);
                }
                var pc = wrapper.ToParsed();
                if (pc.Requests.Count == 0 && pc.Folders.Count == 0)
                    throw new CliDataException("Nothing to export — no saved requests found.");
                File.WriteAllText(outFile, OpenApiExporter.ToJson(pc));
                stderr.WriteLine($"Exported OpenAPI to {outFile}.");
                return ExitCodes.Ok;
            }
            case "workspace":
            {
                if (positionals.Count != 1) throw new CliUsageException(Help);
                if (includeSecrets)
                {
                    var result = state.SaveTo(outFile, SecretProtection.Default, stripWindowGeometry: true);
                    stderr.WriteLine($"Workspace exported to {outFile} — it includes auth values and history, so treat it as private. " +
                        "The secrets in it are encrypted for your Windows user, so another user or another machine will not be able to read them.");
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

                var resolvedWrites = new List<(string FullPath, string ParentDir, string Content)>(files.Count);
                foreach (var file in files)
                {
                    // The builder returns forward-slash relative paths; validate containment and every
                    // ancestor directory against symlinks/junctions before writing a single note.
                    string fullPath = Path.GetFullPath(Path.Combine(baseDir, file.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
                    if (!fullPath.StartsWith(basePrefix, StringComparison.OrdinalIgnoreCase))
                        throw new CliDataException($"Refusing to write exported note outside '{baseDir}': '{file.RelativePath}'.");
                    string parentDir = Path.GetDirectoryName(fullPath)!;
                    WikiCommand.AssertNoReparsePointAncestors(parentDir);
                    if (WikiCommand.IsReparsePointOrLink(fullPath))
                        throw new CliDataException($"Refusing to overwrite symlink or reparse point '{file.RelativePath}'.");
                    resolvedWrites.Add((fullPath, parentDir, file.Content));
                }

                foreach (var (fullPath, parentDir, content) in resolvedWrites)
                {
                    WikiCommand.AssertNoReparsePointAncestors(parentDir);
                    Directory.CreateDirectory(parentDir);
                    if (WikiCommand.IsReparsePointOrLink(fullPath))
                        throw new CliDataException($"Refusing to overwrite symlink or reparse point '{fullPath}'.");
                    string tmpPath = Path.Combine(parentDir, $".certapi-md-{Guid.NewGuid():N}.tmp");
                    try
                    {
                        File.WriteAllText(tmpPath, content);
                        File.Move(tmpPath, fullPath, overwrite: true);
                    }
                    catch
                    {
                        try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
                        throw;
                    }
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
        int count = CountRequests(pc);
        if (count == 0)
        {
            string reason = host is not null
                ? $"the --host '{host}' filter matched nothing, and/or every matching entry had a response status of 400 or above (those are skipped)."
                : "every entry had a response status of 400 or above (those are skipped).";
            throw new CliDataException($"Nothing to export from {Path.GetFileName(harFile)} — {reason}");
        }

        File.WriteAllText(outFile, OpenApiExporter.ToJson(pc));
        stderr.WriteLine($"Exported {count} operation(s) from {Path.GetFileName(harFile)} to {outFile}.");
        return ExitCodes.Ok;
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
        string? body = string.IsNullOrEmpty(model.Body) ? null : R(model.Body!);
        string? contentType = model.ContentType == "(none)" ? null : model.ContentType;
        var codeReq = new CodeRequest(model.Method, url, headers, body, model.IgnoreServerCert, model.CertThumbprint, contentType);
        string snippet;
        try { snippet = CodeGenerator.Generate(language, codeReq); }
        catch (ArgumentException ex) { throw new CliUsageException(ex.Message); }

        if (outFile is not null)
        {
            File.WriteAllText(outFile, snippet + "\n");
            stderr.WriteLine($"Exported {language} snippet to {outFile}.");
        }
        else stdout.WriteLine(snippet);
        return ExitCodes.Ok;
    }

    private static int ExportSdk(
        string language, string? fromOpenApi, string? fromProto, string? fromHar, string? fromCassette,
        IReadOnlyList<string> protoPaths, string? host, string? outFile, TextWriter stdout, TextWriter stderr)
    {
        string normLang;
        try { normLang = SdkGenerator.NormalizeLanguage(language); }
        catch (ArgumentException ex) { throw new CliUsageException(ex.Message); }

        int sources = (fromOpenApi is not null ? 1 : 0) + (fromProto is not null ? 1 : 0)
            + (fromHar is not null ? 1 : 0) + (fromCassette is not null ? 1 : 0);
        if (sources != 1)
            throw new CliUsageException("export sdk requires exactly one of --from-openapi, --from-proto, --from-har, or --from-cassette.");
        if (protoPaths.Count > 0 && fromProto is null)
            throw new CliUsageException("--proto-path only applies with --from-proto.");
        if (host is not null && fromHar is null)
            throw new CliUsageException("--host only applies with --from-har.");

        SdkSchema schema;
        try
        {
            if (fromOpenApi is not null)
            {
                if (!File.Exists(fromOpenApi)) throw new CliDataException($"No such file: {fromOpenApi}");
                schema = SdkSchemaModel.FromOpenApi(File.ReadAllText(fromOpenApi));
            }
            else if (fromProto is not null)
            {
                schema = ProtoSdkAdapter.FromProtoFiles([fromProto], protoPaths);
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
        catch (Exception ex) when (ex is FormatException or JsonException or HarFormatException or InvalidDataException or GrpcDescriptorSetException or IOException or UnauthorizedAccessException)
        {
            throw new CliDataException($"Could not load schema source: {ex.Message}");
        }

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
