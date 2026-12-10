using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi workspace</c>: manage Git-native plain-text folder workspaces
/// (<c>certapi-workspace.json</c>, <c>collections/**/*.http</c>, <c>chains/*.chain.json</c>,
/// <c>environments/*.env</c>, and gitignored DPAPI-encrypted <c>.env.local</c>).</summary>
public static class WorkspaceCommand
{
    public const string Help = """
        Usage: certapi workspace init <dir> [--force] [--json]
               certapi workspace export-dir <dir> [--workspace <file|dir>] [--strip-secrets] [--json]
               certapi workspace import-dir <dir> [--workspace <file|dir>] [--replace] [--json]
               certapi workspace status <dir> [--json]

        Manage Git-native plain-text folder workspaces where collections live as .http files,
        chains as .chain.json files, environments as .env files, and local secrets stay encrypted
        in gitignored .env.local. Tracked files never contain plaintext secrets, response baselines
        (KnownGood), or captured session tokens/cookies.

        Subcommands:
          init <dir>         Create an initialized empty Git-native folder workspace and .gitignore
          export-dir <dir>   Export a workspace file (or folder) into a plain-text Git folder
          import-dir <dir>   Import a plain-text Git folder into a workspace file (or live state)
          status <dir>       Inspect folder workspace health, counts, secrets, and .gitignore safety

        Options:
          --workspace <path> Source workspace (for export-dir) or target workspace (for import-dir)
          --strip-secrets    Omit .env.local and export only redacted/placeholder tracked files
          --replace          Replace target collections, chains, and environments on import-dir
          --force            Overwrite an existing certapi-workspace.json during init
          --json             Print machine-readable JSON output

        Global: --debug (verbose diagnostics), --log-file <path>, --safe-mode (permits status only).

        Examples:
          certapi workspace init .\api-workspace
          certapi workspace export-dir .\api-workspace --workspace .\suite.json
          certapi workspace export-dir .\api-workspace --strip-secrets
          certapi workspace import-dir .\api-workspace --workspace .\suite.json --replace
          certapi workspace status .\api-workspace --json

        Exit 0 on success, 2 on bad options or --safe-mode block, 3 on unreadable/refused workspace.
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? explicitWorkspace = args.Value("--workspace");
        string? workspace = explicitWorkspace ?? services.Profile?.Workspace;
        bool stripSecrets = args.Flag("--strip-secrets");
        bool replace = args.Flag("--replace");
        bool force = args.Flag("--force");
        bool json = args.Flag("--json");

        var positionals = args.Positionals();
        if (positionals.Count != 2)
            throw new CliUsageException(Help);

        string sub = positionals[0].ToLowerInvariant();
        string dirArg = positionals[1];
        if (string.IsNullOrWhiteSpace(dirArg))
            throw new CliUsageException($"'workspace {sub}' expects a directory path.");

        string dirPath = Path.IsPathFullyQualified(dirArg)
            ? Path.GetFullPath(dirArg)
            : Path.GetFullPath(Path.Combine(services.WorkingDirectory, dirArg));

        return sub switch
        {
            "init" => RunInit(dirPath, explicitWorkspace, force, stripSecrets, replace, json, stdout, services),
            "export-dir" => RunExportDir(dirPath, workspace, stripSecrets, force, replace, json, stdout, stderr, services),
            "import-dir" => RunImportDir(dirPath, workspace, replace, force, stripSecrets, json, stdout, stderr, services),
            "status" => RunStatus(dirPath, explicitWorkspace, force, stripSecrets, replace, json, stdout),
            _ => throw new CliUsageException($"Unknown workspace subcommand '{positionals[0]}'.\n" + Help)
        };
    }

    private static int RunInit(
        string dirPath,
        string? explicitWorkspace,
        bool force,
        bool stripSecrets,
        bool replace,
        bool json,
        TextWriter stdout,
        CliServices services)
    {
        if (explicitWorkspace is not null || stripSecrets || replace)
            throw new CliUsageException("--workspace, --strip-secrets, and --replace do not apply to 'workspace init'.");
        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("workspace init"));

        try
        {
            FolderWorkspace.Init(dirPath, force);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new CliDataException(ex.Message);
        }

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("action", "init");
                w.WriteString("directory", dirPath);
                w.WriteString("manifest", Path.Combine(dirPath, FolderWorkspace.ManifestFileName));
                w.WriteEndObject();
            }));
        }
        else
        {
            stdout.WriteLine($"[ok] initialized folder workspace at {dirPath}");
        }
        return ExitCodes.Ok;
    }

    private static int RunExportDir(
        string dirPath,
        string? workspace,
        bool stripSecrets,
        bool force,
        bool replace,
        bool json,
        TextWriter stdout,
        TextWriter stderr,
        CliServices services)
    {
        if (force || replace)
            throw new CliUsageException("--force and --replace do not apply to 'workspace export-dir'.");
        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("workspace export-dir"));

        AppState state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);

        try
        {
            FolderWorkspace.Save(state, dirPath, SecretProtection.Default, stripSecrets);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or FormatException or System.Text.Json.JsonException)
        {
            throw new CliDataException(ex.Message);
        }

        var status = FolderWorkspace.InspectStatus(dirPath, SecretProtection.Default);
        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("action", "export-dir");
                w.WriteString("directory", status.DirectoryPath);
                w.WriteNumber("folders", status.FolderCount);
                w.WriteNumber("requests", status.RequestCount);
                w.WriteNumber("chains", status.ChainCount);
                w.WriteNumber("environments", status.EnvironmentCount);
                w.WriteBoolean("strippedSecrets", stripSecrets);
                w.WriteBoolean("hasLocalSecrets", status.HasLocalSecretsFile);
                w.WriteNumber("localSecretEntries", status.LocalSecretEntryCount);
                w.WriteEndObject();
            }));
        }
        else
        {
            stdout.WriteLine(
                $"[ok] exported {status.RequestCount} request(s), {status.FolderCount} folder(s), " +
                $"{status.ChainCount} chain(s), {status.EnvironmentCount} environment(s) to {status.DirectoryPath}");
            if (stripSecrets)
                stderr.WriteLine("[i] --strip-secrets active: .env.local omitted; tracked files contain placeholders only.");
            else if (status.HasLocalSecretsFile)
                stderr.WriteLine($"[i] encrypted {status.LocalSecretEntryCount} local secret(s) in gitignored .env.local.");
        }
        return ExitCodes.Ok;
    }

    private static int RunImportDir(
        string dirPath,
        string? workspace,
        bool replace,
        bool force,
        bool stripSecrets,
        bool json,
        TextWriter stdout,
        TextWriter stderr,
        CliServices services)
    {
        if (force || stripSecrets)
            throw new CliUsageException("--force and --strip-secrets do not apply to 'workspace import-dir'.");
        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("workspace import-dir"));

        if (workspace is null && services.IsGuiRunning())
            throw new CliDataException(
                "The GUI is running and would overwrite this change when it closes — close the app, or pass --workspace <file>.");

        AppState imported;
        try
        {
            imported = FolderWorkspace.Load(dirPath, SecretProtection.Default);
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException or InvalidOperationException or FormatException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new CliDataException($"Could not read folder workspace '{dirPath}': {ex.Message}");
        }

        CliWorkspace.ReportSecretWarnings(imported, stderr);

        string targetPath = workspace ?? services.LiveStatePath;
        try
        {
            CliWorkspace.Update(workspace, services.LiveStatePath, target => ApplyImport(target, imported, replace),
                stderr, createIfMissing: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new CliDataException($"Could not update target workspace '{targetPath}': {ex.Message}");
        }

        int reqCount = CountRequests(imported.Collections);
        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("action", "import-dir");
                w.WriteString("sourceDirectory", dirPath);
                w.WriteString("targetWorkspace", Path.GetFullPath(targetPath));
                w.WriteBoolean("replaced", replace);
                w.WriteNumber("requests", reqCount);
                w.WriteNumber("chains", imported.Chains.Count);
                w.WriteNumber("environments", imported.Environments.Count);
                w.WriteEndObject();
            }));
        }
        else
        {
            stdout.WriteLine(
                $"[ok] {(replace ? "replaced" : "merged")} {reqCount} request(s), " +
                $"{imported.Chains.Count} chain(s), {imported.Environments.Count} environment(s) into {Path.GetFullPath(targetPath)}");
        }
        return ExitCodes.Ok;
    }

    private static int RunStatus(
        string dirPath,
        string? explicitWorkspace,
        bool force,
        bool stripSecrets,
        bool replace,
        bool json,
        TextWriter stdout)
    {
        if (explicitWorkspace is not null || force || stripSecrets || replace)
            throw new CliUsageException("--workspace, --force, --strip-secrets, and --replace do not apply to 'workspace status'.");

        FolderWorkspaceStatus status;
        try
        {
            status = FolderWorkspace.InspectStatus(dirPath, SecretProtection.Default);
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException or InvalidOperationException or FormatException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new CliDataException($"Could not inspect folder workspace '{dirPath}': {ex.Message}");
        }

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("directory", status.DirectoryPath);
                w.WriteBoolean("hasManifest", status.HasManifest);
                w.WriteNumber("schemaVersion", status.SchemaVersion);
                w.WriteNumber("folders", status.FolderCount);
                w.WriteNumber("requests", status.RequestCount);
                w.WriteNumber("chains", status.ChainCount);
                w.WriteNumber("environments", status.EnvironmentCount);
                w.WriteNumber("trustedServerCerts", status.TrustedServerCertCount);
                w.WriteBoolean("hasLocalSecrets", status.HasLocalSecretsFile);
                w.WriteNumber("localSecretEntries", status.LocalSecretEntryCount);
                w.WriteBoolean("localSecretsReadable", status.LocalSecretsReadable);
                w.WriteBoolean("gitIgnoreProtectsSecrets", status.GitIgnoreProtectsSecrets);
                w.WriteBoolean("gitIgnoreProtectsHistory", status.GitIgnoreProtectsHistory);
                w.WriteStartArray("warnings");
                foreach (var warn in status.Warnings) w.WriteStringValue(warn);
                w.WriteEndArray();
                w.WriteEndObject();
            }));
        }
        else
        {
            string tag = status.Warnings.Count == 0 ? "[ok]" : "[!]";
            stdout.WriteLine($"{tag} folder workspace: {status.DirectoryPath}");
            stdout.WriteLine($"  manifest:       {(status.HasManifest ? $"present (schema v{status.SchemaVersion})" : "missing")}");
            stdout.WriteLine($"  collections:    {status.FolderCount} folder(s), {status.RequestCount} request(s)");
            stdout.WriteLine($"  chains:         {status.ChainCount}");
            stdout.WriteLine($"  environments:   {status.EnvironmentCount}");
            stdout.WriteLine($"  pinned certs:   {status.TrustedServerCertCount}");
            stdout.WriteLine($"  .env.local:     {(status.HasLocalSecretsFile ? $"{status.LocalSecretEntryCount} entry(ies), {(status.LocalSecretsReadable ? "readable" : "unreadable")}" : "absent")}");
            stdout.WriteLine($"  .gitignore:     secrets={(status.GitIgnoreProtectsSecrets ? "ok" : "missing")}, history={(status.GitIgnoreProtectsHistory ? "ok" : "missing")}");
            foreach (var warn in status.Warnings)
                stdout.WriteLine($"  [!] {warn}");
        }
        return ExitCodes.Ok;
    }

    private static void ApplyImport(AppState target, AppState imported, bool replace)
    {
        if (replace)
        {
            target.Collections = imported.Collections;
            target.Environments = imported.Environments;
            target.Chains = imported.Chains;
            target.SavedBaseUrls = imported.SavedBaseUrls;
            target.TrustedServerCerts = imported.TrustedServerCerts;
            target.ActiveEnvironmentId = imported.ActiveEnvironmentId;
            target.AutoTokens = imported.AutoTokens;
            target.AutoCookies = imported.AutoCookies;
            target.TimeoutSeconds = imported.TimeoutSeconds;
            target.IgnoreServerCertErrors = imported.IgnoreServerCertErrors;
            target.LastCertThumbprint = imported.LastCertThumbprint;
            target.LastBaseUrl = imported.LastBaseUrl;
            target.Theme = imported.Theme;
            return;
        }

        // Merge top-level collection nodes by Id or (Name + IsFolder)
        foreach (var node in imported.Collections)
        {
            int existing = target.Collections.FindIndex(c =>
                (!string.IsNullOrEmpty(node.Id) && string.Equals(c.Id, node.Id, StringComparison.Ordinal)) ||
                (c.IsFolder == node.IsFolder && c.Name.Equals(node.Name, StringComparison.OrdinalIgnoreCase)));
            if (existing >= 0) target.Collections[existing] = node;
            else target.Collections.Add(node);
        }

        foreach (var env in imported.Environments)
        {
            int existing = target.Environments.FindIndex(e =>
                (!string.IsNullOrEmpty(env.Id) && string.Equals(e.Id, env.Id, StringComparison.Ordinal)) ||
                e.Name.Equals(env.Name, StringComparison.OrdinalIgnoreCase));
            if (existing >= 0) target.Environments[existing] = env;
            else target.Environments.Add(env);
        }

        foreach (var chain in imported.Chains)
        {
            int existing = target.Chains.FindIndex(c =>
                (!string.IsNullOrEmpty(chain.Id) && string.Equals(c.Id, chain.Id, StringComparison.Ordinal)) ||
                c.Name.Equals(chain.Name, StringComparison.OrdinalIgnoreCase));
            if (existing >= 0) target.Chains[existing] = chain;
            else target.Chains.Add(chain);
        }

        foreach (var u in imported.SavedBaseUrls)
        {
            if (!target.SavedBaseUrls.Contains(u, StringComparer.OrdinalIgnoreCase))
                target.SavedBaseUrls.Add(u);
        }

        foreach (var pin in imported.TrustedServerCerts)
        {
            bool exists = target.TrustedServerCerts.Any(t =>
                t.Host.Equals(pin.Host, StringComparison.OrdinalIgnoreCase) &&
                t.Thumbprint.Equals(pin.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
                t.EffectiveKind == pin.EffectiveKind);
            if (!exists) target.TrustedServerCerts.Add(pin);
        }

        if (string.IsNullOrEmpty(target.ActiveEnvironmentId))
            target.ActiveEnvironmentId = imported.ActiveEnvironmentId;
    }

    private static int CountRequests(IEnumerable<CollectionNode> nodes)
    {
        int count = 0;
        foreach (var n in nodes)
            count += n.IsFolder ? CountRequests(n.Children) : (n.Request is not null ? 1 : 0);
        return count;
    }
}
