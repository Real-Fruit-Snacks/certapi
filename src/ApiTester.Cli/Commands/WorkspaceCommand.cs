using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi workspace</c>: manage Git-native plain-text folder workspaces
/// (<c>certapi-workspace.json</c>, <c>collections/**/*.http</c>, <c>chains/*.chain.json</c>,
/// <c>environments/*.env</c>, and gitignored DPAPI-encrypted <c>.env.local</c>).</summary>
public static class WorkspaceCommand
{
    public static string Help => HelpText.For("workspace");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? explicitWorkspace = args.Value("--workspace");
        string? workspace = explicitWorkspace ?? services.Profile?.Workspace;
        bool stripSecrets = args.Flag("--strip-secrets");
        bool replace = args.Flag("--replace");
        bool force = args.Flag("--force");
        bool trustPins = args.Flag("--trust-pins");
        bool json = args.Flag("--json");

        var positionals = args.Positionals();
        if (positionals.Count != 2)
            throw new CliUsageException(Help);

        string sub = positionals[0].ToLowerInvariant();
        string dirArg = positionals[1];
        if (string.IsNullOrWhiteSpace(dirArg))
            throw new CliUsageException($"'workspace {sub}' expects a directory path.");

        if (trustPins && sub != "import-dir")
            throw new CliUsageException($"--trust-pins does not apply to 'workspace {sub}'.");

        string dirPath = Path.IsPathFullyQualified(dirArg)
            ? Path.GetFullPath(dirArg)
            : Path.GetFullPath(Path.Combine(services.WorkingDirectory, dirArg));

        return sub switch
        {
            "init" => RunInit(dirPath, explicitWorkspace, force, stripSecrets, replace, json, stdout, services),
            "export-dir" => RunExportDir(dirPath, workspace, stripSecrets, force, replace, json, stdout, stderr, services),
            "import-dir" => RunImportDir(dirPath, workspace, replace, trustPins, force, stripSecrets, json, stdout, stderr, services),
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
        if (replace)
            throw new CliUsageException("--replace does not apply to 'workspace export-dir'.");
        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("workspace export-dir"));

        AppState state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);

        try
        {
            var removed = WorkspaceStore.IsFolderWorkspace(dirPath)
                ? RefuseLosses(state, dirPath, stripSecrets, isSource: SameFolder(workspace ?? services.LiveStatePath, dirPath), force)
                : [];
            CliWorkspace.ReportSaveResult(FolderWorkspace.Save(state, dirPath, SecretProtection.Default, stripSecrets), dirPath, stderr);
            if (removed.Count > 0)
                stderr.WriteLine($"[i] deleted from the folder, because the source does not have them: {Names(removed)}");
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

    /// <summary>An export makes the folder hold what the source holds, so what only the folder has is
    /// deleted. That is how a request deleted in the source leaves the folder; but it must not take
    /// files somebody wrote there by hand, another workspace, or the only copy of a secret.</summary>
    private static List<string> RefuseLosses(AppState state, string dirPath, bool stripSecrets, bool isSource, bool force)
    {
        if (!force && stripSecrets && File.Exists(Path.Combine(dirPath, FolderWorkspace.LocalSecretsFileName)))
            throw new CliDataException(
                $"'{dirPath}' has a {FolderWorkspace.LocalSecretsFileName}, which --strip-secrets would delete" +
                (isSource ? ", and it is the only copy of this workspace's secrets" : "") +
                ". Export to another folder, or pass --force to delete it.");
        if (isSource) return [];

        var losses = FolderWorkspace.LossesOnSave(state, dirPath);
        if (force || losses.Removed.Count == 0) return losses.Removed;
        const string Ways = ". Export to another folder, take them over first with 'certapi workspace import-dir', or pass --force to delete them.";
        if (!losses.Related)
            throw new CliDataException($"'{dirPath}' already holds another workspace, and the export would delete what is in it: {Names(losses.Removed)}{Ways}");
        if (losses.HandWritten.Count > 0)
            throw new CliDataException($"'{dirPath}' has files that were added by hand, and the export would delete them: {Names(losses.HandWritten)}{Ways}");
        return losses.Removed;
    }

    private static bool SameFolder(string a, string b) =>
        string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(a)), Path.TrimEndingDirectorySeparator(Path.GetFullPath(b)), StringComparison.OrdinalIgnoreCase);

    private static int RunImportDir(
        string dirPath,
        string? workspace,
        bool replace,
        bool trustPins,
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

        AppState imported;
        try
        {
            imported = FolderWorkspace.Load(dirPath, SecretProtection.Default);
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException or InvalidOperationException or FormatException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new CliDataException($"Could not read folder workspace '{dirPath}': {ex.Message}");
        }
        // Any folder loads, as an empty workspace; with --replace that would empty the target.
        if (!WorkspaceStore.IsFolderWorkspace(dirPath))
            throw new CliDataException(
                $"'{dirPath}' is not a folder workspace: it has no {FolderWorkspace.ManifestFileName} and no " +
                $"{FolderWorkspace.CollectionsDirName}, {FolderWorkspace.ChainsDirName} or {FolderWorkspace.EnvironmentsDirName} folder.");

        CliWorkspace.ReportSecretWarnings(imported, stderr);
        int reqCount = CountRequests(imported.Collections); // before the merge takes the folders apart

        string targetPath = workspace ?? services.LiveStatePath;
        var merged = new WorkspaceMerge.Result(new(), new());
        try
        {
            CliWorkspace.Update(workspace, services.LiveStatePath, target => merged = ApplyImport(target, imported, replace, trustPins),
                stderr, createIfMissing: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            throw new CliDataException($"Could not update target workspace '{targetPath}': {ex.Message}");
        }

        if (merged.Kept.Count > 0)
            stderr.WriteLine($"[i] kept your own saved secret where the folder leaves it out: {Names(merged.Kept)}");
        if (merged.NewHost.Count > 0)
            stderr.WriteLine($"[!] the folder sends these to another host than before, with your saved secret, certificate or environment variable: {Names(merged.NewHost)}. " +
                "Check that this is meant before you send them.");
        if (merged.LessSafe.Count > 0)
            stderr.WriteLine($"[!] the folder changes how these are sent, with your saved secret, certificate or environment variable: {Names(merged.LessSafe)}. " +
                "Check that this is meant before you send them.");
        if (merged.NewPins.Count > 0)
            stderr.WriteLine(trustPins
                ? $"[i] now trusted, because the folder pins them: {Names(merged.NewPins)}"
                : $"[!] the folder pins server certificates that your workspace does not, and they were left out: {Names(merged.NewPins)}. " +
                  "If you trust them, run this again with --trust-pins.");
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
                w.WriteNumber("pinnedCertsAdded", trustPins ? merged.NewPins.Count : 0);
                w.WriteNumber("pinnedCertsLeftOut", trustPins ? 0 : merged.NewPins.Count);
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

    private static WorkspaceMerge.Result ApplyImport(AppState target, AppState imported, bool replace, bool trustPins)
    {
        if (replace)
        {
            target.Collections = imported.Collections;
            target.Environments = imported.Environments;
            target.Chains = imported.Chains;
            target.SavedBaseUrls = imported.SavedBaseUrls;
            target.ActiveEnvironmentId = imported.ActiveEnvironmentId;
            target.AutoTokens = imported.AutoTokens;
            target.AutoCookies = imported.AutoCookies;
            target.TimeoutSeconds = imported.TimeoutSeconds;
            target.LastCertThumbprint = imported.LastCertThumbprint;
            target.LastBaseUrl = imported.LastBaseUrl;
            target.Theme = imported.Theme;
            // Which servers are trusted stays the target's own, as in a merge.
            var result = new WorkspaceMerge.Result(new(), new());
            result.NewPins.AddRange(WorkspaceMerge.Pins(target, imported, trustPins));
            return result;
        }

        return WorkspaceMerge.Into(target, imported, trustPins);
    }

    /// <summary>The first of the names, for a message. They can be a folder's, and go to a terminal.</summary>
    internal static string Names(IReadOnlyList<string> names) =>
        string.Concat(string.Join(", ", names.Take(8)).Select(c => char.IsControl(c) ? '?' : c)) + (names.Count > 8 ? $" and {names.Count - 8} more" : "");

    private static int CountRequests(IEnumerable<CollectionNode> nodes)
    {
        int count = 0;
        foreach (var n in nodes)
            count += n.IsFolder ? CountRequests(n.Children) : (n.Request is not null ? 1 : 0);
        return count;
    }
}
