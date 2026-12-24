using ApiTester.Core;

namespace ApiTester.Cli;

public static class CliWorkspace
{
    /// <summary>Where the load reports what it read and how long that took (the --debug log). Per
    /// async flow, so two commands running in one process (tests, an MCP host) never write into
    /// each other's log.</summary>
    public static Action<string>? Debug { get => _debug.Value; set => _debug.Value = value; }
    private static readonly AsyncLocal<Action<string>?> _debug = new();

    public static AppState Load(string? workspacePath, string liveStatePath, TextWriter? warn = null)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        AppState state = LoadCore(workspacePath, liveStatePath);
        if (Debug is { } debug)
        {
            string path = workspacePath ?? liveStatePath;
            debug(WorkspaceStore.Exists(path)
                ? WorkspaceStore.IsFolder(path)
                    ? $"workspace: {path} (folder) read in {clock.Elapsed.TotalMilliseconds:0} ms"
                    : $"workspace: {path} ({new FileInfo(path).Length / 1024} KB) read in {clock.Elapsed.TotalMilliseconds:0} ms"
                : $"workspace: none at {path}");
        }
        ReportSecretWarnings(state, warn);
        return state;
    }

    /// <summary>What a command given a URL needs of the workspace: certificate pins, environments and
    /// captured tokens, without the saved requests and their recorded responses. Secrets stay
    /// encrypted until <see cref="AppState.DecryptEnvironment"/> or <see cref="AppState.DecryptFor"/>.
    /// Never save the result.</summary>
    public static AppState LoadLight(string? workspacePath, string liveStatePath) =>
        LoadCore(workspacePath, liveStatePath, light: true);

    private static AppState LoadCore(string? workspacePath, string liveStatePath, bool light = false)
    {
        AppState state;
        if (workspacePath is null)
        {
            state = WorkspaceStore.Exists(liveStatePath) ? SafeLoad(liveStatePath, light) : new AppState();
        }
        else
        {
            if (!WorkspaceStore.Exists(workspacePath))
                throw new CliDataException($"Workspace not found: {workspacePath}");
            state = SafeLoad(workspacePath, light);
        }
        return state;
    }

    /// <summary>Print the secrets this load could not decrypt. They have already been treated as
    /// absent, so this is a notice and never an error: the run continues and the exit code is
    /// unaffected. Only a file that cannot be read at all is a data error.</summary>
    public static void ReportSecretWarnings(AppState state, TextWriter? warn)
    {
        if (warn is null) return;
        foreach (var w in state.SecretWarnings)
            warn.WriteLine("warning: " + w);
    }

    /// <summary>Say what a save did that the user needs to know about: the one-time copy taken of the
    /// previous file before its secrets were first encrypted, and the case where per-user encryption
    /// was unavailable so secrets had to be written in the clear. Both are notices — the command has
    /// already succeeded and the exit code is unaffected.</summary>
    /// <summary>Applies a change to the workspace file as it is now and saves it, reading and writing
    /// under the workspace lock. A command that loaded the file earlier and then worked for a while
    /// (a request, a scan, a parse) would otherwise save its earlier copy and undo whatever another
    /// certapi process saved meanwhile. <paramref name="createIfMissing"/> starts from an empty
    /// workspace when the file does not exist yet.</summary>
    public static void Update(string? workspacePath, string liveStatePath, Action<AppState> change,
        TextWriter? warn, bool createIfMissing = false)
    {
        string path = Path.GetFullPath(workspacePath ?? liveStatePath);
        WorkspaceStore.RunWithLock(path, () =>
        {
            var fresh = createIfMissing && !WorkspaceStore.Exists(path) ? new AppState() : LoadCore(workspacePath, liveStatePath);
            change(fresh);
            ReportSaveResult(WorkspaceStore.SaveTo(fresh, path), path, warn);
        });
    }

    /// <summary>The session tokens a workspace holds as loaded, to tell later which ones a command
    /// picked up itself.</summary>
    public static IReadOnlySet<SessionToken> TokensAtLoad(AppState state) =>
        new HashSet<SessionToken>(state.SessionTokens, ReferenceEqualityComparer.Instance);

    /// <summary>Copies the tokens a command picked up (those in <paramref name="worked"/> that were
    /// not there at load) into <paramref name="fresh"/>, replacing any token for the same origin.</summary>
    public static void ApplyNewTokens(AppState worked, AppState fresh, IReadOnlySet<SessionToken> tokensAtLoad)
    {
        foreach (var token in worked.SessionTokens)
        {
            if (tokensAtLoad.Contains(token)) continue;
            fresh.SessionTokens.RemoveAll(t => t.Origin == token.Origin);
            fresh.SessionTokens.Add(token);
        }
    }

    /// <summary>Whether two paths lead to one file, through links too.</summary>
    public static bool SameFile(string a, string b)
    {
        return Resolved(a).Equals(Resolved(b), StringComparison.OrdinalIgnoreCase);

        static string Resolved(string path)
        {
            string full = Path.GetFullPath(path);
            try { return File.Exists(full) ? File.ResolveLinkTarget(full, returnFinalTarget: true)?.FullName ?? full : full; }
            catch (IOException) { return full; }
        }
    }

    public static void ReportSaveResult(StateSaveResult result, string path, TextWriter? warn)
    {
        if (warn is null) return;
        if (result.DroppedSecrets)
            warn.WriteLine($"warning: {path} held secrets this Windows user cannot decrypt, and they are not in the saved file — the previous file was kept as {Path.GetFileName(result.BackupPath)}.");
        else if (result.BackupPath is not null)
            warn.WriteLine($"note: secrets in {path} are now encrypted — the previous file was copied to {Path.GetFileName(result.BackupPath)} first.");
        if (!result.SecretsEncrypted)
            warn.WriteLine($"warning: per-user encryption is unavailable on this system — secrets in {path} were saved in the clear.");
        if (result.MixedLineEnds.Count > 0)
            warn.WriteLine($"note: a folder workspace keeps a body with mixed line ends (CRLF beside LF or CR) with LF only, and sends it so from there: {Commands.WorkspaceCommand.Names(result.MixedLineEnds)}");
    }

    private static AppState SafeLoad(string path, bool light)
    {
        // Read a recorded response through AppState.KnownGoodOf: this leaves them encrypted.
        try { return light ? WorkspaceStore.LoadLightFrom(path) : WorkspaceStore.LoadFrom(path, responsesAsStored: true); }
        catch (Exception ex) { throw new CliDataException($"Could not read '{path}': {ImportText.Reason(ex)}", ex); }
    }

    /// <param name="row">A data row's columns, which win over everything else.</param>
    public static VariableSet BuildVars(
        AppState state, string? envName, IReadOnlyList<string> varOverrides, IReadOnlyDictionary<string, string>? row = null)
    {
        var vars = new VariableSet();
        void Set(string key, string value, bool secretWithoutValue = false)
        {
            vars[key] = value;
            if (secretWithoutValue) vars.SecretsWithoutValue.Add(key);
            else vars.SecretsWithoutValue.Remove(key);
        }

        if (envName is not null)
        {
            // Requests of one run that go out side by side capture into these lists.
            ApiEnvironment? env;
            lock (state.Environments)
                env = state.Environments.FirstOrDefault(e => e.Name.Equals(envName, StringComparison.OrdinalIgnoreCase));
            if (env is null) throw new CliDataException(
                    $"No environment named '{envName}'. Available: " +
                    (state.Environments.Count == 0 ? "(none)" : string.Join(", ", state.Environments.Select(e => e.Name))));
            lock (env.Variables)
                foreach (var v in env.Variables)
                    if (!string.IsNullOrWhiteSpace(v.Key)) Set(v.Key.Trim(), v.Value ?? "", v.Secret && string.IsNullOrEmpty(v.Value));
        }
        foreach (var kv in varOverrides)
        {
            int eq = kv.IndexOf('=');
            string key = eq > 0 ? kv[..eq].Trim() : "";
            if (key.Length == 0) throw new CliUsageException($"--var expects key=value, got '{kv}'.");
            Set(key, kv[(eq + 1)..]);
        }
        if (row is not null)
            foreach (var kv in row) Set(kv.Key, kv.Value);
        return vars;
    }

    public static List<(string Path, CollectionNode Node)> ResolveTargets(AppState state, string? path, bool all)
    {
        if (!all && string.IsNullOrWhiteSpace(path))
            throw new CliUsageException("Give a collection path (e.g. \"api/Get todo\") or --all.");

        IEnumerable<CollectionNode> scope = state.Collections;
        var prefix = "";
        if (!all)
        {
            var segments = Segments(path!);
            for (int i = 0; i < segments.Length; i++)
            {
                string segment = segments[i];
                var matches = scope.Where(n => n.Name.Equals(segment, StringComparison.OrdinalIgnoreCase)).ToList();
                // A name can hold slashes itself ("GET /v1/orders", the address of an imported curl
                // command): then as many segments as possible are taken as one name.
                for (int count = segments.Length - i; matches.Count == 0 && count > 0; count--)
                {
                    string joined = string.Join('/', segments, i, count);
                    matches = scope.Where(n => string.Join('/', Segments(n.Name)).Equals(joined, StringComparison.OrdinalIgnoreCase)).ToList();
                    if (matches.Count == 0) continue;
                    if (matches.Count > 1 && matches.Where(n => path!.EndsWith(n.Name, StringComparison.OrdinalIgnoreCase)).ToList() is { Count: > 0 } exact)
                        matches = exact;   // "GET /a" and "GET /a/" differ only in what the split drops
                    segment = joined;
                    i += count - 1;
                }
                if (matches.Count == 0)
                    throw new CliDataException($"Nothing named '{segment}' under '{(prefix.Length == 0 ? "collections" : prefix.TrimEnd('/'))}'.");
                if (matches.Count > 1)
                    throw new CliDataException(
                        $"'{segment}' is ambiguous under '{(prefix.Length == 0 ? "collections" : prefix.TrimEnd('/'))}':\n" +
                        string.Join("\n", matches.Select(m => $"  {prefix}{m.Name}  ({(m.IsFolder ? "folder" : "request")})")));
                var node = matches[0];
                prefix += node.Name + "/";
                if (!node.IsFolder)
                {
                    var leaf = Leaves(node, prefix[..^1]);
                    if (leaf.Count == 0)
                        throw new CliDataException($"'{prefix[..^1]}' has no runnable request.");
                    return leaf;
                }
                scope = node.Children;
            }
        }

        var result = new List<(string, CollectionNode)>();
        foreach (var n in scope) result.AddRange(Leaves(n, prefix + n.Name));
        if (result.Count == 0) throw new CliDataException("No saved requests found to run.");
        return result;
    }

    private static string[] Segments(string path) =>
        path.Split('/', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    private static List<(string, CollectionNode)> Leaves(CollectionNode node, string path)
    {
        if (!node.IsFolder)
            return node.Request is null ? new() : new() { (path, node) };
        var list = new List<(string, CollectionNode)>();
        foreach (var c in node.Children) list.AddRange(Leaves(c, path + "/" + c.Name));
        return list;
    }
}
