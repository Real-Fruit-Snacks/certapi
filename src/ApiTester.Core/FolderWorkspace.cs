using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

[JsonSourceGenerationOptions(
    GenerationMode = JsonSourceGenerationMode.Metadata,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(FolderWorkspaceManifest))]
[JsonSerializable(typeof(FolderWorkspaceLocalSecrets))]
[JsonSerializable(typeof(FolderChainFile))]
[JsonSerializable(typeof(FolderTransportDto))]
[JsonSerializable(typeof(FolderCaptureDto))]
[JsonSerializable(typeof(FolderAssertionDto))]
[JsonSerializable(typeof(FolderFormPartDto))]
[JsonSerializable(typeof(FolderHeaderDto))]
[JsonSerializable(typeof(FolderParamDto))]
[JsonSerializable(typeof(List<SessionToken>))]
[JsonSerializable(typeof(List<SessionCookie>))]
internal sealed partial class FolderWorkspaceJson : JsonSerializerContext
{
    /// <summary>As Default, indented. The same generated code with different options, so the exe holds it once.</summary>
    internal static FolderWorkspaceJson Indented => field ??= new(new JsonSerializerOptions(Default.Options) { WriteIndented = true });
}

internal sealed class FolderWorkspaceManifest
{
    public int SchemaVersion { get; set; } = 1;
    public string? ActiveEnvironmentId { get; set; }
    public string? LastCertThumbprint { get; set; }
    public bool IgnoreServerCertErrors { get; set; }
    public int TimeoutSeconds { get; set; } = 100;
    public string? LastBaseUrl { get; set; }
    public List<string> SavedBaseUrls { get; set; } = new();
    public List<TrustedServerCert> TrustedServerCerts { get; set; } = new();
    public bool AutoTokens { get; set; } = true;
    public bool AutoCookies { get; set; } = true;
    public string Theme { get; set; } = "Dark";
    public List<FolderMetaEntry> Folders { get; set; } = new();
}

internal sealed class FolderMetaEntry
{
    public string Path { get; set; } = "";
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>The folder's place among its siblings; null for none, which sorts by name after the rest.</summary>
    public int? Order { get; set; }
    public string? DefaultBaseUrl { get; set; }
    public string? DefaultCertThumbprint { get; set; }
}

internal sealed class FolderChainFile
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string? EnvironmentName { get; set; }
    public int Order { get; set; }
    public List<ChainStep> Steps { get; set; } = new();
}

internal sealed class FolderWorkspaceLocalSecrets
{
    public int SchemaVersion { get; set; } = 1;
    public Dictionary<string, string> Secrets { get; set; } = new(StringComparer.Ordinal);
}

internal sealed class FolderTransportDto
{
    [JsonIgnore] public ProxyMode Proxy { get; set; } = ProxyMode.System;
    [JsonPropertyName("proxy")] public int ProxyNumber { get => (int)Proxy; set => Proxy = (ProxyMode)value; }
    public string? ProxyUrl { get; set; }
    public string? ProxyUser { get; set; }
    public bool FollowRedirects { get; set; } = true;
    public int MaxRedirects { get; set; } = 20;
    public bool Decompress { get; set; } = true;
    [JsonIgnore] public HttpVersionMode Version { get; set; } = HttpVersionMode.Auto;
    [JsonPropertyName("version")] public int VersionNumber { get => (int)Version; set => Version = (HttpVersionMode)value; }
    public int Retries { get; set; }
    public string RetryOn { get; set; } = "429,502,503,504";
    public int RetryDelayMs { get; set; } = 500;
    public bool RetryOnTransportError { get; set; } = true;
    public bool HonorRetryAfter { get; set; } = true;
    public bool RetryUnsafeMethods { get; set; }
    public string? NoProxy { get; set; }
    [JsonIgnore] public RevocationMode Revocation { get; set; } = RevocationMode.None;
    [JsonPropertyName("revocation")] public int RevocationNumber { get => (int)Revocation; set => Revocation = (RevocationMode)value; }
    public bool RevocationStrict { get; set; }
}

internal sealed class FolderCaptureDto
{
    public bool Enabled { get; set; } = true;
    public string Variable { get; set; } = "";
    [JsonIgnore] public CaptureSource Source { get; set; } = CaptureSource.Body;
    [JsonPropertyName("source")] public int SourceNumber { get => (int)Source; set => Source = (CaptureSource)value; }
    public string Path { get; set; } = "";
}

internal sealed class FolderAssertionDto
{
    public bool Enabled { get; set; } = true;
    [JsonIgnore] public AssertTarget Target { get; set; } = AssertTarget.Status;
    [JsonPropertyName("target")] public int TargetNumber { get => (int)Target; set => Target = (AssertTarget)value; }
    public string Path { get; set; } = "";
    [JsonIgnore] public AssertOp Op { get; set; } = AssertOp.Equals;
    [JsonPropertyName("op")] public int OpNumber { get => (int)Op; set => Op = (AssertOp)value; }
    public string Value { get; set; } = "";
}

internal sealed class FolderFormPartDto
{
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = "";
    public bool IsFile { get; set; }
    public string Value { get; set; } = "";
    public string? ContentType { get; set; }
    public string? FileName { get; set; }
}

internal sealed class FolderHeaderDto
{
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

internal sealed class FolderParamDto
{
    public bool Enabled { get; set; } = true;
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

/// <summary>Summary produced by <see cref="FolderWorkspace.InspectStatus"/>.</summary>
public sealed class FolderWorkspaceStatus
{
    public string DirectoryPath { get; init; } = "";
    public bool HasManifest { get; init; }
    public int SchemaVersion { get; init; }
    public int FolderCount { get; init; }
    public int RequestCount { get; init; }
    public int ChainCount { get; init; }
    public int EnvironmentCount { get; init; }
    public int TrustedServerCertCount { get; init; }
    public bool HasLocalSecretsFile { get; init; }
    public int LocalSecretEntryCount { get; init; }
    public bool LocalSecretsReadable { get; init; }
    public bool GitIgnoreProtectsSecrets { get; init; }
    public bool GitIgnoreProtectsHistory { get; init; }
    public List<string> Warnings { get; init; } = new();
}

/// <summary>Deterministic bidirectional serializer between <see cref="AppState"/> and a Git-native
/// plain-text folder workspace (<c>certapi-workspace.json</c>, <c>collections/**/*.http</c>,
/// <c>chains/*.chain.json</c>, <c>environments/*.env</c>, and gitignored DPAPI-encrypted
/// <c>.env.local</c>). Tracked files never contain plaintext secrets, response baselines
/// (<c>KnownGood</c>), or captured session tokens/cookies.</summary>
public static class FolderWorkspace
{
    public const string ManifestFileName = "certapi-workspace.json";
    public const string LocalSecretsFileName = ".env.local";
    public const string CollectionsDirName = "collections";
    public const string ChainsDirName = "chains";
    public const string EnvironmentsDirName = "environments";
    public const string SecretPlaceholder = "{{secret}}";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>A file somebody may have written by hand. One in another encoding is refused: its accents
    /// would be sent as replacement characters, and lost from the file on the next save.</summary>
    private static string ReadText(string file)
    {
        try { return AppState.ReadSharedText(file, StrictUtf8); }
        catch (DecoderFallbackException)
        {
            throw new FormatException($"'{Path.GetFileName(file)}' is not UTF-8 text. Save it as UTF-8 (in Windows PowerShell: Set-Content -Encoding utf8).");
        }
    }

    private static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static readonly string[] RequiredGitIgnoreEntries =
    {
        ".env.local",
        ".certapi.history.*"
    };

    /// <summary>Initialize an empty Git-native folder workspace on disk. When <paramref name="force"/>
    /// is true, rewrites <c>certapi-workspace.json</c> and ensures <c>.gitignore</c> / standard
    /// subdirectories exist without deleting existing <c>.http</c>, <c>.chain.json</c>, <c>.env</c>,
    /// or <c>.env.local</c> files.</summary>
    public static void Init(string directoryPath, bool force = false)
    {
        string root = ValidateRootPath(directoryPath);
        WorkspaceStore.RunWithLock(root, () =>
        {
            if (Directory.Exists(root))
                AssertNoReparsePointsUnder(root);

            string manifestPath = EnsureWithinRoot(root, Path.Combine(root, ManifestFileName));
            if (!force && File.Exists(manifestPath))
                throw new InvalidOperationException($"Folder workspace already initialized at '{root}'.");

            Directory.CreateDirectory(root);
            Directory.CreateDirectory(EnsureWithinRoot(root, Path.Combine(root, CollectionsDirName)));
            Directory.CreateDirectory(EnsureWithinRoot(root, Path.Combine(root, ChainsDirName)));
            Directory.CreateDirectory(EnsureWithinRoot(root, Path.Combine(root, EnvironmentsDirName)));

            var manifest = new FolderWorkspaceManifest();
            string manifestJson = JsonSerializer.Serialize(manifest, FolderWorkspaceJson.Indented.FolderWorkspaceManifest)
                .Replace("\r\n", "\n") + "\n";
            WriteAtomicText(root, manifestPath, manifestJson);
            EnsureGitIgnore(root);
        });
    }

    /// <summary>Serialize <paramref name="state"/> deterministically into <paramref name="directoryPath"/>.
    /// Fails closed when secrets are present, <paramref name="stripSecrets"/> is false, and
    /// <paramref name="protector"/> is unavailable — never writes plaintext secrets to disk.</summary>
    public static StateSaveResult Save(
        AppState state,
        string directoryPath,
        ISecretProtector? protector = null,
        bool stripSecrets = false)
    {
        ArgumentNullException.ThrowIfNull(state);
        protector ??= SecretProtection.Default;

        string root = ValidateRootPath(directoryPath);
        return WorkspaceStore.RunWithLock(root, () => SaveLocked(state, root, protector, stripSecrets));
    }

    /// <summary>The folder as it is on disk when a save starts. People write and arrange these files by
    /// hand, so a save keeps the name, place and text of every file whose content it does not change,
    /// and deletes only files that were read here and are no longer part of the workspace.</summary>
    private sealed class FolderDisk
    {
        /// <summary>One file or folder, by the name it has on disk. <see cref="Order"/> is the place it
        /// states, <see cref="int.MaxValue"/> for none, and <see cref="Text"/> what a file holds.</summary>
        internal sealed record Entry(string Name, int Order, object Item, string Text = "");

        private readonly Dictionary<(string Parent, string Id, string Name), Queue<Entry>> _entries = new();

        /// <summary>The requests whose body does not come back with the line ends it has, by name.</summary>
        public List<string> MixedLineEnds { get; } = new();

        /// <summary>Every request, chain and environment file that was read.</summary>
        public List<string> Files { get; } = new();

        /// <summary>The decrypted contents of .env.local, and which of them the files make use of.</summary>
        public FolderSecrets Secrets { get; } = new();

        /// <summary>Every entry of .env.local as it is stored.</summary>
        public Dictionary<string, string> Stored { get; } = new(StringComparer.Ordinal);

        /// <summary>How many of them this Windows user cannot decrypt.</summary>
        public int Undecryptable { get; set; }

        /// <summary>The ids this save has written secrets under. Two files copied by hand carry the same
        /// one, and would otherwise overwrite each other's secrets.</summary>
        public HashSet<string> SavedIds { get; } = new(StringComparer.Ordinal);

        /// <summary>The save drops .env.local, so it does not matter whether it can be read.</summary>
        public bool IgnoreUnreadableSecrets { get; init; }

        public void Add(string parent, string id, string? name, Entry entry)
        {
            var key = Key(parent, id, name);
            if (!_entries.TryGetValue(key, out var queue)) _entries[key] = queue = new();
            queue.Enqueue(entry);
        }

        /// <summary>The entry with this parent, id and name, each one handed out once: two files copied
        /// by hand can carry the same id.</summary>
        public Entry? Take(string parent, string id, string? name) =>
            _entries.TryGetValue(Key(parent, id, name), out var queue) && queue.TryDequeue(out var entry) ? entry : null;

        /// <summary>The id to save an item's secrets under: its own, or a new one when an earlier item of
        /// this save has it.</summary>
        public string OwnId(string id, string place)
        {
            string own = id;
            for (int n = 2; !SavedIds.Add(own); n++) own = DeterministicId($"{place}#{id}#{n}");
            return own;
        }

        private static (string, string, string) Key(string parent, string id, string? name) =>
            (parent.ToUpperInvariant(), id, MarkdownSecrets.RedactUrl(name ?? ""));
    }

    private const string ChainsParent = "chains/", EnvironmentsParent = "environments/", CollectionsParent = "collections/";

    /// <summary>The places of siblings, given out one after the other. The place its file states stays when
    /// the sibling is then read back after the one before it: files with the same place are read in the order
    /// of their names. Otherwise it is the sibling's index, or the first free place after that sibling.
    /// Siblings that state no place are sorted by file name, and so is what follows them.</summary>
    private sealed class Places
    {
        private int _last = int.MinValue;
        private string _lastName = "";

        public int Next(int index, int? stated, string fileName)
        {
            bool stays = stated > _last || stated == int.MaxValue ||
                (stated == _last && StringComparer.OrdinalIgnoreCase.Compare(_lastName, fileName) < 0);
            _last = stays ? stated!.Value
                : index > _last ? index
                : _last == int.MaxValue ? int.MaxValue : _last + 1;
            _lastName = fileName;
            return _last;
        }
    }

    /// <summary>Whether an entry of .env.local belongs to something in the workspace.</summary>
    private static bool StillOwned(string key, AppState state)
    {
        if (key.StartsWith("session/", StringComparison.Ordinal)) return true;
        foreach (var env in state.Environments)
            if (key == $"env/{env.Id}/name" ||
                env.Variables.Any(v => key == $"env/{env.Id}/{v.Key.Trim()}" || key == $"env/{env.Name}/{v.Key.Trim()}"))
                return true;
        return state.Chains.Any(c => key.StartsWith($"chain/{c.Id}/", StringComparison.Ordinal)) || AnyNode(state.Collections);

        bool AnyNode(IEnumerable<CollectionNode> nodes) => nodes.Any(n =>
            key.StartsWith($"req/{n.Id}/", StringComparison.Ordinal) ||
            key.StartsWith($"node/{n.Id}/", StringComparison.Ordinal) ||
            key.StartsWith($"folder/{n.Id}/", StringComparison.Ordinal) ||
            AnyNode(n.Children));
    }

    private static StateSaveResult SaveLocked(
        AppState state,
        string root,
        ISecretProtector protector,
        bool stripSecrets)
    {
        // Remembers how each secret read below is stored, so one that has not changed keeps that form.
        protector = new ReusingProtector(protector);
        var disk = new FolderDisk { IgnoreUnreadableSecrets = stripSecrets };
        var onDisk = new AppState();
        if (Directory.Exists(root))
        {
            AssertNoReparsePointsUnder(root);
            onDisk = LoadCore(root, protector, decryptSecrets: true, light: false, disk);
        }

        var localSecrets = new SortedDictionary<string, string>(StringComparer.Ordinal);
        var foldersMeta = new List<FolderMetaEntry>();
        var expectedFiles = new HashSet<string>(PathComparer);

        string collectionsRoot = EnsureWithinRoot(root, Path.Combine(root, CollectionsDirName));
        string chainsRoot = EnsureWithinRoot(root, Path.Combine(root, ChainsDirName));
        string envsRoot = EnsureWithinRoot(root, Path.Combine(root, EnvironmentsDirName));

        // 1. Plan all directories and file payloads purely in memory first so a fail-closed secret
        //    check aborts before creating ANY directory or mutating ANY file on disk.
        var pendingWrites = new List<(string FullPath, string Content)>();

        PlanCollectionLevel(
            state.Collections,
            root,
            collectionsRoot,
            relativePrefix: "",
            foldersMeta,
            localSecrets,
            expectedFiles,
            pendingWrites,
            disk);

        PlanChains(
            state.Chains,
            root,
            chainsRoot,
            localSecrets,
            expectedFiles,
            pendingWrites,
            disk);

        PlanEnvironments(
            state.Environments,
            root,
            envsRoot,
            localSecrets,
            expectedFiles,
            pendingWrites,
            disk);

        // Ephemeral session tokens and cookies NEVER enter tracked files. When not stripping
        // secrets, keep them encrypted inside gitignored .env.local so `send` / `token --save`
        // work transparently on folder workspaces.
        if (state.SessionTokens.Count > 0)
        {
            string tokensJson = JsonSerializer.Serialize(
                state.SessionTokens, FolderWorkspaceJson.Default.ListSessionToken);
            localSecrets["session/tokens"] = tokensJson;
        }
        if (state.SessionCookies.Count > 0)
        {
            string cookiesJson = JsonSerializer.Serialize(
                state.SessionCookies, FolderWorkspaceJson.Default.ListSessionCookie);
            localSecrets["session/cookies"] = cookiesJson;
        }

        // Fail closed BEFORE creating any directories or writing any tracked/local file if secrets
        // exist and per-user encryption is unavailable.
        var secretsAfter = new SortedDictionary<string, string>(StringComparer.Ordinal);
        if (!stripSecrets && localSecrets.Count > 0)
        {
            if (!protector.IsAvailable)
                throw new InvalidOperationException(
                    "Per-user encryption is unavailable on this system and the workspace contains secrets; " +
                    "refusing to write plaintext secrets into a Git workspace. Pass --strip-secrets to export without local secrets.");

            foreach (var (key, plain) in localSecrets)
            {
                string? cipher = protector.Protect(plain);
                if (cipher is null)
                    throw new InvalidOperationException(
                        $"Per-user encryption failed for secret '{key}'; refusing to write plaintext secrets.");
                secretsAfter[key] = cipher;
            }
        }

        // An entry goes only with what it belonged to. One that no file made use of may belong to another
        // branch, to a line that was changed by hand, or to the Windows user who can decrypt it.
        if (!stripSecrets)
            foreach (var (key, stored) in disk.Stored)
                if (!localSecrets.ContainsKey(key) && !disk.Secrets.Used.Contains(key) &&
                    (StillOwned(key, state) || !StillOwned(key, onDisk)))
                    secretsAfter[key] = SecretProtection.LooksProtected(stored) ? stored : protector.Protect(stored) ?? stored;

        // 2. Build manifest (zero secrets: redact any URL credentials in SavedBaseUrls/LastBaseUrl).
        var manifest = new FolderWorkspaceManifest
        {
            SchemaVersion = 1,
            ActiveEnvironmentId = state.ActiveEnvironmentId,
            LastCertThumbprint = state.LastCertThumbprint,
            IgnoreServerCertErrors = state.IgnoreServerCertErrors,
            TimeoutSeconds = state.TimeoutSeconds,
            LastBaseUrl = string.IsNullOrEmpty(state.LastBaseUrl) ? null : MarkdownSecrets.RedactUrl(state.LastBaseUrl),
            SavedBaseUrls = state.SavedBaseUrls.Select(u => MarkdownSecrets.RedactUrl(u)).ToList(),
            TrustedServerCerts = state.TrustedServerCerts.Select(t => new TrustedServerCert
            {
                Host = t.Host,
                Thumbprint = t.Thumbprint,
                Subject = t.Subject,
                AddedUtc = t.AddedUtc,
                Kind = t.Kind
            }).ToList(),
            AutoTokens = state.AutoTokens,
            AutoCookies = state.AutoCookies,
            Theme = state.Theme,
            Folders = foldersMeta
        };

        string manifestPath = EnsureWithinRoot(root, Path.Combine(root, ManifestFileName));
        string manifestJson = JsonSerializer.Serialize(manifest, FolderWorkspaceJson.Indented.FolderWorkspaceManifest)
            .Replace("\r\n", "\n") + "\n";

        // 3. Create directories and write all files atomically after re-verifying no reparse points.
        // A collection folder comes with its first file; the manifest keeps the empty ones.
        foreach (string dir in new[] { root, collectionsRoot, chainsRoot, envsRoot })
            Directory.CreateDirectory(dir);

        // .gitignore protects .env.local and .certapi.history.* before either is written.
        EnsureGitIgnore(root);

        // The secrets go to .env.local first and the entries no longer needed leave it last: whatever
        // stops a save in between, no secret has left a tracked file without being stored.
        var secretsDuring = new SortedDictionary<string, string>(secretsAfter, StringComparer.Ordinal);
        if (!stripSecrets)
        {
            foreach (var (key, stored) in disk.Stored) secretsDuring.TryAdd(key, stored);
            if (secretsDuring.Count > 0) WriteLocalSecrets(root, secretsDuring);
        }

        WriteAtomicText(root, manifestPath, manifestJson);
        foreach (var (fullPath, content) in pendingWrites)
            WriteAtomicText(root, fullPath, content);

        // 4. Delete the files of what is no longer in the workspace, and of what was written elsewhere.
        PruneStaleFiles(root, collectionsRoot, disk.Files, expectedFiles);

        if (stripSecrets || secretsAfter.Count != secretsDuring.Count) WriteLocalSecrets(root, secretsAfter);

        return new StateSaveResult { BackupPath = null, SecretsEncrypted = true, MixedLineEnds = disk.MixedLineEnds };
    }

    /// <summary>Writes .env.local, or deletes it when nothing is left to store.</summary>
    private static void WriteLocalSecrets(string root, SortedDictionary<string, string> secrets)
    {
        string path = EnsureWithinRoot(root, Path.Combine(root, LocalSecretsFileName));
        if (secrets.Count == 0)
        {
            if (!File.Exists(path)) return;
            AssertNoReparsePointsBetween(root, path);
            ExportFiles.Delete(path);
            return;
        }
        var file = new FolderWorkspaceLocalSecrets();
        foreach (var (key, stored) in secrets) file.Secrets[key] = stored;
        WriteAtomicText(root, path, JsonSerializer.Serialize(file, FolderWorkspaceJson.Indented.FolderWorkspaceLocalSecrets)
            .Replace("\r\n", "\n") + "\n");
    }

    /// <summary>What a save into a folder that holds a workspace already deletes there, by name.</summary>
    /// <param name="Removed">The requests, chains and environments the saved workspace does not have.</param>
    /// <param name="HandWritten">Those among them that never came from certapi: their file states no id.</param>
    /// <param name="Related">Whether the two have anything in common. If not, they are two workspaces
    /// rather than two states of one.</param>
    public sealed record Losses(List<string> Removed, List<string> HandWritten, bool Related);

    /// <summary>What saving <paramref name="state"/> into the folder would delete.</summary>
    public static Losses LossesOnSave(AppState state, string directoryPath)
    {
        var files = new FolderDisk { IgnoreUnreadableSecrets = true };
        string root = ValidateRootPath(directoryPath);
        AssertNoReparsePointsUnder(root);
        var there = Items(LoadCore(root, protector: null, decryptSecrets: false, light: false, files));
        var saved = Items(state);
        var names = new HashSet<string>(saved.Select(i => i.Name), StringComparer.OrdinalIgnoreCase);
        var ids = new HashSet<string>(saved.Select(i => i.Id), StringComparer.Ordinal);

        string collections = Path.Combine(root, CollectionsDirName);
        var derived = new HashSet<string>(StringComparer.Ordinal);
        foreach (string file in files.Files)
        {
            derived.Add("request #" + DeterministicId($"req/{NormalizeRelativePath(Path.GetRelativePath(collections, file))}"));
            derived.Add("chain #" + DeterministicId($"chain/{Path.GetFileName(file)}"));
        }

        var removed = there.Where(i => !ids.Contains(i.Id) && !names.Contains(i.Name)).ToList();
        return new(removed.Select(i => i.Name).ToList(), removed.Where(i => derived.Contains(i.Id) || i.Derived).Select(i => i.Name).ToList(),
            there.Count == 0 || there.Exists(i => ids.Contains(i.Id)));

        static List<(string Id, string Name, bool Derived)> Items(AppState s)
        {
            var items = new List<(string, string, bool)>();
            void Walk(IEnumerable<CollectionNode> nodes, string parent)
            {
                foreach (var n in nodes)
                {
                    string name = parent + MarkdownSecrets.RedactUrl(n.Name ?? "");
                    if (n.IsFolder) Walk(n.Children, name + "/");
                    else if (n.Request is not null) items.Add(($"request #{n.Id}", $"request '{name}'", false));
                }
            }
            Walk(s.Collections, "");
            foreach (var c in s.Chains) items.Add(($"chain #{c.Id}", $"chain '{MarkdownSecrets.RedactUrl(c.Name ?? "")}'", false));
            foreach (var e in s.Environments)
                items.Add(($"environment #{e.Id}", $"environment '{MarkdownSecrets.RedactUrl(e.Name ?? "")}'", e.Id == DeterministicId($"env/{e.Name}")));
            return items;
        }
    }

    /// <summary>Load a Git-native folder workspace into an <see cref="AppState"/>.</summary>
    public static AppState Load(string directoryPath, ISecretProtector? protector = null, bool light = false)
    {
        protector ??= SecretProtection.Default;
        string root = ValidateRootPath(directoryPath);
        if (!Directory.Exists(root))
            throw new DirectoryNotFoundException($"Workspace directory not found: {directoryPath}");
        AssertNoReparsePointsUnder(root, light);

        return LoadCore(root, protector, decryptSecrets: true, light: light);
    }

    /// <summary>Read folder workspace structure, settings, and names without decrypting <c>.env.local</c>
    /// (zero DPAPI calls — for tab completion, UI header counts, and batch pin lookup).</summary>
    public static AppState Peek(string directoryPath)
    {
        string root = ValidateRootPath(directoryPath);
        if (!Directory.Exists(root))
            throw new DirectoryNotFoundException($"Workspace directory not found: {directoryPath}");
        AssertNoReparsePointsUnder(root);

        return LoadCore(root, protector: null, decryptSecrets: false, light: false);
    }

    /// <summary>Inspect a folder workspace without modifying it and report counts, secret readability,
    /// and <c>.gitignore</c> protection status.</summary>
    public static FolderWorkspaceStatus InspectStatus(string directoryPath, ISecretProtector? protector = null)
    {
        protector ??= SecretProtection.Default;
        string root = ValidateRootPath(directoryPath);
        if (!Directory.Exists(root))
            throw new DirectoryNotFoundException($"Workspace directory not found: {directoryPath}");
        AssertNoReparsePointsUnder(root);

        string manifestPath = EnsureWithinRoot(root, Path.Combine(root, ManifestFileName));
        bool hasManifest = File.Exists(manifestPath);
        int schemaVersion = 0;
        if (hasManifest)
        {
            string mText = AppState.ReadSharedText(manifestPath);
            var manifest = JsonSerializer.Deserialize(mText, FolderWorkspaceJson.Indented.FolderWorkspaceManifest);
            schemaVersion = manifest?.SchemaVersion ?? 0;
        }

        var disk = new FolderDisk { IgnoreUnreadableSecrets = true };
        var state = LoadCore(root, protector, decryptSecrets: true, light: false, disk);
        int folderCount = 0, requestCount = 0;
        CountNodes(state.Collections, ref folderCount, ref requestCount);

        string localPath = EnsureWithinRoot(root, Path.Combine(root, LocalSecretsFileName));
        bool hasLocal = File.Exists(localPath);
        int localCount = 0;
        bool localReadable = true;
        if (hasLocal)
        {
            try
            {
                string lText = AppState.ReadSharedText(localPath);
                var local = JsonSerializer.Deserialize(lText, FolderWorkspaceJson.Indented.FolderWorkspaceLocalSecrets);
                localCount = local?.Secrets.Count ?? 0;
                if (disk.Undecryptable > 0) localReadable = false;
            }
            catch
            {
                localReadable = false;
            }
        }

        var (giSecrets, giHistory) = CheckGitIgnore(root);
        var warnings = new List<string>(state.SecretWarnings);
        if (disk.Undecryptable == 0 && disk.Secrets.MissingVariables is { Count: > 0 } empty)
            warnings.Add($"No value here for {Named(empty)}. Set one with --var or a capture, or type it into the file in place of {SecretPlaceholder}.");
        if (!hasManifest)
            warnings.Add($"Missing {ManifestFileName}; workspace metadata uses defaults.");
        if (!giSecrets)
            warnings.Add(".gitignore does not exclude .env.local.");
        if (!giHistory)
            warnings.Add(".gitignore does not exclude .certapi.history.*.");

        return new FolderWorkspaceStatus
        {
            DirectoryPath = root,
            HasManifest = hasManifest,
            SchemaVersion = schemaVersion,
            FolderCount = folderCount,
            RequestCount = requestCount,
            ChainCount = state.Chains.Count,
            EnvironmentCount = state.Environments.Count,
            TrustedServerCertCount = state.TrustedServerCerts.Count,
            HasLocalSecretsFile = hasLocal,
            LocalSecretEntryCount = localCount,
            LocalSecretsReadable = localReadable,
            GitIgnoreProtectsSecrets = giSecrets,
            GitIgnoreProtectsHistory = giHistory,
            Warnings = warnings
        };

        static void CountNodes(IEnumerable<CollectionNode> nodes, ref int folders, ref int requests)
        {
            foreach (var n in nodes)
            {
                if (n.IsFolder)
                {
                    folders++;
                    CountNodes(n.Children, ref folders, ref requests);
                }
                else
                {
                    requests++;
                }
            }
        }
    }

    private static AppState LoadCore(string root, ISecretProtector? protector, bool decryptSecrets, bool light, FolderDisk? disk = null)
    {
        var state = new AppState { SchemaVersion = AppState.CurrentSchemaVersion };

        string manifestPath = EnsureWithinRoot(root, Path.Combine(root, ManifestFileName));
        FolderWorkspaceManifest? manifest = null;
        if (File.Exists(manifestPath))
        {
            string json = AppState.ReadSharedText(manifestPath);
            manifest = JsonSerializer.Deserialize(json, FolderWorkspaceJson.Indented.FolderWorkspaceManifest)
                ?? throw new FormatException($"Could not parse {ManifestFileName}.");
            state.ActiveEnvironmentId = manifest.ActiveEnvironmentId;
            state.LastCertThumbprint = manifest.LastCertThumbprint;
            state.IgnoreServerCertErrors = manifest.IgnoreServerCertErrors;
            state.TimeoutSeconds = manifest.TimeoutSeconds > 0 ? manifest.TimeoutSeconds : 100;
            state.LastBaseUrl = manifest.LastBaseUrl;
            state.SavedBaseUrls = manifest.SavedBaseUrls ?? new();
            state.TrustedServerCerts = manifest.TrustedServerCerts ?? new();
            state.AutoTokens = manifest.AutoTokens;
            state.AutoCookies = manifest.AutoCookies;
            state.Theme = string.IsNullOrWhiteSpace(manifest.Theme) ? "Dark" : manifest.Theme;
        }

        // Load and optionally decrypt .env.local
        var secrets = disk?.Secrets ?? new FolderSecrets();
        if (decryptSecrets && protector is not null)
            LoadLocalSecrets(root, protector, secrets, state.SecretWarnings, light, disk);

        // Restore session tokens / cookies from .env.local
        if (secrets.Take("session/tokens") is { Length: > 0 } tokensJson)
        {
            try
            {
                var tokens = JsonSerializer.Deserialize(tokensJson, FolderWorkspaceJson.Default.ListSessionToken);
                if (tokens is not null) state.SessionTokens = tokens;
            }
            catch { state.SecretWarnings.Add("Could not read saved session tokens from .env.local."); }
        }
        if (secrets.Take("session/cookies") is { Length: > 0 } cookiesJson)
        {
            try
            {
                var cookies = JsonSerializer.Deserialize(cookiesJson, FolderWorkspaceJson.Default.ListSessionCookie);
                if (cookies is not null) state.SessionCookies = cookies;
            }
            catch { state.SecretWarnings.Add("Could not read saved session cookies from .env.local."); }
        }

        // Load environments (always loaded, even in light mode)
        string envsRoot = EnsureWithinRoot(root, Path.Combine(root, EnvironmentsDirName));
        if (Directory.Exists(envsRoot))
            LoadEnvironments(root, envsRoot, secrets, state.Environments, disk);

        if (!light)
        {
            // Load collections
            string collectionsRoot = EnsureWithinRoot(root, Path.Combine(root, CollectionsDirName));
            var folderMetaByPath = new Dictionary<string, FolderMetaEntry>(StringComparer.OrdinalIgnoreCase);
            if (manifest?.Folders is { } fmList)
            {
                foreach (var fm in fmList)
                {
                    if (HasUnsafeRelativeSegments(fm.Path))
                        throw new InvalidOperationException($"Manifest folder path '{fm.Path}' escapes workspace root.");
                    string norm = NormalizeRelativePath(fm.Path);
                    if (norm.Length > 0) folderMetaByPath[norm] = fm;
                }
            }
            if (Directory.Exists(collectionsRoot) || folderMetaByPath.Count > 0)
                LoadCollections(root, collectionsRoot, folderMetaByPath, secrets, state.Collections, disk);

            // Load chains
            string chainsRoot = EnsureWithinRoot(root, Path.Combine(root, ChainsDirName));
            if (Directory.Exists(chainsRoot))
                LoadChains(root, chainsRoot, secrets, state.Chains, disk);
        }

        // Without the warning the request goes out with an empty header and the server's refusal is all
        // there is to see. What cannot be decrypted has its own warnings.
        if (decryptSecrets && secrets.Missing.Count > 0 && state.SecretWarnings.Count == 0)
            state.SecretWarnings.Add($"{LocalSecretsFileName} has no value for {Named(secrets.Missing)}. A header, parameter or sign-in is sent empty without it, " +
                $"and an address or a body with the word {MarkdownSecrets.StandIn} in its place. " +
                $"Type it into the file in place of {SecretPlaceholder} or {MarkdownSecrets.StandIn}; the next save moves it to {LocalSecretsFileName}.");

        return state;
    }

    private static string Named(List<string> places)
    {
        var names = places.Distinct(StringComparer.Ordinal).ToList();
        return string.Join(", ", names.Take(3)) + (names.Count > 3 ? $" and {names.Count - 3} more" : "");
    }

    private static void LoadLocalSecrets(
        string root,
        ISecretProtector protector,
        FolderSecrets secrets,
        List<string> warnings,
        bool light,
        FolderDisk? disk)
    {
        string localPath = EnsureWithinRoot(root, Path.Combine(root, LocalSecretsFileName));
        if (!File.Exists(localPath)) return;

        FolderWorkspaceLocalSecrets? stored;
        try
        {
            string json = AppState.ReadSharedText(localPath);
            stored = JsonSerializer.Deserialize(json, FolderWorkspaceJson.Indented.FolderWorkspaceLocalSecrets);
        }
        catch (FileNotFoundException) { return; }   // the last secret in it was just removed
        catch (Exception ex)
        {
            string why = ImportText.Reason(ex);
            // A save writes this file anew from what was read, so it must not go on without it.
            if (disk is { IgnoreUnreadableSecrets: false })
                throw new InvalidOperationException(
                    $"Could not read {LocalSecretsFileName}, and saving would replace the secrets in it: {why}", ex);
            // The secrets are there, so a request must not go out as if there were none.
            if (disk is null && ex is IOException or UnauthorizedAccessException)
                throw new IOException($"Could not read {LocalSecretsFileName}, which holds the secrets: {why}", ex);
            warnings.Add($"Could not read {LocalSecretsFileName}: {why}");
            return;
        }
        if (stored?.Secrets is null) return;

        bool anyFailed = false;
        foreach (var (key, val) in stored.Secrets)
        {
            if (disk is not null) disk.Stored[key] = val;
            if (light && !key.StartsWith("env/", StringComparison.Ordinal) &&
                !key.StartsWith("session/", StringComparison.Ordinal))
                continue;

            if (SecretProtection.LooksProtected(val))
            {
                string? plain = protector.Unprotect(val);
                if (plain is null)
                {
                    warnings.Add($"Could not decrypt local secret '{key}' in {LocalSecretsFileName} — it is kept there and left empty here.");
                    anyFailed = true;
                    if (disk is not null) disk.Undecryptable++;
                }
                else
                {
                    secrets.Values[key] = plain;
                }
            }
            else
            {
                // Refuse to silently trust unexpected plaintext if the file was tampered with? No,
                // keep backward tolerance like StateSecrets while flagging nothing lost.
                secrets.Values[key] = val;
            }
        }
        if (anyFailed)
            warnings.Add("Secrets in .env.local are encrypted for your Windows user — copy from another user or machine cannot be decrypted.");
    }

    // =========================================================================
    // Planning & Serialization (Save)
    // =========================================================================

    private static void PlanCollectionLevel(
        IList<CollectionNode> nodes,
        string root,
        string currentDir,
        string relativePrefix,
        List<FolderMetaEntry> foldersMeta,
        SortedDictionary<string, string> localSecrets,
        HashSet<string> expectedFiles,
        List<(string FullPath, string Content)> pendingWrites,
        FolderDisk disk)
    {
        if (nodes.Count == 0) return;

        // Pre-compute safe redacted display names & base slugs (never allowing URL credentials from
        // auto-named imports into filenames, # @name, or certapi-workspace.json) and detect
        // case-insensitive collisions among siblings.
        // What is already on disk under this parent and name stays where it is.
        var baseKeys = new List<(CollectionNode Node, string SafeName, string BaseSlug, string EntryKey, FolderDisk.Entry? OnDisk)>(nodes.Count);
        var keyCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var allocated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < nodes.Count; i++)
        {
            var n = nodes[i];
            string safeName = MarkdownSecrets.RedactUrl(n.Name ?? "");
            string baseSlug = Slugify(safeName, n.IsFolder ? "folder" : "request");
            string entryKey = n.IsFolder ? baseSlug : baseSlug + ".http";
            n.Id = EnsureId(n.Id, relativePrefix + "/" + safeName + "#" + i);
            var onDisk = disk.Take(CollectionsParent + relativePrefix, n.Id, n.Name);
            if (onDisk?.Item is CollectionNode there && there.IsFolder == n.IsFolder) allocated.Add(onDisk.Name);
            else
            {
                onDisk = null;
                keyCounts[entryKey] = keyCounts.TryGetValue(entryKey, out int c) ? c + 1 : 1;
            }
            baseKeys.Add((n, safeName, baseSlug, entryKey, onDisk));
        }

        var places = new Places();

        for (int i = 0; i < baseKeys.Count; i++)
        {
            var (node, safeName, baseSlug, entryKey, onDisk) = baseKeys[i];
            string givenId = node.Id;
            if (!node.IsFolder && node.Request is { } r && (safeName != (node.Name ?? "") || HasSecrets(node, safeName, r)))
                node.Id = disk.OwnId(givenId, $"{relativePrefix}/{safeName}");
            string nodeId = node.Id;

            if (!string.Equals(safeName, node.Name ?? "", StringComparison.Ordinal))
                localSecrets[$"node/{nodeId}/name"] = node.Name ?? "";

            string slug = onDisk is null ? baseSlug : onDisk.Name;
            string candidateName = node.IsFolder || onDisk is not null ? slug : slug + ".http";

            if (onDisk is null && (keyCounts[entryKey] > 1 || allocated.Contains(candidateName)))
            {
                string shortId = ShortId(nodeId);
                slug = $"{TrimForSuffix(baseSlug, shortId.Length + 1)}-{shortId}";
                candidateName = node.IsFolder ? slug : slug + ".http";

                int disambig = 2;
                while (allocated.Contains(candidateName))
                {
                    string suff = $"{shortId}-{disambig++}";
                    slug = $"{TrimForSuffix(baseSlug, suff.Length + 1)}-{suff}";
                    candidateName = node.IsFolder ? slug : slug + ".http";
                }
            }
            allocated.Add(candidateName);

            if (node.IsFolder)
            {
                string relPath = string.IsNullOrEmpty(relativePrefix) ? slug : $"{relativePrefix}/{slug}";
                string subDir = EnsureWithinRoot(root, Path.Combine(currentDir, slug));

                string? safeDefaultBase = node.DefaultBaseUrl;
                if (!string.IsNullOrEmpty(safeDefaultBase))
                {
                    string redacted = MarkdownSecrets.RedactUrl(safeDefaultBase);
                    if (!string.Equals(redacted, safeDefaultBase, StringComparison.Ordinal))
                    {
                        localSecrets[$"folder/{nodeId}/defaultBaseUrl"] = safeDefaultBase;
                        safeDefaultBase = redacted;
                    }
                }

                foldersMeta.Add(new FolderMetaEntry
                {
                    Path = relPath,
                    Id = nodeId,
                    Name = safeName,
                    Order = places.Next(i, onDisk?.Order, slug) is var place and not int.MaxValue ? place : null,
                    DefaultBaseUrl = safeDefaultBase,
                    DefaultCertThumbprint = node.DefaultCertThumbprint
                });

                PlanCollectionLevel(
                    node.Children,
                    root,
                    subDir,
                    relPath,
                    foldersMeta,
                    localSecrets,
                    expectedFiles,
                    pendingWrites,
                    disk);
            }
            else if (node.Request is { } req)
            {
                string filePath = EnsureWithinRoot(root, Path.Combine(currentDir, candidateName));
                expectedFiles.Add(filePath);
                bool same = onDisk?.Item is CollectionNode { Request: { } was } wasNode &&
                    SameRequest(wasNode, was, node, req, safeName, onDisk.Text);
                int order = places.Next(i, same ? onDisk!.Order : null, candidateName);
                string httpContent = SerializeRequestHttp(node, safeName, order, req, localSecrets);
                if (req.Body is { } sent && sent.Contains('\r') && sent != WithCrlf(sent) && !localSecrets.ContainsKey($"req/{nodeId}/body"))
                    disk.MixedLineEnds.Add(string.IsNullOrEmpty(relativePrefix) ? safeName : $"{relativePrefix}/{safeName}");
                if (same)
                {
                    // Only the line that says otherwise changes in a file that is right already.
                    httpContent = onDisk!.Text;
                    if (order != onDisk.Order)
                        httpContent = SetDirective(httpContent, "# @certapi.order ", order == int.MaxValue ? null : order.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    if (nodeId != givenId) httpContent = SetDirective(httpContent, "# @certapi.id ", nodeId);
                }
                if (!same || httpContent != onDisk!.Text) pendingWrites.Add((filePath, httpContent));
            }
        }
    }

    /// <summary>Whether a request file already says what a save would write, its id and its place among
    /// its siblings aside, with every secret left out of it.</summary>
    private static bool SameRequest(CollectionNode wasNode, RequestModel was, CollectionNode node, RequestModel now, string safeName, string text)
    {
        string givenId = node.Id;
        node.Id = wasNode.Id;
        try
        {
            var secrets = new SortedDictionary<string, string>(StringComparer.Ordinal);
            if (SerializeRequestHttp(wasNode, safeName, int.MaxValue, was, secrets) !=
                SerializeRequestHttp(node, safeName, int.MaxValue, now, new(StringComparer.Ordinal))) return false;
            if (secrets.Count == 0 && safeName == (node.Name ?? "")) return true;
        }
        finally { node.Id = givenId; }

        // Read without .env.local, the file has a secret only when one was typed into it. It is then
        // written again without it.
        var bare = ParseRequestHttp("", safeName, text, new FolderSecrets()).Node;
        string bareName = MarkdownSecrets.RedactUrl(bare.Name);
        return bareName == bare.Name && !HasSecrets(bare, bareName, bare.Request!);
    }

    private static bool HasSecrets(CollectionNode node, string safeName, RequestModel request)
    {
        var secrets = new SortedDictionary<string, string>(StringComparer.Ordinal);
        SerializeRequestHttp(node, safeName, int.MaxValue, request, secrets);
        return secrets.Count > 0;
    }

    /// <summary>The text with one <c># @certapi.</c> line set to a value, added at the top when there is
    /// none, or taken out for null. The rest stays as it was written.</summary>
    private static string SetDirective(string text, string directive, string? value, bool anywhere = false)
    {
        var lines = text.Split('\n').ToList();
        for (int i = 0; i < lines.Count; i++)
        {
            string line = lines[i].Trim();
            if (line.StartsWith(directive, StringComparison.Ordinal))
            {
                if (value is null) lines.RemoveAt(i);
                else lines[i] = directive + value + (lines[i].EndsWith('\r') ? "\r" : "");
                return string.Join('\n', lines);
            }
            if (!anywhere && line.Length > 0 && line[0] != '#' && !line.StartsWith("//", StringComparison.Ordinal)) break;
        }
        return value is null ? text : directive + value + (text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n") + text;
    }

    /// <summary>The text with every line end (CRLF, LF or CR) written as CRLF.</summary>
    private static string WithCrlf(string text) =>
        text.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\n", "\r\n");

    private static string SerializeRequestHttp(
        CollectionNode node,
        string safeName,
        int order,
        RequestModel r,
        SortedDictionary<string, string> localSecrets)
    {
        string id = node.Id;
        var sb = new StringBuilder();

        string LeaveOut(string list, string name, string value)
        {
            int n = 0;
            while (!localSecrets.TryAdd(FolderSecrets.RowKey(id, list, n, name), value)) n++;
            return SecretPlaceholder;
        }

        sb.Append("# @name ").AppendLine(SanitizeDirectiveValue(safeName));
        sb.Append("# @certapi.id ").AppendLine(SanitizeDirectiveValue(id));
        if (order != int.MaxValue)
            sb.Append("# @certapi.order ").AppendLine(order.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (!string.IsNullOrEmpty(r.Body) && SecondRequestLine(r.Body.Replace("\r\n", "\n").Split('\n'), 0) >= 0)
            sb.AppendLine("# @certapi.literalBody true");
        if (r.Body is { } text && text.Contains('\r') && text == WithCrlf(text))
            sb.AppendLine("# @certapi.body-eol crlf");

        // BaseUrl (externalize if it contains userinfo/query secrets)
        string? safeBaseUrl = null;
        if (!string.IsNullOrEmpty(r.BaseUrl))
        {
            string baseUrl = OnOneLine(r.BaseUrl);
            string redacted = MarkdownSecrets.RedactUrl(baseUrl);
            if (!string.Equals(redacted, baseUrl, StringComparison.Ordinal))
            {
                localSecrets[$"req/{id}/baseUrl"] = baseUrl;
                safeBaseUrl = redacted;
            }
            else
            {
                safeBaseUrl = baseUrl;
            }
            sb.Append("# @certapi.baseUrl ").AppendLine(SanitizeDirectiveValue(safeBaseUrl));
        }

        // Auth (NEVER write literal AuthSecret into .http!)
        string authType = SavedAuth.Normalize(r.AuthType);
        if (!string.Equals(authType, "Auto", StringComparison.Ordinal))
            sb.Append("# @certapi.auth.type ").AppendLine(SanitizeDirectiveValue(authType));
        if (!string.IsNullOrEmpty(r.AuthUser))
            sb.Append("# @certapi.auth.user ").AppendLine(SanitizeDirectiveValue(r.AuthUser));
        if (!string.IsNullOrEmpty(r.AuthScope))
            sb.Append("# @certapi.auth.scope ").AppendLine(SanitizeDirectiveValue(r.AuthScope));
        if (!string.IsNullOrEmpty(r.AuthSecret))
        {
            if (!IsExternalizableSecret(r.AuthSecret))
                sb.Append("# @certapi.auth.secretRef ").AppendLine(SanitizeDirectiveValue(r.AuthSecret));
            else
                localSecrets[$"req/{id}/authSecret"] = r.AuthSecret;
        }

        if (!string.IsNullOrEmpty(r.CertThumbprint))
            sb.Append("# @certapi.certThumbprint ").AppendLine(SanitizeDirectiveValue(r.CertThumbprint));
        if (r.IgnoreServerCert)
            sb.AppendLine("# @certapi.ignoreServerCert true");
        if (r.TimeoutSeconds != 100)
            sb.Append("# @certapi.timeout ").AppendLine(r.TimeoutSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (!string.Equals(r.ContentType, "application/json", StringComparison.Ordinal))
            sb.Append("# @certapi.contentType ").AppendLine(SanitizeDirectiveValue(r.ContentType ?? ""));

        // Transport (NEVER write ProxyPassword; redact ProxyUrl if it carries creds)
        if (!string.IsNullOrEmpty(r.Transport.ProxyPassword))
            localSecrets[$"req/{id}/proxyPassword"] = r.Transport.ProxyPassword;

        string? safeProxyUrl = r.Transport.ProxyUrl;
        if (!string.IsNullOrEmpty(safeProxyUrl))
        {
            string redactedProxy = MarkdownSecrets.RedactUrl(safeProxyUrl);
            if (!string.Equals(redactedProxy, safeProxyUrl, StringComparison.Ordinal))
            {
                localSecrets[$"req/{id}/proxyUrl"] = safeProxyUrl;
                safeProxyUrl = redactedProxy;
            }
        }
        if (HasNonDefaultTransport(r.Transport, safeProxyUrl))
        {
            var tDto = new FolderTransportDto
            {
                Proxy = r.Transport.Proxy,
                ProxyUrl = safeProxyUrl,
                ProxyUser = r.Transport.ProxyUser,
                FollowRedirects = r.Transport.FollowRedirects,
                MaxRedirects = r.Transport.MaxRedirects,
                Decompress = r.Transport.Decompress,
                Version = r.Transport.Version,
                Retries = r.Transport.Retries,
                RetryOn = r.Transport.RetryOn,
                RetryDelayMs = r.Transport.RetryDelayMs,
                RetryOnTransportError = r.Transport.RetryOnTransportError,
                HonorRetryAfter = r.Transport.HonorRetryAfter,
                RetryUnsafeMethods = r.Transport.RetryUnsafeMethods,
                NoProxy = r.Transport.NoProxy,
                Revocation = r.Transport.Revocation,
                RevocationStrict = r.Transport.RevocationStrict
            };
            sb.Append("# @certapi.transport ")
              .AppendLine(JsonSerializer.Serialize(tDto, FolderWorkspaceJson.Default.FolderTransportDto));
        }

        // Captures
        foreach (var c in r.Captures)
        {
            var cDto = new FolderCaptureDto
            {
                Enabled = c.Enabled,
                Variable = c.Variable,
                Source = c.Source,
                Path = c.Path
            };
            sb.Append("# @certapi.capture ")
              .AppendLine(JsonSerializer.Serialize(cDto, FolderWorkspaceJson.Default.FolderCaptureDto));
        }

        // Assertions
        foreach (var a in r.Assertions)
        {
            var aDto = new FolderAssertionDto
            {
                Enabled = a.Enabled,
                Target = a.Target,
                Path = a.Path,
                Op = a.Op,
                Value = a.Value
            };
            sb.Append("# @certapi.assertion ")
              .AppendLine(JsonSerializer.Serialize(aDto, FolderWorkspaceJson.Default.FolderAssertionDto));
        }

        // Multipart form parts
        if (r.IsMultipart)
        {
            sb.AppendLine("# @certapi.multipart true");
            foreach (var fp in r.FormParts)
            {
                string val = fp.Value ?? "";
                if (!fp.IsFile && MarkdownSecrets.IsSecretField(fp.Name) && IsExternalizableSecret(val))
                    val = LeaveOut("formPart", fp.Name, val);
                var fpDto = new FolderFormPartDto
                {
                    Enabled = fp.Enabled,
                    Name = fp.Name,
                    IsFile = fp.IsFile,
                    Value = val,
                    ContentType = fp.ContentType,
                    FileName = fp.FileName
                };
                sb.Append("# @certapi.formPart ")
                  .AppendLine(JsonSerializer.Serialize(fpDto, FolderWorkspaceJson.Default.FolderFormPartDto));
            }
        }

        // Path & QueryParams
        string rawPath = OnOneLine(r.Path ?? "");
        string safePath = MarkdownSecrets.RedactUrl(rawPath);
        if (!string.Equals(safePath, rawPath, StringComparison.Ordinal))
            localSecrets[$"req/{id}/path"] = rawPath;

        bool pathHasQueryOrFragment = rawPath.Contains('?') || rawPath.Contains('#') ||
            !string.Equals(safePath, rawPath, StringComparison.Ordinal);

        if (pathHasQueryOrFragment)
            sb.Append("# @certapi.rawPath ").AppendLine(SanitizeDirectiveValue(safePath));

        var safeEnabledParams = new List<KeyValuePair<string, string>>();
        foreach (var p in r.QueryParams)
        {
            string val = p.Value ?? "";
            bool isSecretParam = MarkdownSecrets.IsSecretField(p.Key) && IsExternalizableSecret(val);

            if (p.Enabled && !string.IsNullOrWhiteSpace(p.Key))
            {
                if (isSecretParam) val = LeaveOut("param/enabled", p.Key, val);
                safeEnabledParams.Add(new KeyValuePair<string, string>(p.Key.Trim(), val));
                if (pathHasQueryOrFragment)
                {
                    var pDto = new FolderParamDto { Enabled = true, Key = p.Key, Value = val };
                    sb.Append("# @certapi.param ")
                      .AppendLine(JsonSerializer.Serialize(pDto, FolderWorkspaceJson.Default.FolderParamDto));
                }
            }
            else
            {
                if (isSecretParam) val = LeaveOut("param/disabled", p.Key, val);
                var pDto = new FolderParamDto { Enabled = p.Enabled, Key = p.Key, Value = val };
                sb.Append("# @certapi.disabledParam ")
                  .AppendLine(JsonSerializer.Serialize(pDto, FolderWorkspaceJson.Default.FolderParamDto));
            }
        }

        // Disabled headers & non-wire-safe enabled headers (empty name, comment-prefixed, or containing ':'/CR/LF)
        var wireEnabledHeaders = new List<HeaderRow>();
        foreach (var h in r.Headers)
        {
            string hName = h.Name ?? "";
            string hVal = h.Value ?? "";
            if (!h.Enabled)
            {
                if (SecretHeaders.IsSecret(hName) && IsExternalizableSecret(hVal)) hVal = LeaveOut("header/disabled", hName, hVal);
                var hDto = new FolderHeaderDto { Enabled = false, Name = hName, Value = hVal };
                sb.Append("# @certapi.disabledHeader ")
                  .AppendLine(JsonSerializer.Serialize(hDto, FolderWorkspaceJson.Default.FolderHeaderDto));
                continue;
            }

            // Skip completely empty placeholder rows created by GUI/importers.
            if (string.IsNullOrWhiteSpace(hName) && string.IsNullOrWhiteSpace(hVal))
                continue;

            string trimmedName = hName.Trim();
            bool safeForWireHeader = trimmedName.Length > 0 &&
                !trimmedName.StartsWith('#') &&
                !trimmedName.StartsWith("//", StringComparison.Ordinal) &&
                !trimmedName.Contains(':') &&
                trimmedName.IndexOfAny(new[] { '\r', '\n' }) < 0 &&
                hVal.IndexOfAny(new[] { '\r', '\n' }) < 0;

            if (!safeForWireHeader)
            {
                if (SecretHeaders.IsSecret(hName) && IsExternalizableSecret(hVal)) hVal = LeaveOut("header/directive", hName, hVal);
                var hDto = new FolderHeaderDto { Enabled = true, Name = hName, Value = hVal };
                sb.Append("# @certapi.header ")
                  .AppendLine(JsonSerializer.Serialize(hDto, FolderWorkspaceJson.Default.FolderHeaderDto));
                continue;
            }

            wireEnabledHeaders.Add(h);
        }

        // Request line (clean runnable .http syntax, zero plaintext secrets)
        string method = string.IsNullOrWhiteSpace(r.Method) ? "GET" : InCapitals(r.Method.Trim());
        // Written as it is, it would keep the whole workspace from being read again.
        if (MethodEnd(method) != method.Length || !IsHttpMethodToken(method) || method.AsSpan().ContainsAny('\r', '\n'))
            throw new InvalidOperationException(
                $"The request '{safeName}' cannot be saved: '{SanitizeDirectiveValue(method)}' is not an HTTP method. " +
                "A method is one word that starts with a letter, or a {{variable}}.");
        string requestUrl = RequestLineUrl(safeBaseUrl, safePath, safeEnabledParams, pathHasQueryOrFragment);
        if (string.IsNullOrWhiteSpace(requestUrl)) requestUrl = "/";
        sb.Append(method).Append(' ').AppendLine(requestUrl);

        // Wire-safe enabled headers
        foreach (var h in wireEnabledHeaders)
        {
            string name = h.Name.Trim();
            string val = h.Value ?? "";
            if (SecretHeaders.IsSecret(name) && IsExternalizableSecret(val)) val = LeaveOut("header/enabled", name, val);
            sb.Append(name).Append(": ").AppendLine(val);
        }

        // Body (redact secret JSON / form fields and externalize original to .env.local).
        // Always terminate with a single sentinel '\n' so ParseRequestHttp trimming one trailing
        // empty line preserves whether r.Body itself ended with '\n'.
        if (!string.IsNullOrEmpty(r.Body))
        {
            string? effectiveCt = MarkdownSecrets.BodyContentType(r.ContentType, r.Headers);
            string safeBody = MarkdownSecrets.RedactBody(r.Body, effectiveCt, includeSecrets: false);
            if (!string.Equals(safeBody, r.Body, StringComparison.Ordinal))
                localSecrets[$"req/{id}/body"] = r.Body;
            sb.AppendLine();
            sb.Append(safeBody.Replace("\r\n", "\n"));
            sb.Append('\n');
        }

        return sb.ToString().Replace("\r\n", "\n");
    }

    /// <summary>An address with its line breaks percent-encoded, as they are when it is sent: what comes after
    /// one would be read as a header or as the body.</summary>
    private static string OnOneLine(string address) => address.Replace("\r", "%0D").Replace("\n", "%0A");

    /// <summary>The address in the request line. A path with a query or a fragment of its own
    /// (<paramref name="rawPath"/>) is kept as it is, with the parameters added to it.</summary>
    private static string RequestLineUrl(string? baseUrl, string path, List<KeyValuePair<string, string>> parameters, bool rawPath)
    {
        if (!rawPath) return RequestUrl.EffectiveTemplate(baseUrl, path, parameters);
        string combined = UrlHelper.Combine(baseUrl, path);
        if (parameters.Count == 0) return combined;
        int hash = combined.IndexOf('#');
        string head = hash >= 0 ? combined[..hash] : combined;
        string sep = !head.Contains('?') ? "?" : head.EndsWith('?') || head.EndsWith('&') ? "" : "&";
        return head + sep + QueryString.BuildTemplate(parameters) + (hash >= 0 ? combined[hash..] : "");
    }

    private static void PlanChains(
        IList<RequestChain> chains,
        string root,
        string chainsRoot,
        SortedDictionary<string, string> localSecrets,
        HashSet<string> expectedFiles,
        List<(string FullPath, string Content)> pendingWrites,
        FolderDisk disk)
    {
        if (chains.Count == 0) return;

        var safeNames = chains.Select(c => MarkdownSecrets.RedactUrl(c.Name ?? "")).ToList();
        var baseSlugs = safeNames.Select(n => Slugify(n, "chain")).ToList();
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var allocated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var onDisk = new FolderDisk.Entry?[chains.Count];
        for (int i = 0; i < chains.Count; i++)
        {
            chains[i].Id = EnsureId(chains[i].Id, $"chain/{safeNames[i]}#{i}");
            onDisk[i] = disk.Take(ChainsParent, chains[i].Id, chains[i].Name);
            if (onDisk[i] is { } there) allocated.Add(there.Name);
            else counts[baseSlugs[i]] = counts.TryGetValue(baseSlugs[i], out int n) ? n + 1 : 1;
        }

        var places = new Places();
        for (int i = 0; i < chains.Count; i++)
        {
            var chain = chains[i];
            string safeName = safeNames[i];
            if (!string.Equals(safeName, chain.Name ?? "", StringComparison.Ordinal))
                localSecrets[$"chain/{chain.Id}/name"] = chain.Name ?? "";

            string fileName = onDisk[i]?.Name ??
                DisambiguateSlug(baseSlugs[i], counts[baseSlugs[i]] > 1, chain.Id, ".chain.json", allocated) + ".chain.json";
            string filePath = EnsureWithinRoot(root, Path.Combine(chainsRoot, fileName));
            expectedFiles.Add(filePath);

            bool same = onDisk[i]?.Item is RequestChain was &&
                SerializeChain(was, safeName, 0) == SerializeChain(chain, safeName, 0) &&
                (safeName == (chain.Name ?? "") || disk.Secrets.Values.ContainsKey($"chain/{chain.Id}/name"));
            int order = places.Next(i, same ? onDisk[i]!.Order : null, fileName);
            if (!same || order != onDisk[i]!.Order) pendingWrites.Add((filePath, SerializeChain(chain, safeName, order)));
        }
    }

    private static string SerializeChain(RequestChain chain, string safeName, int order) =>
        JsonSerializer.Serialize(new FolderChainFile
        {
            Id = chain.Id,
            Name = safeName,
            EnvironmentName = chain.EnvironmentName,
            Order = order,
            Steps = chain.Steps.Select(s => new ChainStep
            {
                RequestId = s.RequestId,
                StopOnFailure = s.StopOnFailure
            }).ToList()
        }, FolderWorkspaceJson.Indented.FolderChainFile).Replace("\r\n", "\n") + "\n";

    private static void PlanEnvironments(
        IList<ApiEnvironment> environments,
        string root,
        string envsRoot,
        SortedDictionary<string, string> localSecrets,
        HashSet<string> expectedFiles,
        List<(string FullPath, string Content)> pendingWrites,
        FolderDisk disk)
    {
        if (environments.Count == 0) return;

        var safeNames = environments.Select(e => MarkdownSecrets.RedactUrl(e.Name ?? "")).ToList();
        var baseSlugs = safeNames.Select(n => Slugify(n, "env")).ToList();
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var allocated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var onDisk = new FolderDisk.Entry?[environments.Count];
        for (int i = 0; i < environments.Count; i++)
        {
            environments[i].Id = EnsureId(environments[i].Id, $"env/{safeNames[i]}#{i}");
            onDisk[i] = disk.Take(EnvironmentsParent, environments[i].Id, environments[i].Name);
            if (onDisk[i] is { } there) allocated.Add(there.Name);
            else counts[baseSlugs[i]] = counts.TryGetValue(baseSlugs[i], out int n) ? n + 1 : 1;
        }

        var places = new Places();
        for (int i = 0; i < environments.Count; i++)
        {
            var env = environments[i];
            string safeName = safeNames[i];
            string givenId = env.Id;
            if (safeName != (env.Name ?? "") || env.Variables.Any(v => v.Secret || (v.Value ?? "").Contains("://", StringComparison.Ordinal)))
                env.Id = disk.OwnId(givenId, $"env/{safeName}");
            if (!string.Equals(safeName, env.Name ?? "", StringComparison.Ordinal))
                localSecrets[$"env/{env.Id}/name"] = env.Name ?? "";

            string fileName = onDisk[i]?.Name ??
                DisambiguateSlug(baseSlugs[i], counts[baseSlugs[i]] > 1, env.Id, ".env", allocated) + ".env";
            string filePath = EnsureWithinRoot(root, Path.Combine(envsRoot, fileName));
            expectedFiles.Add(filePath);
            int order = places.Next(i, onDisk[i]?.Order, fileName);

            var sb = new StringBuilder();
            sb.Append("# @certapi.id ").AppendLine(SanitizeDirectiveValue(env.Id));
            sb.Append("# @certapi.name ").AppendLine(SanitizeDirectiveValue(safeName));
            if (order != int.MaxValue)
                sb.Append("# @certapi.order ").AppendLine(order.ToString(System.Globalization.CultureInfo.InvariantCulture));

            // Sort deterministically by key
            var orderedVars = env.Variables
                .Where(v => !string.IsNullOrWhiteSpace(v.Key))
                .OrderBy(v => v.Key, StringComparer.Ordinal)
                .ToList();

            foreach (var v in orderedVars)
            {
                string key = v.Key.Trim();
                string val = v.Value ?? "";
                if (v.Secret)
                {
                    if (!string.IsNullOrEmpty(val))
                        localSecrets[$"env/{env.Id}/{key}"] = val;
                    sb.Append(FormatEnvKey(key)).Append('=').AppendLine(SecretPlaceholder);
                }
                else
                {
                    // Guard against accidental URL credentials in non-secret env vars too.
                    if (val.Contains("://", StringComparison.Ordinal))
                    {
                        string redacted = MarkdownSecrets.RedactUrl(val);
                        if (!string.Equals(redacted, val, StringComparison.Ordinal))
                        {
                            localSecrets[$"env/{env.Id}/{key}"] = val;
                            sb.Append(FormatEnvKey(key)).Append('=').AppendLine(FormatEnvValue(redacted));
                            continue;
                        }
                    }
                    sb.Append(FormatEnvKey(key)).Append('=').AppendLine(FormatEnvValue(val));
                }
            }

            string content = sb.ToString().Replace("\r\n", "\n");
            if (onDisk[i] is { } existing && existing.Order == order && safeName == (env.Name ?? ""))
            {
                content = UpdateEnvText(existing.Text, content);
                if (env.Id != givenId) content = SetDirective(content, "# @certapi.id ", env.Id, anywhere: true);
                if (content == existing.Text) continue;
            }
            pendingWrites.Add((filePath, content));
        }
    }

    /// <summary>An environment file with the variables of <paramref name="planned"/> (what a save would
    /// write from nothing) put into the text it already has: a captured value changes its own line, and
    /// comments, blank lines and the order of the variables stay.</summary>
    private static string UpdateEnvText(string text, string planned)
    {
        var wanted = new List<(string Key, string Line)>();
        foreach (string line in planned.Split('\n'))
            if (SplitEnvLine(line) is { } variable) wanted.Add((variable.Key, line));

        var lines = text.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n').ToList();
        for (int i = 0; i < lines.Count; i++)
        {
            if (SplitEnvLine(lines[i]) is not { } there) continue;
            string key = there.Key;
            int found = wanted.FindIndex(w => w.Key == key);
            if (found < 0) { lines.RemoveAt(i--); continue; }
            string line = wanted[found].Line;
            wanted.RemoveAt(found);
            if (Value(lines[i]) != Value(line)) lines[i] = line;
        }
        if (wanted.Count > 0)
        {
            while (lines.Count > 0 && string.IsNullOrWhiteSpace(lines[^1])) lines.RemoveAt(lines.Count - 1);
            lines.AddRange(wanted.Select(w => w.Line));
            lines.Add("");
        }
        return string.Join(text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n", lines);

        // What a line sets its variable to, as ParseEnvFile reads it.
        static (bool Secret, string Value) Value(string line)
        {
            string raw = SplitEnvLine(line)!.Value.Value;
            return (raw.Trim() == SecretPlaceholder, ParseEnvValue(raw));
        }
    }

    // A name that would not come back from a line of its own: it stands in quotes behind this.
    private const string EnvVariableDirective = "# @certapi.variable ";

    private static string FormatEnvKey(string key) =>
        key.StartsWith('#') || key.IndexOfAny(['=', '\r', '\n']) >= 0 ? EnvVariableDirective + Quoted(key) : key;

    /// <summary>The variable that a line of an environment file sets, and its value as it is written there;
    /// null for a comment and for a line that sets none.</summary>
    private static (string Key, string Value)? SplitEnvLine(string line)
    {
        string text = line.TrimStart();
        if (text.StartsWith(EnvVariableDirective + "\"", StringComparison.Ordinal))
        {
            int close = EnvVariableDirective.Length + 1;
            while (close < text.Length && text[close] != '"') close += text[close] == '\\' ? 2 : 1;
            return close + 1 < text.Length && text[close + 1] == '='
                ? (ParseEnvValue(text[EnvVariableDirective.Length..(close + 1)]), text[(close + 2)..]) : null;
        }
        int eq = line.IndexOf('=');
        return eq > 0 && !text.StartsWith('#') && line[..eq].Trim() is { Length: > 0 } key ? (key, line[(eq + 1)..]) : null;
    }

    // =========================================================================
    // Deserialization (Load)
    // =========================================================================

    private static void LoadEnvironments(
        string root,
        string envsRoot,
        FolderSecrets secrets,
        List<ApiEnvironment> target,
        FolderDisk? disk)
    {
        var loaded = new List<(int Order, string FileName, ApiEnvironment Env, string Text)>();
        foreach (string file in Directory.EnumerateFiles(envsRoot, "*.env").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            EnsureWithinRoot(root, file);
            AssertNoReparsePointsBetween(root, file);
            string text = ReadText(file);
            var (order, env) = ParseEnvFile(Path.GetFileNameWithoutExtension(file), text, secrets);
            loaded.Add((order, Path.GetFileName(file), env, text));
            disk?.Files.Add(file);
        }

        loaded.Sort((a, b) =>
        {
            int cmp = a.Order.CompareTo(b.Order);
            return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.FileName, b.FileName);
        });
        foreach (var item in loaded)
        {
            target.Add(item.Env);
            disk?.Add(EnvironmentsParent, item.Env.Id, item.Env.Name, new(item.FileName, item.Order, item.Env, item.Text));
        }
    }

    private static (int Order, ApiEnvironment Env) ParseEnvFile(
        string fallbackName,
        string content,
        FolderSecrets secrets)
    {
        string? id = null;
        string? name = null;
        int order = int.MaxValue;
        var rawPairs = new List<(string Key, string Value, bool IsSecret)>();

        foreach (string rawLine in content.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;
            if (trimmed.StartsWith("# @certapi.id ", StringComparison.Ordinal))
            {
                id = trimmed["# @certapi.id ".Length..].Trim();
                continue;
            }
            if (trimmed.StartsWith("# @certapi.name ", StringComparison.Ordinal))
            {
                name = trimmed["# @certapi.name ".Length..].Trim();
                continue;
            }
            if (trimmed.StartsWith("# @certapi.order ", StringComparison.Ordinal) &&
                int.TryParse(trimmed["# @certapi.order ".Length..].Trim(), out int parsedOrder))
            {
                order = parsedOrder;
                continue;
            }
            if (SplitEnvLine(rawLine) is not var (key, rawVal)) continue;

            if (string.Equals(rawVal.Trim(), SecretPlaceholder, StringComparison.Ordinal))
            {
                rawPairs.Add((key, "", true));
            }
            else
            {
                rawPairs.Add((key, ParseEnvValue(rawVal), false));
            }
        }

        string finalName = string.IsNullOrWhiteSpace(name) ? fallbackName : name;
        string envId = string.IsNullOrWhiteSpace(id) ? DeterministicId($"env/{finalName}") : id;
        finalName = secrets.Url(null, finalName, $"env/{envId}/name");

        var env = new ApiEnvironment
        {
            Id = envId,
            Name = finalName
        };

        foreach (var (key, val, isSecret) in rawPairs)
        {
            // A plain value in the file is the value. What .env.local has under that name was stored while
            // the file said {{secret}}, and would be written into the file at the next save.
            string resolvedVal = val;
            if (isSecret)
            {
                resolvedVal = secrets.Take($"env/{envId}/{key}") ?? secrets.Take($"env/{finalName}/{key}") ?? "";
                if (resolvedVal.Length == 0) secrets.MissingVariables.Add($"{EnvironmentsDirName}/{fallbackName}.env ({key})");
            }
            else if (val.Contains("://", StringComparison.Ordinal))
                resolvedVal = secrets.Url($"{EnvironmentsDirName}/{fallbackName}.env ({key})", val, $"env/{envId}/{key}", $"env/{finalName}/{key}");
            env.Variables.Add(new Variable
            {
                Key = key,
                Value = resolvedVal,
                Secret = isSecret
            });
        }

        return (order, env);
    }

    private static void LoadCollections(
        string root,
        string collectionsRoot,
        Dictionary<string, FolderMetaEntry> folderMetaByPath,
        FolderSecrets secrets,
        List<CollectionNode> target,
        FolderDisk? disk)
    {
        var folderNodesByPath = new Dictionary<string, (int Order, CollectionNode Node)>(StringComparer.OrdinalIgnoreCase);

        // First materialize any folders declared in the manifest (preserves empty folders & exact names/defaults).
        foreach (var (relPath, meta) in folderMetaByPath.OrderBy(kv => kv.Key.Count(c => c == '/')).ThenBy(kv => kv.Value.Order ?? int.MaxValue))
        {
            EnsureFolderHierarchy(relPath, folderMetaByPath, folderNodesByPath, secrets);
        }

        // Then discover all subdirectories & .http files on disk under collections/.
        var childBuckets = new Dictionary<string, List<(int Order, string SortKey, CollectionNode Node, string Text)>>(StringComparer.OrdinalIgnoreCase);

        void AddChild(string parentRel, int order, string sortKey, CollectionNode child, string text)
        {
            if (!childBuckets.TryGetValue(parentRel, out var list))
            {
                list = new();
                childBuckets[parentRel] = list;
            }
            list.Add((order, sortKey, child, text));
        }

        if (Directory.Exists(collectionsRoot))
        {
            WalkCollectionsDir(root, collectionsRoot, collectionsRoot, "", folderMetaByPath, folderNodesByPath, secrets, AddChild);
        }

        // Attach folders into their parent buckets
        foreach (var (relPath, (order, node)) in folderNodesByPath)
        {
            int slash = relPath.LastIndexOf('/');
            string parentRel = slash >= 0 ? relPath[..slash] : "";
            AddChild(parentRel, order, relPath, node, "");
        }

        // Sort and wire children
        foreach (var (parentRel, items) in childBuckets)
        {
            items.Sort((a, b) =>
            {
                int cmp = a.Order.CompareTo(b.Order);
                return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.SortKey, b.SortKey);
            });
            if (disk is not null)
                foreach (var (order, path, node, text) in items)
                {
                    disk.Add(CollectionsParent + parentRel, node.Id, node.Name, new(path[(path.LastIndexOf('/') + 1)..], order, node, text));
                    if (!node.IsFolder) disk.Files.Add(Path.Combine(collectionsRoot, path));
                }

            if (parentRel.Length == 0)
            {
                foreach (var item in items) target.Add(item.Node);
            }
            else if (folderNodesByPath.TryGetValue(parentRel, out var parentFolder))
            {
                foreach (var item in items) parentFolder.Node.Children.Add(item.Node);
            }
        }
    }

    private static void WalkCollectionsDir(
        string root,
        string collectionsRoot,
        string currentDir,
        string currentRel,
        Dictionary<string, FolderMetaEntry> folderMetaByPath,
        Dictionary<string, (int Order, CollectionNode Node)> folderNodesByPath,
        FolderSecrets secrets,
        Action<string, int, string, CollectionNode, string> addChild)
    {
        var entries = EntriesOf(currentDir);
        foreach (string subDir in entries.Where(e => e is DirectoryInfo).Select(e => e.FullName).OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
        {
            EnsureWithinRoot(root, subDir);
            AssertPathNotReparsePoint(subDir);   // the folders above it were checked on the way here
            string dirName = Path.GetFileName(subDir);
            string childRel = string.IsNullOrEmpty(currentRel) ? dirName : $"{currentRel}/{dirName}";
            EnsureFolderHierarchy(childRel, folderMetaByPath, folderNodesByPath, secrets);
            WalkCollectionsDir(root, collectionsRoot, subDir, childRel, folderMetaByPath, folderNodesByPath, secrets, addChild);
        }

        foreach (string file in entries.Where(e => e is FileInfo && e.Name.EndsWith(".http", PathComparison)).Select(e => e.FullName).OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            EnsureWithinRoot(root, file);
            AssertPathNotReparsePoint(file);
            string relFile = NormalizeRelativePath(Path.GetRelativePath(collectionsRoot, file));
            string text = ReadText(file);
            var (order, reqNode) = ParseRequestHttp(relFile, Path.GetFileNameWithoutExtension(file), text, secrets);
            addChild(currentRel, order, relFile, reqNode, text);
        }
    }

    private static CollectionNode EnsureFolderHierarchy(
        string relPath,
        Dictionary<string, FolderMetaEntry> folderMetaByPath,
        Dictionary<string, (int Order, CollectionNode Node)> folderNodesByPath,
        FolderSecrets secrets)
    {
        string norm = NormalizeRelativePath(relPath);
        if (folderNodesByPath.TryGetValue(norm, out var existing))
            return existing.Node;

        int slash = norm.LastIndexOf('/');
        if (slash >= 0)
            EnsureFolderHierarchy(norm[..slash], folderMetaByPath, folderNodesByPath, secrets);

        string fallbackName = slash >= 0 ? norm[(slash + 1)..] : norm;
        if (folderMetaByPath.TryGetValue(norm, out var meta))
        {
            string id = string.IsNullOrWhiteSpace(meta.Id) ? DeterministicId($"folder/{norm}") : meta.Id;
            string? defaultBase = meta.DefaultBaseUrl is null ? null
                : secrets.Url($"{ManifestFileName} (address of '{norm}')", meta.DefaultBaseUrl, $"folder/{id}/defaultBaseUrl");
            string folderName = secrets.Url(null, string.IsNullOrWhiteSpace(meta.Name) ? fallbackName : meta.Name, $"node/{id}/name");
            var node = new CollectionNode
            {
                Id = id,
                IsFolder = true,
                Name = folderName,
                DefaultBaseUrl = defaultBase,
                DefaultCertThumbprint = meta.DefaultCertThumbprint
            };
            folderNodesByPath[norm] = (meta.Order ?? int.MaxValue, node);
            return node;
        }
        else
        {
            var node = new CollectionNode
            {
                Id = DeterministicId($"folder/{norm}"),
                IsFolder = true,
                Name = fallbackName
            };
            folderNodesByPath[norm] = (int.MaxValue, node);
            return node;
        }
    }

    private static (int Order, CollectionNode Node) ParseRequestHttp(
        string relFile,
        string fallbackName,
        string content,
        FolderSecrets secrets)
    {
        var lines = content.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
        int i = 0;

        string? name = null;
        string? id = null;
        int order = int.MaxValue;
        string? directiveBaseUrl = null;
        string? rawPathDirective = null;
        string? authType = null;
        string? authUser = null;
        string? authScope = null;
        string? authSecretRef = null;
        string? certThumbprint = null;
        bool ignoreServerCert = false;
        int timeoutSeconds = 100;
        string? contentTypeDirective = null;
        FolderTransportDto? transportDto = null;
        var captures = new List<CaptureRule>();
        var assertions = new List<AssertionRule>();
        bool isMultipart = false;
        var formParts = new List<FormPart>();
        var directiveEnabledHeaders = new List<HeaderRow>();
        var disabledHeaders = new List<HeaderRow>();
        var explicitEnabledParams = new List<ParamRow>();
        var disabledParams = new List<ParamRow>();
        bool sawAnyCertapiDirective = false;
        bool literalBody = false, crlfBody = false;

        while (i < lines.Length)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.Length == 0) { i++; continue; }
            if (trimmed.StartsWith("###", StringComparison.Ordinal))
            {
                string after = trimmed[3..].Trim();
                if (after.Length > 0 && name is null) name = after;
                i++;
                continue;
            }
            if (trimmed.StartsWith("# @name ", StringComparison.OrdinalIgnoreCase))
            {
                name = trimmed["# @name ".Length..].Trim();
                i++;
                continue;
            }
            if (trimmed.StartsWith("# @certapi.", StringComparison.Ordinal))
            {
                sawAnyCertapiDirective = true;
                int sp = trimmed.IndexOf(' ', "# @certapi.".Length);
                string key = sp > 0 ? trimmed["# @certapi.".Length..sp] : trimmed["# @certapi.".Length..];
                string val = sp > 0 ? trimmed[(sp + 1)..] : "";
                switch (key)
                {
                    case "id": id = val.Trim(); break;
                    case "order": if (int.TryParse(val.Trim(), out int o)) order = o; break;
                    case "baseUrl": directiveBaseUrl = val.Trim(); break;
                    case "rawPath": rawPathDirective = val; break;
                    case "auth.type": authType = val.Trim(); break;
                    case "auth.user": authUser = val; break;
                    case "auth.scope": authScope = val; break;
                    case "auth.secretRef": authSecretRef = val.Trim(); break;
                    case "certThumbprint": certThumbprint = val.Trim(); break;
                    case "ignoreServerCert": ignoreServerCert = string.Equals(val.Trim(), "true", StringComparison.OrdinalIgnoreCase); break;
                    case "timeout": if (int.TryParse(val.Trim(), out int t) && t > 0) timeoutSeconds = t; break;
                    case "contentType": contentTypeDirective = val; break;
                    case "literalBody": literalBody = string.Equals(val.Trim(), "true", StringComparison.OrdinalIgnoreCase); break;
                    case "body-eol": crlfBody = string.Equals(val.Trim(), "crlf", StringComparison.OrdinalIgnoreCase); break;
                    case "transport":
                        transportDto = JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderTransportDto);
                        break;
                    case "capture":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderCaptureDto) is { } cd)
                            captures.Add(new CaptureRule { Enabled = cd.Enabled, Variable = cd.Variable, Source = cd.Source, Path = cd.Path });
                        break;
                    case "assertion":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderAssertionDto) is { } ad)
                            assertions.Add(new AssertionRule { Enabled = ad.Enabled, Target = ad.Target, Path = ad.Path, Op = ad.Op, Value = ad.Value });
                        break;
                    case "multipart":
                        isMultipart = string.Equals(val.Trim(), "true", StringComparison.OrdinalIgnoreCase);
                        break;
                    case "formPart":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderFormPartDto) is { } fpd)
                            formParts.Add(new FormPart { Enabled = fpd.Enabled, Name = fpd.Name, IsFile = fpd.IsFile, Value = fpd.Value, ContentType = fpd.ContentType, FileName = fpd.FileName });
                        break;
                    case "header":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderHeaderDto) is { } ehd)
                            directiveEnabledHeaders.Add(new HeaderRow { Enabled = true, Name = ehd.Name, Value = ehd.Value });
                        break;
                    case "disabledHeader":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderHeaderDto) is { } hd)
                            disabledHeaders.Add(new HeaderRow { Enabled = false, Name = hd.Name, Value = hd.Value });
                        break;
                    case "param":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderParamDto) is { } pd)
                            explicitEnabledParams.Add(new ParamRow { Enabled = pd.Enabled, Key = pd.Key, Value = pd.Value });
                        break;
                    case "disabledParam":
                        if (JsonSerializer.Deserialize(val, FolderWorkspaceJson.Default.FolderParamDto) is { } dpd)
                            disabledParams.Add(new ParamRow { Enabled = dpd.Enabled, Key = dpd.Key, Value = dpd.Value });
                        break;
                }
                i++;
                continue;
            }
            if (trimmed.StartsWith('#') || trimmed.StartsWith("//"))
            {
                i++;
                continue;
            }
            break;
        }

        if (i >= lines.Length)
            throw new FormatException($"No HTTP request line found in '{relFile}'.");

        if (!TryParseRequestLine(lines[i].Trim(), out string method, out string requestUrl))
            throw new FormatException($"Invalid HTTP request line in '{relFile}': '{lines[i].Trim()}'.");
        i++;

        // Read as one request, everything after the first would become its headers and its body.
        if (!literalBody && SecondRequestLine(lines, i) is >= 0 and int second)
            throw new FormatException(
                $"'{relFile}' holds more than one request: another one starts at line {second + 1} ('{lines[second].Trim()}'). " +
                "A folder workspace keeps one request in each .http file. Move it to a file of its own, or read the file " +
                "with 'certapi import http'.");

        // Support multi-line query continuation lines (? / &) for hand-edited .http files.
        var urlSb = new StringBuilder(requestUrl);
        while (i < lines.Length)
        {
            string t = lines[i].Trim();
            if (t.StartsWith('?') || t.StartsWith('&'))
            {
                urlSb.Append(t);
                i++;
                continue;
            }
            break;
        }
        requestUrl = urlSb.ToString();

        string finalId = string.IsNullOrWhiteSpace(id) ? DeterministicId($"req/{relFile}") : id;

        // Parse enabled headers until first blank line
        var enabledHeaders = new List<HeaderRow>();
        while (i < lines.Length)
        {
            string raw = lines[i];
            if (string.IsNullOrWhiteSpace(raw)) { i++; break; }
            string t = raw.Trim();
            if (t.StartsWith('#') || t.StartsWith("//")) { i++; continue; }
            int colon = raw.IndexOf(':');
            if (colon <= 0) break;
            string hName = raw[..colon].Trim();
            string hVal = raw[(colon + 1)..];
            if (hVal.StartsWith(' ')) hVal = hVal[1..];
            enabledHeaders.Add(new HeaderRow { Enabled = true, Name = hName, Value = hVal });
            i++;
        }

        // Remaining lines are body (preserve internal blank lines; trim the single trailing newline we wrote)
        string? body = null;
        if (i < lines.Length)
        {
            int end = lines.Length - 1;
            if (end >= i && lines[end].Length == 0) end--;
            if (end >= i)
                body = string.Join("\n", lines[i..(end + 1)]);
        }

        // The request line counts. The lines above it repeat its parts for a path that has a query of its
        // own; they are used while they still say the same, so that such a path comes back as it was.
        string file = $"{CollectionsDirName}/{relFile}";
        string baseKey = $"req/{finalId}/baseUrl", pathKey = $"req/{finalId}/path";
        string? finalBaseUrl = directiveBaseUrl;
        string path;
        var queryParams = new List<ParamRow>();

        if (rawPathDirective is not null && TryParseRequestLine(
                method + " " + RequestLineUrl(directiveBaseUrl, rawPathDirective,
                    explicitEnabledParams.Select(p => new KeyValuePair<string, string>(p.Key.Trim(), p.Value ?? "")).ToList(), rawPath: true),
                out _, out string repeated) && repeated == requestUrl)
        {
            path = secrets.Url($"{file} (address)", rawPathDirective, pathKey, baseKey);
            queryParams.AddRange(explicitEnabledParams);
        }
        else
        {
            string remainder = requestUrl;
            string trimmedBase = (directiveBaseUrl ?? "").TrimEnd('/');
            if (trimmedBase.Length > 0)
            {
                if (remainder.StartsWith(trimmedBase, StringComparison.Ordinal) &&
                    (remainder.Length == trimmedBase.Length || remainder[trimmedBase.Length] is '/' or '?' or '#'))
                    remainder = remainder[trimmedBase.Length..];
            }
            else if (Uri.TryCreate(requestUrl, UriKind.Absolute, out var absUri) &&
                     absUri.Scheme is "http" or "https")
            {
                int end = requestUrl.IndexOfAny(new[] { '/', '?', '#' }, requestUrl.IndexOf("://", StringComparison.Ordinal) + 3);
                finalBaseUrl = end < 0 ? requestUrl : requestUrl[..end];
                remainder = end < 0 ? "/" : requestUrl[end..];
            }

            var (splitPath, splitQuery) = RequestUrl.SplitForEditing(secrets.Url(null, remainder, pathKey, baseKey));
            path = splitPath;
            foreach (var (key, value) in splitQuery)
                queryParams.Add(new ParamRow
                {
                    Enabled = true,
                    Key = key,
                    Value = value == MarkdownSecrets.StandIn && MarkdownSecrets.IsSecretField(key) ? SecretPlaceholder : value
                });
        }
        if (!string.IsNullOrEmpty(finalBaseUrl)) finalBaseUrl = secrets.Url($"{file} (address)", finalBaseUrl, baseKey);

        FolderSecrets.Rows Params(string list, List<ParamRow> rows) =>
            new(list, rows.Select(p => new FolderSecrets.Row(p.Key ?? "", p.Value, v => p.Value = v)).ToList());
        FolderSecrets.Rows Headers(string list, List<HeaderRow> rows) =>
            new(list, rows.Select(h => new FolderSecrets.Row(h.Name ?? "", h.Value, v => h.Value = v)).ToList());
        secrets.Fill(file, finalId, MarkdownSecrets.IsSecretField, Params("param/enabled", queryParams), Params("param/disabled", disabledParams));
        secrets.Fill(file, finalId, SecretHeaders.IsSecret, Headers("header/enabled", enabledHeaders),
            Headers("header/directive", directiveEnabledHeaders), Headers("header/disabled", disabledHeaders));
        secrets.Fill(file, finalId, MarkdownSecrets.IsSecretField,
            new FolderSecrets.Rows("formPart", formParts.Select(p => new FolderSecrets.Row(p.Name ?? "", p.IsFile ? null : p.Value, v => p.Value = v)).ToList()));
        queryParams.AddRange(disabledParams);

        string? finalAuthSecret = string.IsNullOrEmpty(authSecretRef) ? secrets.Take($"req/{finalId}/authSecret") : authSecretRef;

        string contentType = contentTypeDirective ?? "application/json";
        if (!sawAnyCertapiDirective)
        {
            var ctRow = enabledHeaders.LastOrDefault(h => h.Name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
            if (ctRow is not null && !string.IsNullOrWhiteSpace(ctRow.Value))
                contentType = ctRow.Value.Trim();
        }

        if (body is not null)
            body = secrets.Body($"{file} (body)", body, MarkdownSecrets.BodyContentType(contentType, enabledHeaders), $"req/{finalId}/body");
        if (body is not null && crlfBody) body = WithCrlf(body);

        var model = new RequestModel
        {
            Method = method,
            BaseUrl = finalBaseUrl,
            Path = path,
            Body = body,
            ContentType = contentType,
            AuthType = SavedAuth.Normalize(authType ?? "Auto"),
            AuthUser = authUser,
            AuthSecret = finalAuthSecret,
            AuthScope = authScope,
            CertThumbprint = certThumbprint,
            IgnoreServerCert = ignoreServerCert,
            TimeoutSeconds = timeoutSeconds,
            IsMultipart = isMultipart
        };

        if (transportDto is not null)
        {
            model.Transport.Proxy = transportDto.Proxy;
            model.Transport.ProxyUrl = transportDto.ProxyUrl;
            model.Transport.ProxyUser = transportDto.ProxyUser;
            model.Transport.FollowRedirects = transportDto.FollowRedirects;
            model.Transport.MaxRedirects = transportDto.MaxRedirects;
            model.Transport.Decompress = transportDto.Decompress;
            model.Transport.Version = transportDto.Version;
            model.Transport.Retries = transportDto.Retries;
            model.Transport.RetryOn = transportDto.RetryOn;
            model.Transport.RetryDelayMs = transportDto.RetryDelayMs;
            model.Transport.RetryOnTransportError = transportDto.RetryOnTransportError;
            model.Transport.HonorRetryAfter = transportDto.HonorRetryAfter;
            model.Transport.RetryUnsafeMethods = transportDto.RetryUnsafeMethods;
            model.Transport.NoProxy = transportDto.NoProxy;
            model.Transport.Revocation = transportDto.Revocation;
            model.Transport.RevocationStrict = transportDto.RevocationStrict;
        }
        if (!string.IsNullOrEmpty(model.Transport.ProxyUrl))
            model.Transport.ProxyUrl = secrets.Url($"{file} (proxy)", model.Transport.ProxyUrl, $"req/{finalId}/proxyUrl");
        if (secrets.Take($"req/{finalId}/proxyPassword") is { } localProxyPw)
            model.Transport.ProxyPassword = localProxyPw;

        foreach (var h in directiveEnabledHeaders) model.Headers.Add(h);
        foreach (var h in enabledHeaders) model.Headers.Add(h);
        foreach (var h in disabledHeaders) model.Headers.Add(h);
        foreach (var p in queryParams) model.QueryParams.Add(p);
        foreach (var c in captures) model.Captures.Add(c);
        foreach (var a in assertions) model.Assertions.Add(a);
        foreach (var fp in formParts) model.FormParts.Add(fp);

        string resolvedName = secrets.Url(null, string.IsNullOrWhiteSpace(name) ? fallbackName : name, $"node/{finalId}/name");

        var node = new CollectionNode
        {
            Id = finalId,
            IsFolder = false,
            Name = resolvedName,
            Request = model
        };
        return (order, node);
    }

    private static void LoadChains(
        string root,
        string chainsRoot,
        FolderSecrets secrets,
        List<RequestChain> target,
        FolderDisk? disk)
    {
        var loaded = new List<(int Order, string FileName, RequestChain Chain)>();
        foreach (string file in Directory.EnumerateFiles(chainsRoot, "*.chain.json").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            EnsureWithinRoot(root, file);
            AssertNoReparsePointsBetween(root, file);
            string json = ReadText(file);
            var dto = JsonSerializer.Deserialize(json, FolderWorkspaceJson.Indented.FolderChainFile)
                ?? throw new FormatException($"Could not parse chain file '{Path.GetFileName(file)}'.");
            string chainId = string.IsNullOrWhiteSpace(dto.Id) ? DeterministicId($"chain/{Path.GetFileName(file)}") : dto.Id;
            string chainName = secrets.Url(null, string.IsNullOrWhiteSpace(dto.Name) ? Path.GetFileNameWithoutExtension(file) : dto.Name, $"chain/{chainId}/name");
            var chain = new RequestChain
            {
                Id = chainId,
                Name = chainName,
                EnvironmentName = dto.EnvironmentName,
                Steps = dto.Steps ?? new()
            };
            loaded.Add((dto.Order, Path.GetFileName(file), chain));
            disk?.Files.Add(file);
        }

        loaded.Sort((a, b) =>
        {
            int cmp = a.Order.CompareTo(b.Order);
            return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.FileName, b.FileName);
        });
        foreach (var item in loaded)
        {
            target.Add(item.Chain);
            disk?.Add(ChainsParent, item.Chain.Id, item.Chain.Name, new(item.FileName, item.Order, item.Chain));
        }
    }

    // =========================================================================
    // Path Safety, Slugification, .gitignore & Atomic I/O
    // =========================================================================

    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    internal static string ValidateRootPath(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
            throw new ArgumentException("Workspace directory path cannot be empty.", nameof(directoryPath));
        string full = Path.GetFullPath(directoryPath);
        string? pathRoot = Path.GetPathRoot(full);
        if (pathRoot is not null && full.Length > pathRoot.Length)
            full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return full;
    }

    /// <summary>Canonicalize <paramref name="candidatePath"/> and guarantee it lies strictly beneath
    /// <paramref name="rootFullPath"/> (trailing directory separator check prevents prefix tricks
    /// like <c>/ws-evil</c> matching <c>/ws</c>).</summary>
    internal static string EnsureWithinRoot(string rootFullPath, string candidatePath)
    {
        string root = ValidateRootPath(rootFullPath);
        string rootPrefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        string full = Path.GetFullPath(candidatePath);
        if (!full.StartsWith(rootPrefix, PathComparison))
            throw new InvalidOperationException($"Path '{candidatePath}' escapes workspace root '{root}'.");
        return full;
    }

    /// <summary>Reject symbolic links, directory junctions, and mount reparse points at the workspace
    /// root, its metadata/secret/WAL files, or anywhere inside <c>collections/</c>, <c>chains/</c>,
    /// and <c>environments/</c> (never walking above <paramref name="rootFullPath"/> or descending
    /// into unrelated folders like <c>.git/</c>). A light load reads no request and no chain, so for
    /// it only <c>environments/</c> is looked through.</summary>
    internal static void AssertNoReparsePointsUnder(string rootFullPath, bool light = false)
    {
        AssertPathNotReparsePoint(rootFullPath);
        if (!Directory.Exists(rootFullPath)) return;

        foreach (string file in new[] { ManifestFileName, LocalSecretsFileName, ".gitignore", ".certapi.history.wal", ".certapi.history.idx" })
        {
            string full = Path.Combine(rootFullPath, file);
            AssertPathNotReparsePoint(full);
        }

        foreach (string sub in light ? new[] { EnvironmentsDirName } : new[] { CollectionsDirName, ChainsDirName, EnvironmentsDirName })
        {
            string subPath = Path.Combine(rootFullPath, sub);
            AssertPathNotReparsePoint(subPath);
            if (!Directory.Exists(subPath)) continue;

            var pending = new Stack<string>();
            pending.Push(subPath);
            while (pending.Count > 0)
            {
                string dir = pending.Pop();
                // On Windows the listing carries each entry's attributes, so only an entry marked as a
                // link is asked about again; elsewhere every entry is.
                foreach (var entry in EntriesOf(dir))
                {
                    if (!OperatingSystem.IsWindows() || (entry.Attributes & FileAttributes.ReparsePoint) != 0)
                        AssertPathNotReparsePoint(entry.FullName);
                    if ((entry.Attributes & FileAttributes.Directory) != 0)
                        pending.Push(entry.FullName);
                }
            }
        }
    }

    /// <summary>What a folder of the workspace holds. One that another command has removed since it was
    /// listed holds nothing; while it is being removed, Windows denies access to it for a moment.</summary>
    private static FileSystemInfo[] EntriesOf(string dir)
    {
        var deadline = Environment.TickCount64 + 1_000;
        while (true)
        {
            try { return new DirectoryInfo(dir).GetFileSystemInfos(); }
            catch (DirectoryNotFoundException) { return []; }
            catch (UnauthorizedAccessException) when (Environment.TickCount64 < deadline) { Thread.Sleep(5); }
        }
    }

    private static bool HasUnsafeRelativeSegments(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (Path.IsPathRooted(path)) return true;
        foreach (string seg in path.Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries))
            if (seg == ".." || seg == ".") return true;
        return false;
    }

    internal static void AssertNoReparsePointsBetween(string rootFullPath, string targetFullPath)
    {
        string root = ValidateRootPath(rootFullPath);
        string full = EnsureWithinRoot(root, targetFullPath);
        AssertPathNotReparsePoint(root);

        string rel = Path.GetRelativePath(root, full);
        string current = root;
        foreach (string seg in rel.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, seg);
            AssertPathNotReparsePoint(current);
        }
    }

    internal static void AssertPathNotReparsePoint(string path)
    {
        if (ExportFiles.IsLink(path))
            throw new InvalidOperationException($"Refusing to follow symbolic link or reparse point: '{path}'.");
    }

    /// <summary>Convert an arbitrary node/chain/environment name into a deterministic, safe,
    /// cross-platform filename slug — never allowing traversal, empty names, trailing dots, or
    /// Windows reserved device names (<c>CON</c>, <c>PRN</c>, <c>AUX</c>, <c>NUL</c>, <c>COM1..9</c>,
    /// <c>LPT1..9</c>).</summary>
    public static string Slugify(string? name, string fallback = "item")
    {
        var sb = new StringBuilder();
        bool lastDash = false;
        if (!string.IsNullOrWhiteSpace(name))
        {
            foreach (char ch in name.Trim().ToLowerInvariant())
            {
                if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')
                {
                    sb.Append(ch);
                    lastDash = false;
                }
                else
                {
                    if (!lastDash && sb.Length > 0)
                    {
                        sb.Append('-');
                        lastDash = true;
                    }
                }
            }
        }

        string slug = sb.ToString().Trim('-', '.', '_');
        if (slug.Length == 0) slug = fallback;
        if (slug.Length > 64) slug = slug[..64].TrimEnd('-', '.');
        if (slug.Length == 0) slug = fallback;

        // Sanitize Windows reserved device names (including stem before first dot/hyphen if exact match).
        string stem = slug.Split('.')[0];
        if (WindowsReservedNames.Contains(stem))
            slug = "_" + slug;

        return slug;
    }

    private static string DisambiguateSlug(
        string baseSlug,
        bool collides,
        string id,
        string extension,
        HashSet<string> allocated)
    {
        string slug = baseSlug;
        string full = slug + extension;
        if (collides || allocated.Contains(full))
        {
            string shortId = ShortId(id);
            slug = $"{TrimForSuffix(baseSlug, shortId.Length + 1)}-{shortId}";
            full = slug + extension;
            int n = 2;
            while (allocated.Contains(full))
            {
                string suff = $"{shortId}-{n++}";
                slug = $"{TrimForSuffix(baseSlug, suff.Length + 1)}-{suff}";
                full = slug + extension;
            }
        }
        allocated.Add(full);
        return slug;
    }

    private static string TrimForSuffix(string slug, int suffixLen)
    {
        int maxBase = Math.Max(1, 64 - suffixLen);
        return slug.Length <= maxBase ? slug : slug[..maxBase].TrimEnd('-');
    }

    private static string ShortId(string id)
    {
        var clean = new string(id.Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
        if (clean.Length >= 8) return clean[..8];
        return DeterministicId(id)[..8];
    }

    private static string EnsureId(string? id, string seed) =>
        string.IsNullOrWhiteSpace(id) ? DeterministicId(seed) : id.Trim();

    private static string DeterministicId(string seed)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return Convert.ToHexString(hash.AsSpan(0, 16)).ToLowerInvariant();
    }

    private static void WriteAtomicText(string root, string targetPath, string content)
    {
        string full = EnsureWithinRoot(root, targetPath);
        AssertNoReparsePointsBetween(root, full);
        if (Path.GetDirectoryName(full) is { Length: > 0 } dir)
            Directory.CreateDirectory(dir);

        ExportFiles.WriteText(full, $"{full}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp", content);
    }

    private static void PruneStaleFiles(string root, string collectionsRoot, List<string> readFiles, HashSet<string> expectedFiles)
    {
        foreach (string file in readFiles)
        {
            string full = EnsureWithinRoot(root, file);
            if (expectedFiles.Contains(full)) continue;
            AssertNoReparsePointsBetween(root, full);
            ExportFiles.Delete(full);
        }

        // Delete deepest empty subdirectories first (never collections/ itself).
        var dirs = Directory.EnumerateDirectories(collectionsRoot, "*", SearchOption.AllDirectories)
            .OrderByDescending(d => d.Length)
            .ToList();
        foreach (string d in dirs)
        {
            string full = EnsureWithinRoot(root, d);
            AssertNoReparsePointsBetween(root, full);
            if (!Directory.EnumerateFileSystemEntries(full).Any())
                Directory.Delete(full);
        }
    }

    private static void EnsureGitIgnore(string root)
    {
        string giPath = EnsureWithinRoot(root, Path.Combine(root, ".gitignore"));
        AssertNoReparsePointsBetween(root, giPath);

        var lines = File.Exists(giPath)
            ? File.ReadAllText(giPath, Encoding.UTF8).Replace("\r\n", "\n").Replace("\r", "\n").Split('\n').ToList()
            : new List<string>();

        // Trim a single trailing empty entry created by Split on trailing newline.
        if (lines.Count > 0 && lines[^1].Length == 0)
            lines.RemoveAt(lines.Count - 1);

        var existing = new HashSet<string>(lines.Select(l => l.Trim()), StringComparer.Ordinal);
        bool changed = !File.Exists(giPath);

        foreach (string entry in RequiredGitIgnoreEntries)
        {
            if (!existing.Contains(entry))
            {
                lines.Add(entry);
                existing.Add(entry);
                changed = true;
            }
        }

        if (changed)
            WriteAtomicText(root, giPath, string.Join("\n", lines) + "\n");
    }

    private static (bool ProtectsSecrets, bool ProtectsHistory) CheckGitIgnore(string root)
    {
        string giPath = EnsureWithinRoot(root, Path.Combine(root, ".gitignore"));
        if (!File.Exists(giPath)) return (false, false);

        var entries = File.ReadAllText(giPath, Encoding.UTF8)
            .Replace("\r\n", "\n")
            .Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .ToHashSet(StringComparer.Ordinal);

        bool secrets = entries.Contains(".env.local") || entries.Contains("*.local");
        bool history = entries.Contains(".certapi.history.*") ||
            (entries.Contains(".certapi.history.wal") && entries.Contains(".certapi.history.idx"));
        return (secrets, history);
    }

    /// <summary>The index of the request line after a <c>###</c> separator, which starts another request in
    /// a REST client's <c>.http</c> file, or -1. Only an address that stands on its own counts, so that a
    /// heading in a Markdown body does not.</summary>
    private static int SecondRequestLine(string[] lines, int from)
    {
        for (int i = from; i < lines.Length; i++)
        {
            if (!lines[i].TrimStart().StartsWith("###", StringComparison.Ordinal)) continue;
            int next = i + 1;
            while (next < lines.Length && lines[next].Trim() is var t && (t.Length == 0 || t[0] is '#' or '@' || t.StartsWith("//", StringComparison.Ordinal)))
                next++;
            // In a body only a plain word is taken for a method: "e.g. https://..." is no request.
            if (next < lines.Length && TryParseRequestLine(lines[next].Trim(), out string method, out string url) && !url.Contains(' ') &&
                method.Length <= 24 && method.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') &&
                (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                 url.StartsWith("{{", StringComparison.Ordinal)))
                return next;
        }
        return -1;
    }

    private static bool TryParseRequestLine(string line, out string method, out string url)
    {
        method = "GET";
        url = "";
        int sp = MethodEnd(line);
        if (sp <= 0 || sp == line.Length)
        {
            if (line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                url = line;
                return true;
            }
            return false;
        }

        string first = line[..sp];
        if (!IsHttpMethodToken(first)) return false;
        method = InCapitals(first);
        string rest = line[(sp + 1)..].Trim();
        int lastSp = rest.LastIndexOf(' ');
        if (lastSp > 0 && rest[(lastSp + 1)..].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
            rest = rest[..lastSp].TrimEnd();
        if (rest.Length == 0) return false;
        url = rest;
        return true;
    }

    /// <summary>Where the method at the start of a request line ends: at the first space that is not in a
    /// <c>{{ variable }}</c>.</summary>
    private static int MethodEnd(string line)
    {
        for (int i = 0; i < line.Length; i++)
        {
            if (char.IsWhiteSpace(line[i])) return i;
            if (string.CompareOrdinal(line, i, "{{", 0, 2) == 0 && line.IndexOf("}}", i, StringComparison.Ordinal) is > 0 and int close) i = close + 1;
        }
        return line.Length;
    }

    /// <summary>The method in capitals, with its variables as they are.</summary>
    internal static string InCapitals(string method) => VariableResolver.EscapeOutsideTokens(method, text => text.ToUpperInvariant());

    /// <summary>Whether this is a method: the characters that HTTP allows in one, and variables. The first is a
    /// letter, so that no comment and no list item is taken for one.</summary>
    private static bool IsHttpMethodToken(string token)
    {
        string text = VariableResolver.EscapeOutsideTokens(token, t => t, _ => "V");
        return text.Length > 0 && char.IsAsciiLetter(text[0]) &&
               text.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c));
    }

    private static bool HasNonDefaultTransport(TransportSettings t, string? safeProxyUrl)
    {
        return t.Proxy != ProxyMode.System ||
            !string.IsNullOrEmpty(safeProxyUrl) ||
            !string.IsNullOrEmpty(t.ProxyUser) ||
            !t.FollowRedirects ||
            t.MaxRedirects != 20 ||
            !t.Decompress ||
            t.Version != HttpVersionMode.Auto ||
            t.Retries != 0 ||
            !string.Equals(t.RetryOn, "429,502,503,504", StringComparison.Ordinal) ||
            t.RetryDelayMs != 500 ||
            !t.RetryOnTransportError ||
            !t.HonorRetryAfter ||
            t.RetryUnsafeMethods ||
            !string.IsNullOrEmpty(t.NoProxy) ||
            t.Revocation != RevocationMode.None ||
            t.RevocationStrict;
    }

    internal static bool IsExternalizableSecret(string? value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        if (string.Equals(value.Trim(), SecretPlaceholder, StringComparison.Ordinal)) return true;
        return StateSecrets.IsLiteralSecret(value);
    }

    internal static string SanitizeDirectiveValue(string? value) =>
        (value ?? "").Replace("\r", "").Replace("\n", " ");

    private static string NormalizeRelativePath(string path) =>
        (path ?? "").Replace('\\', '/').Trim('/');

    private static string FormatEnvValue(string value)
    {
        if (value.Length == 0) return "";
        bool needsQuotes = value.Contains('\n') || value.Contains('\r') ||
            value.StartsWith('"') || value.StartsWith(' ') || value.EndsWith(' ') ||
            value.StartsWith('#') ||
            string.Equals(value.Trim(), SecretPlaceholder, StringComparison.Ordinal);
        return needsQuotes ? Quoted(value) : value;
    }

    private static string Quoted(string value)
    {
        var sb = new StringBuilder(value.Length + 4);
        sb.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default: sb.Append(c); break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }

    private static string ParseEnvValue(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
        {
            var sb = new StringBuilder(trimmed.Length - 2);
            for (int i = 1; i < trimmed.Length - 1; i++)
            {
                char c = trimmed[i];
                if (c == '\\' && i + 1 < trimmed.Length - 1)
                {
                    char next = trimmed[++i];
                    sb.Append(next switch
                    {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '"' => '"',
                        '\\' => '\\',
                        _ => next
                    });
                }
                else
                {
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }
        return raw.TrimEnd('\r', '\n');
    }
}
