namespace ApiTester.Core;

/// <summary>Core-layered unified dispatcher for both single-file (<c>state.json</c>) and
/// Git-native folder (<c>certapi-workspace.json</c> + <c>collections/</c>) workspaces.
/// Both <see cref="LocalUiServer"/> (<c>ApiTester.Core</c>) and <c>CliWorkspace</c>
/// (<c>ApiTester.Cli</c>) delegate here so file and folder workspaces share identical locking,
/// loading, and persistence semantics.</summary>
public static class WorkspaceStore
{
    /// <summary>True when <paramref name="path"/> refers to a directory (existing directory on disk,
    /// or a path explicitly ending with a directory separator).</summary>
    public static bool IsFolder(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (Directory.Exists(path)) return true;
        return path.EndsWith(Path.DirectorySeparatorChar) || path.EndsWith(Path.AltDirectorySeparatorChar);
    }

    /// <summary>True when <paramref name="path"/> is an existing directory containing a folder
    /// workspace (<c>certapi-workspace.json</c>, <c>collections/</c>, <c>environments/</c>, or
    /// <c>chains/</c>).</summary>
    public static bool IsFolderWorkspace(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path)) return false;
        return File.Exists(Path.Combine(path, FolderWorkspace.ManifestFileName)) ||
               Directory.Exists(Path.Combine(path, FolderWorkspace.CollectionsDirName)) ||
               Directory.Exists(Path.Combine(path, FolderWorkspace.EnvironmentsDirName)) ||
               Directory.Exists(Path.Combine(path, FolderWorkspace.ChainsDirName));
    }

    /// <summary>True when a file workspace OR an initialized folder workspace exists at
    /// <paramref name="path"/>.</summary>
    public static bool Exists(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        return File.Exists(path) || IsFolderWorkspace(path);
    }

    /// <summary>Full load (decrypting secrets) from either a file or folder workspace.</summary>
    public static AppState LoadFrom(string path, ISecretProtector? protector = null) =>
        IsFolder(path)
            ? FolderWorkspace.Load(path, protector ?? SecretProtection.Default, light: false)
            : AppState.LoadFrom(path, protector ?? SecretProtection.Default);

    /// <summary>Lightweight read-only load (environments, session tokens/cookies, trust pins) from
    /// either a file or folder workspace.</summary>
    public static AppState LoadLightFrom(string path, ISecretProtector? protector = null) =>
        IsFolder(path)
            ? FolderWorkspace.Load(path, protector ?? SecretProtection.Default, light: true)
            : AppState.LoadLightFrom(path, protector ?? SecretProtection.Default);

    /// <summary>Metadata-only peek (zero DPAPI calls) from either a file or folder workspace.</summary>
    public static AppState PeekFrom(string path) =>
        IsFolder(path)
            ? FolderWorkspace.Peek(path)
            : AppState.PeekFrom(path);

    /// <summary>Persist <paramref name="state"/> atomically to either a file or folder workspace.</summary>
    public static StateSaveResult SaveTo(
        AppState state,
        string path,
        ISecretProtector? protector = null,
        bool stripWindowGeometry = false,
        bool stripSecrets = false) =>
        IsFolder(path)
            ? FolderWorkspace.Save(state, path, protector ?? SecretProtection.Default, stripSecrets)
            : state.SaveTo(path, protector ?? SecretProtection.Default, stripWindowGeometry);

    /// <summary>Acquire the canonical per-workspace cross-process lock (normalizing trailing
    /// slashes so <c>ws</c> and <c>ws\</c> share one mutex).</summary>
    public static T RunWithLock<T>(string path, Func<T> action, TimeSpan? timeout = null) =>
        AppState.RunWithStateLock(CanonicalLockPath(path), action, timeout);

    /// <inheritdoc cref="RunWithLock{T}(string, Func{T}, TimeSpan?)"/>
    public static void RunWithLock(string path, Action action, TimeSpan? timeout = null) =>
        AppState.RunWithStateLock(CanonicalLockPath(path), action, timeout);

    private static string CanonicalLockPath(string path) =>
        Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
}
