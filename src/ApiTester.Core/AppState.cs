using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

/// <summary>The serializer for the workspace, generated at build time (see <see cref="AppState.FromJson"/>).
/// Default options, so the JSON is exactly what the reflection serializer reads and writes.</summary>
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(AppState))]
[JsonSerializable(typeof(SendState))]
internal sealed partial class AppStateJson : JsonSerializerContext
{
    /// <summary>As Default, indented. The same generated code with different options, so the exe holds it once.</summary>
    internal static AppStateJson Indented => field ??= new(new JsonSerializerOptions { WriteIndented = true });

    /// <summary>For the file on disk. The default escaping writes every quote inside a string as six
    /// characters, and a workspace is largely JSON held in strings: bodies, schemas, responses. This
    /// writes it as two. Any JSON reader, and any earlier version, reads both forms the same.</summary>
    internal static AppStateJson File => field ??= new(new JsonSerializerOptions
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    });
}

/// <summary>The parts of a workspace file a one-off send reads. History, tabs and collections, most
/// of a large file, are skipped as it is parsed. The names and defaults are <see cref="AppState"/>'s.</summary>
internal sealed class SendState
{
    public List<ApiEnvironment> Environments { get; set; } = new();
    public List<SessionToken> SessionTokens { get; set; } = new();
    public List<SessionCookie> SessionCookies { get; set; } = new();
    public List<TrustedServerCert> TrustedServerCerts { get; set; } = new();
    public bool AutoTokens { get; set; } = true;
    public bool AutoCookies { get; set; } = true;
    public int SchemaVersion { get; set; }
}

/// <summary>Persisted window/request state, stored under %AppData%\CertApiTester\state.json.</summary>
public sealed class AppState
{
    public double? WindowWidth { get; set; }
    public double? WindowHeight { get; set; }
    public double? WindowLeft { get; set; }
    public double? WindowTop { get; set; }
    public bool WindowMaximized { get; set; }

    public string? LastCertThumbprint { get; set; }
    public bool IgnoreServerCertErrors { get; set; }
    public int TimeoutSeconds { get; set; } = 100;

    public string? LastBaseUrl { get; set; }
    public List<string> SavedBaseUrls { get; set; } = new();

    public List<HistoryEntry> History { get; set; } = new();

    public List<RequestModel> Tabs { get; set; } = new();
    public int ActiveTabIndex { get; set; }

    public List<CollectionNode> Collections { get; set; } = new();
    public List<ApiEnvironment> Environments { get; set; } = new();
    public string? ActiveEnvironmentId { get; set; }

    /// <summary>Saved request chains: ordered sequences run as one unit, so "log in, then call the API"
    /// is a thing you can run rather than a convention you remember. Additive — a state.json written
    /// before this existed loads with an empty list.</summary>
    public List<RequestChain> Chains { get; set; } = new();

    public List<SessionToken> SessionTokens { get; set; } = new();
    public List<SessionCookie> SessionCookies { get; set; } = new();

    /// <summary>Thumbprint-pinned, per-host server-certificate trust: strictly narrower than the
    /// blanket <see cref="IgnoreServerCertErrors"/> bypass. Additive: a state.json written before
    /// this existed loads with an empty list.</summary>
    public List<TrustedServerCert> TrustedServerCerts { get; set; } = new();

    /// <summary>Master switch for automatic token capture/attach. Detection results are still
    /// stored while off, so turning it back on works immediately.</summary>
    public bool AutoTokens { get; set; } = true;

    /// <summary>Master switch for attaching browser-captured session cookies. Captured cookies
    /// are still stored while off, so turning it back on works immediately.</summary>
    public bool AutoCookies { get; set; } = true;

    /// <summary>A setting of the former desktop application, kept as it is in workspaces that have
    /// it, as are the update-check settings below and the window's size and place.</summary>
    public string Theme { get; set; } = "Dark";

    public bool CheckForUpdatesOnStart { get; set; }

    public DateTime? LastUpdateCheckUtc { get; set; }

    /// <summary>File-format version. 0 = files from before the Auto/None auth split. 1 = secrets
    /// (captured tokens/cookies, saved auth secrets, secret variables) stored in the clear. 2 =
    /// those same secrets encrypted per Windows user. 3 = stored response bodies (history
    /// snapshots and known-good snapshots) encrypted as well.</summary>
    public int SchemaVersion { get; set; }

    public const int CurrentSchemaVersion = 3;

    /// <summary>The <see cref="SchemaVersion"/> that was on disk when this state was loaded,
    /// before <see cref="Migrate"/> bumped it to <see cref="CurrentSchemaVersion"/>. Lets callers
    /// know whether the file still needs an encrypted rewrite without re-reading the file.</summary>
    [JsonIgnore] public int LoadedSchemaVersion { get; private set; } = CurrentSchemaVersion;

    /// <summary>Secrets that could not be decrypted on this load, described for the user. In-memory
    /// only: the command line prints these on stderr, and the values they
    /// name have been treated as absent.</summary>
    [JsonIgnore] public List<string> SecretWarnings { get; } = new();

    /// <summary>The live workspace file under %AppData%. Computing the path has no side
    /// effects; <see cref="SaveTo"/> creates the directory when it first writes.</summary>
    public static string DefaultPath =>
        Path.Combine(AppDataFolder,
                     "CertApiTester", "state.json");

    /// <summary>The user's roaming application data folder, from %APPDATA%. Every command needs it at
    /// start-up, and asking Windows for the folder instead loads shell32, about 4 ms each time.</summary>
    internal static string AppDataFolder =>
        OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("APPDATA") is { } folder && Path.IsPathFullyQualified(folder)
            ? folder
            : Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

    public static AppState Load()
    {
        try { return File.Exists(DefaultPath) ? LoadFrom(DefaultPath) : new AppState(); }
        catch (Exception ex)
        {
            // Corrupt or unreadable — start fresh, but never at the cost of the file: the next
            // save would replace it with this empty workspace. A copy is kept and the user told.
            var fresh = new AppState();
            if (PreserveUnreadable(DefaultPath) is { } kept)
                fresh.SecretWarnings.Add($"Your workspace could not be read ({ex.Message}); an empty one was opened and the file was kept as {Path.GetFileName(kept)}.");
            return fresh;
        }
    }

    /// <summary>Copies a workspace file that exists but could not be loaded to
    /// <c>&lt;file&gt;.unreadable-&lt;time&gt;.bak</c> before anything can save over it. Returns the
    /// copy's path — an earlier copy with the same contents when there is one, so repeated loads of
    /// the same broken file keep one copy — or null when there was no file (or it could not be copied).</summary>
    public static string? PreserveUnreadable(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            byte[] content = File.ReadAllBytes(path);
            string? dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (dir is not null)
                foreach (string earlier in Directory.EnumerateFiles(dir, Path.GetFileName(path) + ".unreadable-*.bak"))
                {
                    try { if (new FileInfo(earlier).Length == content.Length && File.ReadAllBytes(earlier).AsSpan().SequenceEqual(content)) return earlier; }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                }
            string copy = $"{path}.unreadable-{DateTime.Now:yyyyMMdd-HHmmss}.bak";
            File.Copy(path, copy, overwrite: false);
            return copy;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Load from an explicit file. Throws on missing/corrupt files — callers decide.</summary>
    public static AppState LoadFrom(string path) => LoadFrom(path, SecretProtection.Default);

    /// <summary>Opens a workspace file for reading. Another program that holds it open for a moment (a
    /// virus scanner, a backup, a sync client) makes Windows refuse with a sharing violation, so the
    /// open is retried for up to about a second before that is reported.</summary>
    internal static FileStream OpenSharedRead(string path)
    {
        var deadline = Environment.TickCount64 + 1_000;
        for (int attempt = 0; ; attempt++)
        {
            try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete); }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) is 32 or 33 && Environment.TickCount64 < deadline)
            {
                Thread.Sleep(Math.Min(1 + attempt, 20));
            }
        }
    }

    /// <summary>The text of a file that another program may have open for a moment (see
    /// <see cref="OpenSharedRead"/>).</summary>
    internal static string ReadSharedText(string path, System.Text.Encoding? encoding = null)
    {
        using var reader = new StreamReader(OpenSharedRead(path), encoding ?? System.Text.Encoding.UTF8);
        return reader.ReadToEnd();
    }

    /// <summary>Deterministic per-file cross-process named mutex identifier for <paramref name="path"/>:
    /// one name for every way to its folder.</summary>
    internal static string StateLockMutexName(string path)
    {
        string fullPath = FinalPath(Path.GetFullPath(path));
        string canonical = OperatingSystem.IsWindows() ? fullPath.ToLowerInvariant() : fullPath;
        byte[] pathHash = System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(canonical));
        string hex = Convert.ToHexString(pathHash.AsSpan(0, 8));
        return OperatingSystem.IsWindows()
            ? @"Local\CertApiTester.StateLock." + hex
            : "CertApiTester.StateLock." + hex;
    }

    /// <summary>The path with its folder as Windows knows it, without the junction, link, short name or
    /// substituted drive it was reached through. A file is not looked up itself: while another process
    /// replaces it, it can go by the name of what is being deleted.</summary>
    private static string FinalPath(string full)
    {
        if (!OperatingSystem.IsWindows()) return full;
        for (string? folder = full; folder is not null; folder = Path.GetDirectoryName(folder))
        {
            if (!Directory.Exists(folder)) continue;
            var handle = CreateFileW(folder, 0, 7 /* share everything */, IntPtr.Zero, 3 /* existing */, 0x02000000 /* a folder */, IntPtr.Zero);
            if (handle == new IntPtr(-1)) break;
            var name = new char[1024];
            uint length = GetFinalPathNameByHandleW(handle, name, (uint)name.Length, 0);
            CloseHandle(handle);
            if (length == 0 || length >= name.Length) break;
            string real = new(name, 0, (int)length);
            real = real.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + real[8..]
                 : real.StartsWith(@"\\?\", StringComparison.Ordinal) ? real[4..] : real;
            return Path.Join(real, full[folder.Length..]);
        }
        return full;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(IntPtr file, [Out] char[] name, uint size, uint flags);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CloseHandle(IntPtr handle);

    [ThreadStatic]
    private static HashSet<string>? t_heldLockFiles;

    /// <summary>Cross-process lock helper: uses a named <see cref="Mutex"/> where supported and falls
    /// back cleanly to an exclusive <see cref="FileStream"/> lockfile ONLY when named mutex creation
    /// or acquisition fails on non-Windows platforms. Never catches or re-executes <paramref name="action"/>.</summary>
    internal static T RunWithCrossProcessLock<T>(string path, string mutexName, Func<T> action, TimeSpan wait, string lockKind)
    {
        Mutex? mutex = null;
        bool acquiredMutex = false;
        bool useFileFallback = false;
        var sw = System.Diagnostics.Stopwatch.StartNew();

        try
        {
            mutex = new Mutex(initiallyOwned: false, name: mutexName);
            try { acquiredMutex = mutex.WaitOne(wait); }
            catch (AbandonedMutexException) { acquiredMutex = true; }
            if (!acquiredMutex)
            {
                mutex.Dispose();
                throw new TimeoutException($"Timed out waiting for {lockKind} lock on '{Path.GetFullPath(path)}'.");
            }
        }
        catch (Exception ex) when (!OperatingSystem.IsWindows() && ex is PlatformNotSupportedException or UnauthorizedAccessException or IOException)
        {
            mutex?.Dispose();
            mutex = null;
            useFileFallback = true;
        }

        if (!useFileFallback)
        {
            FileStream? lockFile = null;
            try
            {
                if (OperatingSystem.IsWindows()) lockFile = HoldLockFile(path, mutexName, wait - sw.Elapsed, lockKind);
                return action();
            }
            finally
            {
                if (lockFile is not null)
                {
                    lockFile.Dispose();
                    t_heldLockFiles?.Remove(mutexName);
                }
                if (acquiredMutex && mutex is not null)
                {
                    try { mutex.ReleaseMutex(); } catch { }
                }
                mutex?.Dispose();
            }
        }

        return RunWithFileLock(path, mutexName, action, wait, lockKind);
    }

    /// <summary>The mutex is seen by one logon session only, so a scheduled task or an SSH session is kept
    /// out by a file that one process at a time can have open. Windows deletes it when it is closed, also
    /// when the process is killed. Null where none can be made (a folder that is read-only or not there
    /// yet), or where this thread holds it already.</summary>
    private static FileStream? HoldLockFile(string path, string mutexName, TimeSpan wait, string lockKind)
    {
        var held = t_heldLockFiles ??= new HashSet<string>(StringComparer.Ordinal);
        if (held.Contains(mutexName)) return null;
        string full = Path.GetFullPath(path);
        // In a folder workspace, a name that its .gitignore covers.
        string file = Directory.Exists(full) ? Path.Combine(full, ".certapi.history.lock") : full + ".certapi-lock";
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (int refused = 0; ;)
        {
            try
            {
                if (ExportFiles.IsLink(file)) return null;
                var lockFile = new FileStream(file, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
                held.Add(mutexName);
                return lockFile;
            }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) is 32 or 33)
            {
                refused = 0;
                if (sw.Elapsed >= wait)
                    throw new TimeoutException($"Timed out waiting for {lockKind} lock on '{full}'.");
            }
            // For a moment while the last holder's file is being deleted, and for good in a read-only folder.
            catch (UnauthorizedAccessException) { if (++refused == 10) return null; }
            catch (IOException) { return null; }
            Thread.Sleep(15);
        }
    }

    private static T RunWithFileLock<T>(string path, string mutexName, Func<T> action, TimeSpan wait, string lockKind)
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string lockDir = !string.IsNullOrWhiteSpace(localAppData)
            ? Path.Combine(localAppData, "certapi", "locks")
            : Path.Combine(Path.GetTempPath(), "certapi-locks-" + SanitizeLockSegment(Environment.UserName));
        if (!OperatingSystem.IsWindows())
            Directory.CreateDirectory(lockDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        else
            Directory.CreateDirectory(lockDir);
        string lockFile = Path.Combine(lockDir, SanitizeLockSegment(mutexName) + ".lock");

        // Re-entrant on the same thread (matching Mutex semantics) to avoid self-deadlock.
        var held = t_heldLockFiles ??= new HashSet<string>(StringComparer.Ordinal);
        if (!held.Add(lockFile))
            return action();

        var sw = System.Diagnostics.Stopwatch.StartNew();
        FileStream? fs = null;
        try
        {
            while (true)
            {
                try
                {
                    fs = new FileStream(lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                    break;
                }
                catch (IOException)
                {
                    if (sw.Elapsed >= wait)
                        throw new TimeoutException($"Timed out waiting for {lockKind} lock on '{Path.GetFullPath(path)}'.");
                    Thread.Sleep(15);
                }
            }
            return action();
        }
        finally
        {
            fs?.Dispose();
            held.Remove(lockFile);
        }
    }

    private static string SanitizeLockSegment(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "user";
        var sb = new System.Text.StringBuilder(raw.Length);
        foreach (char c in raw)
            sb.Append(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_');
        return sb.Length > 0 ? sb.ToString() : "user";
    }

    /// <summary>Executes <paramref name="action"/> while holding the cross-process named mutex for
    /// <paramref name="path"/>. Throws <see cref="TimeoutException"/> if the lock cannot be acquired
    /// within <paramref name="timeout"/> (default 10 seconds), rather than mutating unlocked.</summary>
    public static T RunWithStateLock<T>(string path, Func<T> action, TimeSpan? timeout = null) =>
        RunWithCrossProcessLock(path, StateLockMutexName(path), action, timeout ?? TimeSpan.FromSeconds(10), "workspace");

    public static void RunWithStateLock(string path, Action action, TimeSpan? timeout = null) =>
        RunWithStateLock(path, () => { action(); return 0; }, timeout);

    /// <summary>The file as stored, its secrets left encrypted: for a caller that needs only names
    /// or settings (tab completion), and never saves it. Decrypting is a
    /// call into lsass per secret, and a workspace can hold hundreds. Throws on missing/corrupt files.</summary>
    public static AppState PeekFrom(string path)
    {
        using var fs = OpenSharedRead(path);
        return JsonSerializer.Deserialize(fs, AppStateJson.Default.AppState) ?? new AppState();
    }

    /// <summary>The workspace read from its JSON, through the source-generated serializer: the same
    /// result as reflection, without building the reflection metadata on every start — a cold load
    /// of a large workspace is several times faster this way, and every CLI run is a cold load.</summary>
    public static AppState? FromJson(string json) => JsonSerializer.Deserialize(json, AppStateJson.Default.AppState);

    /// <summary>The workspace as JSON, as <see cref="FromJson"/> reads it.</summary>
    public string ToJson(bool indented = false) =>
        JsonSerializer.Serialize(this, indented ? AppStateJson.Indented.AppState : AppStateJson.Default.AppState);

    /// <summary>A deep copy of the workspace: what an export or a save writes from.</summary>
    public AppState DeepClone() => CloneForSave(stripWindowGeometry: false);

    /// <summary>Load with an explicit protector — the seam the tests use to prove the degraded paths.
    /// With <paramref name="responsesAsStored"/>, recorded responses stay encrypted until
    /// <see cref="KnownGoodOf"/> reads one.</summary>
    public static AppState LoadFrom(string path, ISecretProtector protector, bool responsesAsStored = false)
    {
        AppState state;
        using (var fs = OpenSharedRead(path))
            state = JsonSerializer.Deserialize(fs, AppStateJson.Default.AppState) ?? new AppState();
        state.LoadedSchemaVersion = state.SchemaVersion;
        // Remembered, so a save writes back what was read for every value that has not changed.
        var reusing = new ReusingProtector(protector);
        // before Migrate, so migrations see plaintext
        if (responsesAsStored) StateSecrets.UnprotectExceptResponses(state, reusing, state.SecretWarnings);
        else StateSecrets.Unprotect(state, reusing, state.SecretWarnings);
        if (state.SecretWarnings.Count > 0) state._undecryptableIn = Path.GetFullPath(path);
        state._protector = reusing;
        state.Migrate();
        return state;
    }

    /// <summary>The response recorded for a saved request, decrypted if the load left it as stored; null
    /// when none is recorded.</summary>
    /// <exception cref="InvalidDataException">It was encrypted for another user or machine.</exception>
    public ResponseSnapshot? KnownGoodOf(CollectionNode node)
    {
        if (node.KnownGood is null || _protector is null) return node.KnownGood;
        var read = StateSecrets.UnprotectKnownGood(node.KnownGood, _protector, out bool whole);
        return whole ? read : throw new InvalidDataException(
            $"the known-good response recorded for '{node.Name}' was encrypted for another Windows user or machine and cannot be read — run the request again to record a new one.");
    }

    /// <summary>The parts of a file workspace a one-off send reads: environments, session tokens and
    /// cookies, and certificate pins. Secrets stay encrypted until <see cref="DecryptEnvironment"/>
    /// or <see cref="DecryptFor"/> asks for them, because each one is a call into lsass and a send
    /// uses one site's. Never save a state returned from this method: reload it with
    /// <see cref="LoadFrom(string)"/> first.</summary>
    public static AppState LoadLightFrom(string path, ISecretProtector? protector = null)
    {
        SendState read;
        using (var fs = OpenSharedRead(path))
            read = JsonSerializer.Deserialize(fs, AppStateJson.Default.SendState) ?? new SendState();
        return new AppState
        {
            Environments = read.Environments ?? new(),
            SessionTokens = read.SessionTokens ?? new(),
            SessionCookies = read.SessionCookies ?? new(),
            TrustedServerCerts = read.TrustedServerCerts ?? new(),
            AutoTokens = read.AutoTokens,
            AutoCookies = read.AutoCookies,
            SchemaVersion = read.SchemaVersion,
            LoadedSchemaVersion = read.SchemaVersion,
            _undecrypted = protector ?? SecretProtection.Default
        };
    }

    /// <summary>What decrypts this state's secrets on demand; null when they already are.</summary>
    [JsonIgnore] private ISecretProtector? _undecrypted;

    /// <summary>After <see cref="LoadLightFrom"/>: decrypt the named environment's secret variables.</summary>
    public void DecryptEnvironment(string? name)
    {
        if (_undecrypted is null || name is null) return;
        StateSecrets.UnprotectPart(this, _undecrypted, SecretWarnings, _ => false, _ => false,
            e => e.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>After <see cref="LoadLightFrom"/>: decrypt the session token and cookies kept for a
    /// URL's origin.</summary>
    public void DecryptFor(string url)
    {
        if (_undecrypted is null || TokenService.OriginOf(url) is not { } origin) return;
        StateSecrets.UnprotectPart(this, _undecrypted, SecretWarnings,
            t => AutoTokens && t.Origin == origin, c => AutoCookies && c.Origin == origin, _ => false);
    }

    /// <summary>The protector this state was loaded with, remembering the stored form of each
    /// value, so a save re-encrypts only what changed.</summary>
    [JsonIgnore] private ReusingProtector? _protector;

    /// <summary>The file this state was loaded from, when it holds secrets this Windows user could not
    /// decrypt: they are not in the state, so a save over that file keeps a copy of it first.</summary>
    [JsonIgnore] private string? _undecryptableIn;

    /// <summary>Upgrade older states in place. Version 0 → 1: auth "None" predates the
    /// Auto/None split and meant "nothing configured", so it becomes "Auto". Version 1 → 2 needs no
    /// in-memory migration: a plaintext secret loads as itself (already decrypted, if possible, by
    /// <see cref="LoadFrom(string, ISecretProtector)"/> above), and the next save encrypts it.
    /// Version 2 → 3 needs no in-memory migration either, for the same reason: a plaintext stored
    /// response body loads as itself, and the next save encrypts it.</summary>
    public void Migrate()
    {
        if (SchemaVersion >= CurrentSchemaVersion) return;
        if (SchemaVersion < 1)
        {
            foreach (var t in Tabs) MigrateAuth(t);
            foreach (var h in History) if (h.AuthType == "None") h.AuthType = "Auto";
            foreach (var c in Collections) MigrateNode(c);
        }
        SchemaVersion = CurrentSchemaVersion;

        static void MigrateAuth(RequestModel m) { if (m.AuthType == "None") m.AuthType = "Auto"; }
        static void MigrateNode(CollectionNode n)
        {
            if (n.Request is { } r) MigrateAuth(r);
            foreach (var child in n.Children) MigrateNode(child);
        }
    }

    public StateSaveResult Save()
    {
        try { return SaveTo(DefaultPath); }
        catch { return new StateSaveResult { BackupPath = null }; }   // best effort
    }

    /// <summary>Write atomically: serialize to a temp file, then replace the target.</summary>
    public StateSaveResult SaveTo(string path) => SaveTo(path, SecretProtection.Default);

    /// <summary>Write atomically with an explicit protector. Backs up the previous file before the
    /// first rewrite in the encrypted format, then serializes a deep clone with its secrets
    /// encrypted — the live object graph never holds ciphertext, even briefly.</summary>
    public StateSaveResult SaveTo(string path, ISecretProtector protector) =>
        SaveTo(path, protector, stripWindowGeometry: false);

    /// <summary>Like <see cref="SaveTo(string, ISecretProtector)"/>, optionally omitting window
    /// bounds (used by workspace export so the export shares this instance's protector cache without
    /// mutating the live window geometry).</summary>
    public StateSaveResult SaveTo(string path, ISecretProtector protector, bool stripWindowGeometry)
    {
        SchemaVersion = CurrentSchemaVersion;   // a written file is by definition current
        var clone = CloneForSave(stripWindowGeometry);
        return WriteCloneTo(clone, path, protector);
    }

    /// <summary>Take an isolated snapshot of this workspace suitable for saving on a background
    /// thread while the UI continues mutating live bound collections.</summary>
    public AppState SnapshotForSave(bool stripWindowGeometry = false)
    {
        SchemaVersion = CurrentSchemaVersion;
        return CloneForSave(stripWindowGeometry);
    }

    private StateSaveResult WriteCloneTo(AppState clone, string path, ISecretProtector protector)
    {
        string fullPath = Path.GetFullPath(path);
        return RunWithStateLock(fullPath, () =>
        {
            string? backup = null;
            bool dropsSecrets = string.Equals(_undecryptableIn, fullPath, StringComparison.OrdinalIgnoreCase);
            if (File.Exists(fullPath) && (dropsSecrets || NeedsSecretUpgrade(fullPath)))
            {
                backup = fullPath + "." + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".bak";
                File.Copy(fullPath, backup, overwrite: true);
            }

            // The load's own protector when this is the protector it wraps, so unchanged values keep
            // their stored form; otherwise one that remembers from here on.
            if (_protector is null || !ReferenceEquals(_protector.Inner, protector)) _protector = new ReusingProtector(protector);
            bool encrypted;
            lock (_protector)   // one save's pass at a time
            {
                _protector.BeginPass();
                try { encrypted = StateSecrets.Protect(clone, _protector); }
                finally { _protector.EndPass(); }
            }

            if (Path.GetDirectoryName(fullPath) is { Length: > 0 } dir) Directory.CreateDirectory(dir);
            string tmp = $"{fullPath}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
            try
            {
                using (var fs = File.Create(tmp))
                    JsonSerializer.Serialize(fs, clone, AppStateJson.File.AppState);
                ReplaceWithRetry(tmp, fullPath);
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
            LoadedSchemaVersion = CurrentSchemaVersion;
            _undecryptableIn = null;

            return new StateSaveResult { BackupPath = backup, SecretsEncrypted = encrypted, DroppedSecrets = dropsSecrets && backup is not null };
        });
    }

    /// <summary>Move <paramref name="tmp"/> over <paramref name="target"/>. Readers (PeekFrom,
    /// LoadFrom, another process's load) open the file without the state lock, so they never wait
    /// on a save; but while one holds it open, Windows refuses to replace it (access denied, or a
    /// sharing violation). Those reads last milliseconds, so the replace is retried for up to about
    /// two seconds before the failure is reported.</summary>
    internal static void ReplaceWithRetry(string tmp, string target) =>
        Retry(() => File.Move(tmp, target, overwrite: true), () => File.Exists(tmp));

    /// <summary>Does something to a file that another process may have open for a moment, trying again
    /// for up to about two seconds while <paramref name="worthIt"/> holds.</summary>
    internal static void Retry(Action change, Func<bool> worthIt)
    {
        var deadline = Environment.TickCount64 + 2_000;
        for (int attempt = 0; ; attempt++)
        {
            try { change(); return; }
            catch (Exception ex) when ((ex is UnauthorizedAccessException || ex is IOException) &&
                                       Environment.TickCount64 < deadline && worthIt())
            {
                Thread.Sleep(Math.Min(1 + attempt, 20));
            }
        }
    }

    private AppState CloneForSave(bool stripWindowGeometry)
    {
        var copy = new AppState
        {
            WindowWidth = stripWindowGeometry ? null : WindowWidth,
            WindowHeight = stripWindowGeometry ? null : WindowHeight,
            WindowLeft = stripWindowGeometry ? null : WindowLeft,
            WindowTop = stripWindowGeometry ? null : WindowTop,
            WindowMaximized = !stripWindowGeometry && WindowMaximized,
            LastCertThumbprint = LastCertThumbprint,
            IgnoreServerCertErrors = IgnoreServerCertErrors,
            TimeoutSeconds = TimeoutSeconds,
            LastBaseUrl = LastBaseUrl,
            SavedBaseUrls = new List<string>(SavedBaseUrls),
            ActiveTabIndex = ActiveTabIndex,
            ActiveEnvironmentId = ActiveEnvironmentId,
            TrustedServerCerts = new List<TrustedServerCert>(TrustedServerCerts),
            AutoTokens = AutoTokens,
            AutoCookies = AutoCookies,
            Theme = Theme,
            CheckForUpdatesOnStart = CheckForUpdatesOnStart,
            LastUpdateCheckUtc = LastUpdateCheckUtc,
            SchemaVersion = SchemaVersion
        };

        copy.History = new List<HistoryEntry>(History.Count);
        foreach (var h in History) copy.History.Add(CloneHistoryEntry(h));

        copy.Tabs = new List<RequestModel>(Tabs.Count);
        foreach (var tab in Tabs) copy.Tabs.Add(tab.CloneForSave());

        copy.Collections = new List<CollectionNode>(Collections.Count);
        foreach (var root in Collections) copy.Collections.Add(CloneNode(root));

        copy.Environments = new List<ApiEnvironment>(Environments.Count);
        foreach (var env in Environments)
        {
            var envCopy = new ApiEnvironment { Id = env.Id, Name = env.Name };
            lock (env.Variables)
            {
                foreach (var v in env.Variables)
                    envCopy.Variables.Add(new Variable { Key = v.Key, Value = v.Value, Secret = v.Secret });
            }
            copy.Environments.Add(envCopy);
        }

        copy.Chains = new List<RequestChain>(Chains.Count);
        foreach (var ch in Chains)
        {
            var chCopy = new RequestChain { Id = ch.Id, Name = ch.Name, EnvironmentName = ch.EnvironmentName, Steps = new List<ChainStep>(ch.Steps.Count) };
            foreach (var s in ch.Steps) chCopy.Steps.Add(new ChainStep { RequestId = s.RequestId, StopOnFailure = s.StopOnFailure });
            copy.Chains.Add(chCopy);
        }

        copy.SessionTokens = new List<SessionToken>(SessionTokens.Count);
        foreach (var t in SessionTokens)
            copy.SessionTokens.Add(new SessionToken { Origin = t.Origin, Token = t.Token, Source = t.Source, CapturedUtc = t.CapturedUtc, ExpiresUtc = t.ExpiresUtc });

        copy.SessionCookies = new List<SessionCookie>(SessionCookies.Count);
        foreach (var c in SessionCookies)
            copy.SessionCookies.Add(new SessionCookie { Origin = c.Origin, Name = c.Name, Value = c.Value, Path = c.Path, Domain = c.Domain, ExpiresUtc = c.ExpiresUtc, Secure = c.Secure, HttpOnly = c.HttpOnly });

        return copy;

        static HistoryEntry CloneHistoryEntry(HistoryEntry h)
        {
            var e = new HistoryEntry
            {
                Timestamp = h.Timestamp,
                Method = h.Method,
                BaseUrl = h.BaseUrl,
                Url = h.Url,
                Params = new List<ParamRow>(h.Params.Count),
                Headers = new List<HeaderRow>(h.Headers.Count),
                Body = h.Body,
                ContentType = h.ContentType,
                AuthType = h.AuthType,
                AuthUser = h.AuthUser,
                AuthSecret = h.AuthSecret,
                AuthScope = h.AuthScope,
                CertThumbprint = h.CertThumbprint,
                IgnoreServerCert = h.IgnoreServerCert,
                TimeoutSeconds = h.TimeoutSeconds,
                Transport = h.Transport.Clone(),
                StatusCode = h.StatusCode,
                Captures = new List<CaptureRule>(h.Captures.Count),
                Assertions = new List<AssertionRule>(h.Assertions.Count),
                IsMultipart = h.IsMultipart,
                FormParts = new List<FormPart>(h.FormParts.Count)
            };
            foreach (var p in h.Params) e.Params.Add(new ParamRow { Enabled = p.Enabled, Key = p.Key, Value = p.Value });
            foreach (var hr in h.Headers) e.Headers.Add(new HeaderRow { Enabled = hr.Enabled, Name = hr.Name, Value = hr.Value });
            foreach (var c in h.Captures) e.Captures.Add(new CaptureRule { Enabled = c.Enabled, Variable = c.Variable, Source = c.Source, Path = c.Path });
            foreach (var a in h.Assertions) e.Assertions.Add(new AssertionRule { Enabled = a.Enabled, Target = a.Target, Op = a.Op, Path = a.Path, Value = a.Value });
            foreach (var f in h.FormParts) e.FormParts.Add(new FormPart { Enabled = f.Enabled, Name = f.Name, IsFile = f.IsFile, Value = f.Value, ContentType = f.ContentType, FileName = f.FileName });
            if (h.Response is { } r)
            {
                var snap = new HistorySnapshot
                {
                    StatusCode = r.StatusCode,
                    ReasonPhrase = r.ReasonPhrase,
                    ElapsedMs = r.ElapsedMs,
                    ContentType = r.ContentType,
                    Body = r.Body,
                    BodyTruncated = r.BodyTruncated,
                    Headers = new List<HeaderRow>(r.Headers.Count),
                    Diagnostics = r.Diagnostics,
                    ErrorKind = r.ErrorKind,
                    ErrorMessage = r.ErrorMessage
                };
                foreach (var hr in r.Headers) snap.Headers.Add(new HeaderRow { Enabled = hr.Enabled, Name = hr.Name, Value = hr.Value });
                e.Response = snap;
            }
            return e;
        }

        static CollectionNode CloneNode(CollectionNode n)
        {
            var node = new CollectionNode
            {
                Id = n.Id,
                IsFolder = n.IsFolder,
                Name = n.Name,
                Request = n.Request?.CloneForSave(),
                DefaultBaseUrl = n.DefaultBaseUrl,
                DefaultCertThumbprint = n.DefaultCertThumbprint,
                LastStatusCode = n.LastStatusCode,
                LastCheckedUtc = n.LastCheckedUtc,
                KnownGood = n.KnownGood
            };
            foreach (var child in n.Children) node.Children.Add(CloneNode(child));
            return node;
        }
    }

    /// <summary>True when the file at <paramref name="path"/> still needs its secrets encrypted: it
    /// exists and its stored schema version is older than the current one, or it cannot be read at all
    /// (in which case a copy is taken before anything overwrites it). False when the file does not exist.</summary>
    public static bool NeedsSecretUpgrade(string path)
    {
        if (!File.Exists(path)) return false;
        try
        {
            using var fs = OpenSharedRead(path);
            if (!ScanRoot(fs, out int? version)) return true;
            return version is null || version < CurrentSchemaVersion;
        }
        catch { return true; }
    }

    /// <summary>Streams top-level JSON properties using <see cref="Utf8JsonReader"/> with zero DOM
    /// allocation, to the end of the file: it checks the syntax and reads <c>SchemaVersion</c>.</summary>
    private static bool ScanRoot(FileStream fs, out int? schemaVersion)
    {
        schemaVersion = null;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            int validBytes = 0;
            bool isFinalBlock = false;
            bool strippedBom = false;
            var state = new JsonReaderState();
            int depth = 0;
            bool seenRootObject = false;
            string? currentProp = null;

            while (true)
            {
                if (!isFinalBlock)
                {
                    if (validBytes == buffer.Length)
                    {
                        byte[] larger = ArrayPool<byte>.Shared.Rent(buffer.Length * 2);
                        Buffer.BlockCopy(buffer, 0, larger, 0, validBytes);
                        ArrayPool<byte>.Shared.Return(buffer);
                        buffer = larger;
                    }
                    int read = fs.Read(buffer, validBytes, buffer.Length - validBytes);
                    if (read == 0) isFinalBlock = true;
                    else validBytes += read;
                }

                int start = 0;
                if (!strippedBom)
                {
                    if (validBytes >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                        start = 3;
                    if (validBytes >= 3 || isFinalBlock) strippedBom = true;
                    else continue;
                }

                int consumed = ProcessChunk(buffer.AsSpan(start, validBytes - start), isFinalBlock, ref state,
                    ref depth, ref seenRootObject, ref currentProp, ref schemaVersion,
                    out bool invalid);
                if (invalid) return false;

                int totalConsumed = start + consumed;
                int leftover = validBytes - totalConsumed;
                if (leftover > 0 && totalConsumed > 0)
                    Buffer.BlockCopy(buffer, totalConsumed, buffer, 0, leftover);
                validBytes = leftover;

                if (isFinalBlock) return seenRootObject && depth == 0;
            }
        }
        catch (JsonException) { return false; }
        finally { ArrayPool<byte>.Shared.Return(buffer); }

        static int ProcessChunk(ReadOnlySpan<byte> span, bool isFinalBlock, ref JsonReaderState state,
            ref int depth, ref bool seenRootObject, ref string? currentProp,
            ref int? schemaVersion, out bool invalid)
        {
            invalid = false;
            var reader = new Utf8JsonReader(span, isFinalBlock, state);
            while (reader.Read())
            {
                if (!seenRootObject)
                {
                    if (reader.TokenType != JsonTokenType.StartObject) { invalid = true; return (int)reader.BytesConsumed; }
                    seenRootObject = true;
                    depth = 1;
                    continue;
                }
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        depth++;
                        break;
                    case JsonTokenType.EndObject:
                    case JsonTokenType.EndArray:
                        depth--;
                        break;
                    case JsonTokenType.PropertyName when depth == 1:
                        currentProp = reader.ValueTextEquals(nameof(SchemaVersion)) ? nameof(SchemaVersion) : null;
                        break;
                    case JsonTokenType.Number when depth == 1 && currentProp == nameof(SchemaVersion):
                        if (reader.TryGetInt32(out int v)) schemaVersion = v;
                        currentProp = null;
                        break;
                    default:
                        if (depth == 1) currentProp = null;
                        break;
                }
            }
            state = reader.CurrentState;
            return (int)reader.BytesConsumed;
        }
    }
}

/// <summary>Combines a base URL with a path, honoring absolute URLs typed in the path box.</summary>
public static class UrlHelper
{
    public static string Combine(string? baseUrl, string? path)
    {
        path = (path ?? "").Trim();
        baseUrl = (baseUrl ?? "").Trim();
        if (path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return path;
        if (string.IsNullOrEmpty(baseUrl)) return path;
        if (string.IsNullOrEmpty(path)) return baseUrl;
        return baseUrl.TrimEnd('/') + "/" + path.TrimStart('/');
    }
}

public sealed class HistoryEntry
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string Method { get; set; } = "GET";
    public string? BaseUrl { get; set; }
    public string Url { get; set; } = "";           // the path/rest typed in the URL box
    public List<ParamRow> Params { get; set; } = new();
    public List<HeaderRow> Headers { get; set; } = new();
    public string? Body { get; set; }
    public string ContentType { get; set; } = "application/json";
    public string AuthType { get; set; } = "None";
    public string? AuthUser { get; set; }
    public string? AuthSecret { get; set; }
    /// <summary>AWS Signature v4's "region/service" (empty: read from the host). Not a secret.</summary>
    public string? AuthScope { get; set; }
    public string? CertThumbprint { get; set; }
    public bool IgnoreServerCert { get; set; }
    public int TimeoutSeconds { get; set; } = 100;

    /// <summary>The transport choices the request was sent with. Additive: its defaults are the
    /// behavior that predates it, so a state.json written without this property loads unchanged.</summary>
    public TransportSettings Transport { get; set; } = new();

    public int? StatusCode { get; set; }
    public HistorySnapshot? Response { get; set; }
    public List<CaptureRule> Captures { get; set; } = new();
    public List<AssertionRule> Assertions { get; set; } = new();
    public bool IsMultipart { get; set; }
    public List<FormPart> FormParts { get; set; } = new();

    [JsonIgnore] public string EffectiveUrl => UrlHelper.Combine(BaseUrl, Url);
}

/// <summary>A node in the collections tree: either a folder (with children) or a saved request.</summary>
public sealed class CollectionNode
{
    public string Id { get; set; } = System.Guid.NewGuid().ToString("N");
    public bool IsFolder { get; set; }
    public string Name { get; set; } = "";
    public List<CollectionNode> Children { get; set; } = new();
    public RequestModel? Request { get; set; }   // populated when this is a saved request (not a folder)

    /// <summary>Folder-level defaults: the website and client certificate a request opened from
    /// this folder inherits when it doesn't carry its own. The nearest ancestor with a value wins.</summary>
    public string? DefaultBaseUrl { get; set; }
    public string? DefaultCertThumbprint { get; set; }

    /// <summary>The status code the last send of this saved request returned (null if it failed
    /// without a response, or if it has never been sent — see <see cref="LastCheckedUtc"/>).</summary>
    public int? LastStatusCode { get; set; }

    /// <summary>When this saved request was last sent (UTC); null if never.</summary>
    public DateTime? LastCheckedUtc { get; set; }

    /// <summary>The response this saved request returned the last time it was known good (a 2xx),
    /// kept so `certapi send --diff known-good` has a baseline to compare against. Additive: null in
    /// a state.json written before this existed, and left null when a send fails.</summary>
    public ResponseSnapshot? KnownGood { get; set; }

    /// <summary>Record the outcome of sending this saved request. A snapshot is kept only for a
    /// known-good (2xx) result: a baseline that recorded a 500 would make every later diff lie.</summary>
    public void RecordResult(int? statusCode, DateTime utcNow, ResponseSnapshot? snapshot = null)
    {
        LastStatusCode = statusCode;
        LastCheckedUtc = utcNow;
        // Only a success replaces the baseline, and nothing ever clears it — a failing send is the
        // moment the last good response is most worth still having.
        if (snapshot is not null && statusCode is >= 200 and < 300) KnownGood = snapshot;
    }

    /// <summary>Known good: the last send returned a 2xx.</summary>
    [JsonIgnore] public bool IsKnownGood => LastStatusCode is >= 200 and < 300;

    /// <summary>Whether this saved request has ever been sent.</summary>
    [JsonIgnore] public bool HasResult => LastCheckedUtc is not null;

    /// <summary>Tooltip for the status dot, e.g. "Last checked 2026-07-16 14:02 — 200 (known good)".</summary>
    [JsonIgnore]
    public string? StatusSummary
    {
        get
        {
            if (IsFolder) return null;
            if (LastCheckedUtc is not { } utc) return "Never sent";
            string when = utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
            string outcome = LastStatusCode is { } c
                ? $"{c}{(IsKnownGood ? " (known good)" : "")}"
                : "failed (no response)";
            return $"Last checked {when} — {outcome}";
        }
    }

    /// <summary>Build the UI-free collection DTO from this node (the reverse of
    /// <see cref="FromParsed"/>), e.g. to export as an OpenAPI document. Auth values ride along
    /// in memory, but the OpenAPI exporter only writes the security scheme — never the secrets.</summary>
    public ParsedCollection ToParsed()
    {
        var pc = new ParsedCollection { Name = Name };
        if (!IsFolder)
        {
            if (ToParsedRequest() is { } self) pc.Requests.Add(self);
        }
        else
        {
            foreach (var child in Children)
            {
                if (child.IsFolder) pc.Folders.Add(child.ToParsed());
                else if (child.ToParsedRequest() is { } r) pc.Requests.Add(r);
            }
        }
        pc.BaseUrl = FirstBase(pc);
        return pc;
    }

    private ParsedRequest? ToParsedRequest()
    {
        if (Request is not { } r) return null;

        // Merge any query still in the path with the enabled rows of the Params grid. This is a
        // collection export, so it keeps {{variable}} tokens literal — the export is a template
        // someone else fills in, not a request the server will actually receive.
        var (path, rawQuery) = QueryString.Split((r.Path ?? "").Trim());
        var pairs = QueryString.Parse(rawQuery);
        pairs.AddRange(r.EnabledParams());

        var req = new ParsedRequest
        {
            Method = r.Method,
            BaseUrl = string.IsNullOrWhiteSpace(r.BaseUrl) ? null : r.BaseUrl!.Trim(),
            Url = QueryString.ComposeTemplate(path, pairs),
            Name = Name,
            Description = HasResult ? StatusSummary : null,
            Body = r.IsMultipart || string.IsNullOrEmpty(r.Body) ? null : r.Body,
            ContentType = r.ContentType == "(none)" ? null : r.ContentType,
            InsecureSkipVerify = r.IgnoreServerCert
        };
        if (r.IsMultipart)
            foreach (var p in r.EnabledParts())
                req.FormParts.Add(new ParsedFormPart(p.Name, p.FilePath ?? p.Value ?? "", p.FilePath is not null, p.ContentType, p.FileName));
        foreach (var h in r.Headers)
            if (h.Enabled && !string.IsNullOrWhiteSpace(h.Name))
                req.Headers.Add(new(h.Name.Trim(), h.Value ?? ""));
        switch (r.AuthType)
        {
            case "Bearer": req.BearerToken = r.AuthSecret ?? ""; break;
            case "Basic": req.BasicUser = r.AuthUser ?? ""; req.BasicPassword = r.AuthSecret; break;
        }
        return req;
    }

    private static string? FirstBase(ParsedCollection pc)
    {
        foreach (var r in pc.Requests)
            if (!string.IsNullOrWhiteSpace(r.BaseUrl)) return r.BaseUrl;
        foreach (var f in pc.Folders)
            if (FirstBase(f) is { } b) return b;
        return null;
    }

    /// <summary>Build a collections folder (and its requests) from an imported OpenAPI collection.</summary>
    public static CollectionNode FromParsed(ParsedCollection pc)
    {
        var folder = new CollectionNode { Name = pc.Name, IsFolder = true };
        foreach (var sub in pc.Folders) folder.Children.Add(FromParsed(sub));
        foreach (var req in pc.Requests)
            folder.Children.Add(new CollectionNode
            {
                Name = string.IsNullOrWhiteSpace(req.Name) ? $"{req.Method} {req.Url}" : req.Name!,
                IsFolder = false,
                Request = RequestModel.FromParsed(req)
            });
        return folder;
    }
}

/// <summary>A named environment holding <c>{{variable}}</c> values.</summary>
public sealed class ApiEnvironment
{
    public string Id { get; set; } = System.Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public List<Variable> Variables { get; set; } = new();
}

public sealed class Variable
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";

    /// <summary>Marks this value as a secret: it is encrypted in the workspace file rather than
    /// stored in the clear. Additive and false by default, so a variable written before this existed
    /// loads as a plain value.</summary>
    public bool Secret { get; set; }
}

public sealed class HeaderRow
{
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

public sealed class ParamRow
{
    public bool Enabled { get; set; } = true;
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

/// <summary>One row in the multipart/form-data body editor: a text field or a file upload.</summary>
public sealed class FormPart
{
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = "";

    /// <summary>False: <see cref="Value"/> is a text field value. True: <see cref="Value"/> is a file path to upload.</summary>
    public bool IsFile { get; set; }
    public string Value { get; set; } = "";

    /// <summary>The part's own Content-Type; null for the usual one.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? ContentType { get; set; }

    /// <summary>The file name the part is sent under; null for the file's own. "" sends a file's contents
    /// as the value of a plain field, with no file name at all.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? FileName { get; set; }
}

public enum CaptureSource { Body, Header }

/// <summary>A rule that saves a value from a response into an environment variable after a send.</summary>
public sealed class CaptureRule
{
    public bool Enabled { get; set; } = true;
    public string Variable { get; set; } = "";
    [JsonIgnore] public CaptureSource Source { get; set; } = CaptureSource.Body;
    [JsonPropertyName("Source")] public int SourceNumber { get => (int)Source; set => Source = (CaptureSource)value; }
    public string Path { get; set; } = "";

    public CaptureSpec ToSpec() => new(Variable.Trim(), Source == CaptureSource.Header, Path.Trim());
}

/// <summary>A stored snapshot of the response for a history entry — what the History list replays
/// into the response panel. Named for its owner because response diffing has its own, differently
/// shaped snapshot type.</summary>
public sealed class HistorySnapshot
{
    public int? StatusCode { get; set; }
    public string? ReasonPhrase { get; set; }
    public double ElapsedMs { get; set; }
    public string? ContentType { get; set; }
    public byte[] Body { get; set; } = Array.Empty<byte>();
    public bool BodyTruncated { get; set; }
    public List<HeaderRow> Headers { get; set; } = new();
    public string? Diagnostics { get; set; }
    public string? ErrorKind { get; set; }
    public string? ErrorMessage { get; set; }
}
