using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseEighteenTests
{
    private sealed class TestProtector : ISecretProtector
    {
        public bool IsAvailable { get; }
        public TestProtector(bool available = true) => IsAvailable = available;

        public string? Protect(string plaintext)
        {
            if (!IsAvailable) return null;
            // Pad to >= 32 bytes so SecretProtection.LooksProtected returns true.
            byte[] plain = Encoding.UTF8.GetBytes(plaintext);
            byte[] buf = new byte[Math.Max(32, plain.Length + 4)];
            BitConverter.GetBytes(plain.Length).CopyTo(buf, 0);
            plain.CopyTo(buf, 4);
            for (int i = 0; i < buf.Length; i++) buf[i] ^= 0x5A;
            return SecretProtection.Prefix + Convert.ToBase64String(buf);
        }

        public string? Unprotect(string stored)
        {
            if (!IsAvailable || !SecretProtection.LooksProtected(stored)) return null;
            byte[] buf = Convert.FromBase64String(stored[SecretProtection.Prefix.Length..]);
            for (int i = 0; i < buf.Length; i++) buf[i] ^= 0x5A;
            int len = BitConverter.ToInt32(buf, 0);
            if (len < 0 || len + 4 > buf.Length) return null;
            return Encoding.UTF8.GetString(buf, 4, len);
        }
    }

    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p18-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void SafeDelete(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            // Remove any directory junctions before recursive delete so we never touch targets.
            foreach (string sub in Directory.EnumerateDirectories(dir, "*", SearchOption.AllDirectories).OrderByDescending(d => d.Length))
            {
                if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                    Directory.Delete(sub);
            }
            Directory.Delete(dir, recursive: true);
        }
        catch { }
    }

    [Fact]
    public void FolderWorkspace_full_round_trip_preserves_collections_ids_chains_envs_and_is_deterministic()
    {
        string dir = NewTempDir();
        try
        {
            var prot = new TestProtector(available: true);
            string loginId = "11111111222222223333333344444444";
            string itemsId = "aaaaaaaabbbbbbbbccccccccdddddddd";

            var loginReq = new RequestModel
            {
                Method = "POST",
                BaseUrl = "https://api.corp.example",
                Path = "/auth/login",
                Body = "{\"user\":\"alice\",\"password\":\"hunter2-body-pw\"}",
                ContentType = "application/json",
                AuthType = "Basic",
                AuthUser = "svc-account",
                AuthSecret = "basic-auth-secret-99",
                TimeoutSeconds = 45,
                IgnoreServerCert = true,
                CertThumbprint = "AABBCCDD00112233445566778899AABBCCDDEEFF"
            };
            loginReq.Headers.Add(new HeaderRow { Enabled = true, Name = "X-Trace", Value = "on" });
            loginReq.Headers.Add(new HeaderRow { Enabled = true, Name = "X-Api-Key", Value = "hdr-api-key-secret" });
            loginReq.Headers.Add(new HeaderRow { Enabled = false, Name = "Cookie", Value = "sid=disabled-cookie-secret" });
            loginReq.Captures.Add(new CaptureRule { Enabled = true, Variable = "jwt", Source = CaptureSource.Body, Path = "access_token" });
            loginReq.Assertions.Add(new AssertionRule { Enabled = true, Target = AssertTarget.Status, Op = AssertOp.Equals, Value = "200" });
            loginReq.Transport.Proxy = ProxyMode.Explicit;
            loginReq.Transport.ProxyUrl = "http://proxyu:proxypw@proxy.corp:8080";
            loginReq.Transport.ProxyUser = "proxyu";
            loginReq.Transport.ProxyPassword = "transport-proxy-password";
            loginReq.Transport.Retries = 2;
            loginReq.Transport.Revocation = RevocationMode.Online;
            loginReq.Transport.RevocationStrict = true;
            loginReq.Transport.NoProxy = "localhost,.internal";

            var itemsReq = new RequestModel
            {
                Method = "GET",
                BaseUrl = "https://api.corp.example",
                Path = "/v1/items",
                AuthType = "Bearer",
                AuthSecret = "{{jwt}}",
                IsMultipart = true
            };
            itemsReq.QueryParams.Add(new ParamRow { Enabled = true, Key = "page", Value = "2" });
            itemsReq.QueryParams.Add(new ParamRow { Enabled = true, Key = "api_key", Value = "query-secret-val" });
            itemsReq.QueryParams.Add(new ParamRow { Enabled = false, Key = "debug", Value = "true" });
            itemsReq.FormParts.Add(new FormPart { Enabled = true, Name = "meta", IsFile = false, Value = "ok" });
            itemsReq.FormParts.Add(new FormPart { Enabled = true, Name = "client_secret", IsFile = false, Value = "multipart-secret-val" });

            var rootFolder = new CollectionNode
            {
                Id = "folder001",
                IsFolder = true,
                Name = "Payments & Auth",
                DefaultBaseUrl = "https://api.corp.example",
                DefaultCertThumbprint = "11223344556677889900AABBCCDDEEFF00112233"
            };
            var emptySub = new CollectionNode { Id = "folder002", IsFolder = true, Name = "Empty Subfolder" };
            rootFolder.Children.Add(emptySub);
            rootFolder.Children.Add(new CollectionNode { Id = loginId, IsFolder = false, Name = "Login", Request = loginReq });
            rootFolder.Children.Add(new CollectionNode { Id = itemsId, IsFolder = false, Name = "List Items", Request = itemsReq });

            var env = new ApiEnvironment { Id = "env-staging", Name = "Staging Env" };
            env.Variables.Add(new Variable { Key = "BASE_URL", Value = "https://staging.corp.example", Secret = false });
            env.Variables.Add(new Variable { Key = "API_TOKEN", Value = "env-secret-token-xyz", Secret = true });
            env.Variables.Add(new Variable { Key = "MULTILINE", Value = "line1\nline2", Secret = false });

            var chain = new RequestChain
            {
                Id = "chain001",
                Name = "Login Then Fetch",
                EnvironmentName = "Staging Env",
                Steps =
                {
                    new ChainStep { RequestId = loginId, StopOnFailure = true },
                    new ChainStep { RequestId = itemsId, StopOnFailure = false }
                }
            };

            var state = new AppState
            {
                ActiveEnvironmentId = env.Id,
                TimeoutSeconds = 60,
                AutoTokens = false,
                Theme = "Light",
                SavedBaseUrls = { "https://api.corp.example" },
                TrustedServerCerts = { new TrustedServerCert { Host = "api.corp.example", Thumbprint = "AABBCCDD00112233445566778899AABBCCDDEEFF" } },
                Collections = { rootFolder },
                Environments = { env },
                Chains = { chain }
            };

            FolderWorkspace.Save(state, dir, prot);

            // Determinism: snapshot tracked files, save again, assert byte-for-byte identical.
            Dictionary<string, string> SnapshotTracked(string root) =>
                Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
                    .Where(f => !Path.GetFileName(f).Equals(".env.local", StringComparison.OrdinalIgnoreCase))
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(f => Path.GetRelativePath(root, f), f => File.ReadAllText(f, Encoding.UTF8));

            var snap1 = SnapshotTracked(dir);
            FolderWorkspace.Save(state, dir, prot);
            var snap2 = SnapshotTracked(dir);
            Assert.Equal(snap1, snap2);

            // Load back with same protector and assert complete fidelity.
            var loaded = FolderWorkspace.Load(dir, prot);
            Assert.Empty(loaded.SecretWarnings);
            Assert.Equal(env.Id, loaded.ActiveEnvironmentId);
            Assert.Equal(60, loaded.TimeoutSeconds);
            Assert.False(loaded.AutoTokens);
            Assert.Equal("Light", loaded.Theme);
            Assert.Single(loaded.TrustedServerCerts);

            Assert.Single(loaded.Collections);
            var lFolder = loaded.Collections[0];
            Assert.True(lFolder.IsFolder);
            Assert.Equal("Payments & Auth", lFolder.Name);
            Assert.Equal("folder001", lFolder.Id);
            Assert.Equal("https://api.corp.example", lFolder.DefaultBaseUrl);
            Assert.Equal(3, lFolder.Children.Count);
            Assert.True(lFolder.Children[0].IsFolder);
            Assert.Equal("Empty Subfolder", lFolder.Children[0].Name);

            var lLogin = lFolder.Children[1];
            Assert.Equal(loginId, lLogin.Id);
            Assert.Equal("POST", lLogin.Request!.Method);
            Assert.Equal("Basic", lLogin.Request.AuthType);
            Assert.Equal("svc-account", lLogin.Request.AuthUser);
            Assert.Equal("basic-auth-secret-99", lLogin.Request.AuthSecret);
            Assert.Equal("{\"user\":\"alice\",\"password\":\"hunter2-body-pw\"}", lLogin.Request.Body);
            Assert.Equal("transport-proxy-password", lLogin.Request.Transport.ProxyPassword);
            Assert.Equal("http://proxyu:proxypw@proxy.corp:8080", lLogin.Request.Transport.ProxyUrl);
            Assert.Equal(2, lLogin.Request.Transport.Retries);
            Assert.Equal(RevocationMode.Online, lLogin.Request.Transport.Revocation);
            Assert.True(lLogin.Request.Transport.RevocationStrict);
            Assert.Equal("hdr-api-key-secret", lLogin.Request.Headers.Single(h => h.Name == "X-Api-Key").Value);
            Assert.Equal("sid=disabled-cookie-secret", lLogin.Request.Headers.Single(h => h.Name == "Cookie").Value);
            Assert.False(lLogin.Request.Headers.Single(h => h.Name == "Cookie").Enabled);
            Assert.Single(lLogin.Request.Captures);
            Assert.Single(lLogin.Request.Assertions);

            var lItems = lFolder.Children[2];
            Assert.Equal(itemsId, lItems.Id);
            Assert.Equal("{{jwt}}", lItems.Request!.AuthSecret);
            Assert.Equal("query-secret-val", lItems.Request.QueryParams.Single(p => p.Key == "api_key").Value);
            Assert.False(lItems.Request.QueryParams.Single(p => p.Key == "debug").Enabled);
            Assert.True(lItems.Request.IsMultipart);
            Assert.Equal("multipart-secret-val", lItems.Request.FormParts.Single(p => p.Name == "client_secret").Value);

            Assert.Single(loaded.Chains);
            Assert.Equal("Login Then Fetch", loaded.Chains[0].Name);
            Assert.Equal(2, loaded.Chains[0].Steps.Count);
            Assert.Equal(loginId, loaded.Chains[0].Steps[0].RequestId);
            Assert.Equal(itemsId, loaded.Chains[0].Steps[1].RequestId);
            Assert.False(loaded.Chains[0].Steps[1].StopOnFailure);

            Assert.Single(loaded.Environments);
            var lEnv = loaded.Environments[0];
            Assert.Equal("Staging Env", lEnv.Name);
            Assert.Equal("env-secret-token-xyz", lEnv.Variables.Single(v => v.Key == "API_TOKEN").Value);
            Assert.True(lEnv.Variables.Single(v => v.Key == "API_TOKEN").Secret);
            Assert.Equal("line1\nline2", lEnv.Variables.Single(v => v.Key == "MULTILINE").Value);
        }
        finally
        {
            SafeDelete(dir);
        }
    }

    [Fact]
    public void FolderWorkspace_zero_plaintext_secret_leaks_in_all_tracked_files()
    {
        string dir = NewTempDir();
        try
        {
            var prot = new TestProtector(available: true);
            string[] sentinels =
            [
                "SENTINEL_AUTH_SECRET",
                "SENTINEL_PROXY_PASS",
                "SENTINEL_PROXY_URL_PW",
                "SENTINEL_HEADER_BEARER",
                "SENTINEL_COOKIE_VAL",
                "SENTINEL_URL_USERINFO_PW",
                "SENTINEL_QUERY_API_KEY",
                "SENTINEL_RAWPATH_KEY",
                "SENTINEL_BODY_PASSWORD",
                "SENTINEL_FORM_SECRET",
                "SENTINEL_MULTIPART_SECRET",
                "SENTINEL_ENV_SECRET",
                "SENTINEL_KNOWN_GOOD_BODY",
                "SENTINEL_SESSION_TOKEN",
                "SENTINEL_SESSION_COOKIE",
                "SENTINEL_SAVED_BASE_PW",
                "SENTINEL_FOLDER_DEFAULT_PW"
            ];

            var req1 = new RequestModel
            {
                Method = "POST",
                BaseUrl = "https://svc:SENTINEL_URL_USERINFO_PW@api.example.com",
                Path = "/v1/login",
                AuthType = "Bearer",
                AuthSecret = "SENTINEL_AUTH_SECRET",
                Body = "{\"user\":\"u\",\"password\":\"SENTINEL_BODY_PASSWORD\"}",
                ContentType = "application/json",
                IsMultipart = true
            };
            req1.Headers.Add(new HeaderRow { Enabled = true, Name = "Authorization", Value = "Bearer SENTINEL_HEADER_BEARER" });
            req1.Headers.Add(new HeaderRow { Enabled = true, Name = "Cookie", Value = "session=SENTINEL_COOKIE_VAL" });
            req1.QueryParams.Add(new ParamRow { Enabled = true, Key = "api_key", Value = "SENTINEL_QUERY_API_KEY" });
            req1.FormParts.Add(new FormPart { Enabled = true, Name = "secret_key", IsFile = false, Value = "SENTINEL_MULTIPART_SECRET" });
            req1.Transport.Proxy = ProxyMode.Explicit;
            req1.Transport.ProxyUrl = "http://u:SENTINEL_PROXY_URL_PW@proxy.local:8080";
            req1.Transport.ProxyPassword = "SENTINEL_PROXY_PASS";

            var req2 = new RequestModel
            {
                Method = "POST",
                BaseUrl = "https://api.example.com",
                Path = "/oauth?token=SENTINEL_RAWPATH_KEY",
                ContentType = "application/x-www-form-urlencoded",
                Body = "grant_type=client_credentials&client_secret=SENTINEL_FORM_SECRET"
            };

            var folder = new CollectionNode
            {
                IsFolder = true,
                Name = "SecretsTest",
                DefaultBaseUrl = "https://u:SENTINEL_FOLDER_DEFAULT_PW@api.example.com"
            };
            var node1 = new CollectionNode
            {
                IsFolder = false,
                Name = "Req1",
                Request = req1,
                KnownGood = new ResponseSnapshot(200,
                    new[] { new KeyValuePair<string, string>("Set-Cookie", "SENTINEL_KNOWN_GOOD_BODY") },
                    Encoding.UTF8.GetBytes("{\"data\":\"SENTINEL_KNOWN_GOOD_BODY\"}"),
                    "application/json")
            };
            folder.Children.Add(node1);
            folder.Children.Add(new CollectionNode { IsFolder = false, Name = "Req2", Request = req2 });

            var env = new ApiEnvironment { Name = "Prod" };
            env.Variables.Add(new Variable { Key = "SECRET_KEY", Value = "SENTINEL_ENV_SECRET", Secret = true });

            var state = new AppState
            {
                LastBaseUrl = "https://u:SENTINEL_SAVED_BASE_PW@api.example.com",
                SavedBaseUrls = { "https://u:SENTINEL_SAVED_BASE_PW@api.example.com" },
                Collections = { folder },
                Environments = { env },
                SessionTokens = { new SessionToken { Origin = "https://api.example.com", Token = "SENTINEL_SESSION_TOKEN" } },
                SessionCookies = { new SessionCookie { Origin = "https://api.example.com", Name = "sid", Value = "SENTINEL_SESSION_COOKIE" } }
            };

            // Pre-populate .gitignore to verify existing rules are preserved.
            File.WriteAllText(Path.Combine(dir, ".gitignore"), "custom-rule.tmp\n");

            FolderWorkspace.Save(state, dir, prot);

            string gitIgnore = File.ReadAllText(Path.Combine(dir, ".gitignore"));
            Assert.Contains("custom-rule.tmp", gitIgnore);
            Assert.Contains(".env.local", gitIgnore);
            Assert.Contains(".certapi.history.*", gitIgnore);

            // Audit EVERY tracked file (everything except .env.local): ZERO sentinels may appear!
            foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                if (Path.GetFileName(file).Equals(".env.local", StringComparison.OrdinalIgnoreCase)) continue;
                string content = File.ReadAllText(file, Encoding.UTF8);
                foreach (string s in sentinels)
                {
                    Assert.DoesNotContain(s, content, StringComparison.Ordinal);
                }
            }

            // Even .env.local must store ciphertext only — never any plaintext sentinel!
            string localRaw = File.ReadAllText(Path.Combine(dir, ".env.local"), Encoding.UTF8);
            foreach (string s in sentinels)
                Assert.DoesNotContain(s, localRaw, StringComparison.Ordinal);
            Assert.Contains(SecretProtection.Prefix, localRaw);
        }
        finally
        {
            SafeDelete(dir);
        }
    }

    [Fact]
    public void FolderWorkspace_handles_slug_ntfs_case_collisions_reserved_names_and_rejects_traversal_and_symlinks()
    {
        string dir = NewTempDir();
        string outside = NewTempDir();
        try
        {
            var prot = new TestProtector(available: true);
            var root = new CollectionNode { IsFolder = true, Name = "../evil/../../escape" };
            root.Children.Add(new CollectionNode { Id = "11111111aaaa", Name = "Users", Request = new RequestModel { Method = "GET", Path = "/users-upper" } });
            root.Children.Add(new CollectionNode { Id = "22222222bbbb", Name = "users", Request = new RequestModel { Method = "GET", Path = "/users-lower" } });
            root.Children.Add(new CollectionNode { Id = "33333333cccc", Name = "CON", Request = new RequestModel { Method = "GET", Path = "/con" } });
            root.Children.Add(new CollectionNode { Id = "44444444dddd", Name = "NUL", Request = new RequestModel { Method = "GET", Path = "/nul" } });
            root.Children.Add(new CollectionNode { Id = "55555555eeee", Name = "COM1", Request = new RequestModel { Method = "GET", Path = "/com1" } });
            root.Children.Add(new CollectionNode { Id = "66666666ffff", Name = "LPT9", Request = new RequestModel { Method = "GET", Path = "/lpt9" } });

            var state = new AppState { Collections = { root } };
            FolderWorkspace.Save(state, dir, prot);

            // Every written file must reside inside dir and no Windows reserved filename is used.
            var httpFiles = Directory.EnumerateFiles(Path.Combine(dir, "collections"), "*.http", SearchOption.AllDirectories).ToList();
            Assert.Equal(6, httpFiles.Count);
            foreach (string f in httpFiles)
            {
                Assert.StartsWith(Path.GetFullPath(dir) + Path.DirectorySeparatorChar, Path.GetFullPath(f), StringComparison.OrdinalIgnoreCase);
                string stem = Path.GetFileNameWithoutExtension(f);
                Assert.DoesNotMatch("^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$", stem);
            }
            // Case-colliding "Users" and "users" both got distinct -<8-char-id> filenames.
            Assert.Contains(httpFiles, f => Path.GetFileName(f).Equals("users-11111111.http", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(httpFiles, f => Path.GetFileName(f).Equals("users-22222222.http", StringComparison.OrdinalIgnoreCase));

            var reloaded = FolderWorkspace.Load(dir, prot);
            Assert.Equal("../evil/../../escape", reloaded.Collections[0].Name);
            Assert.Equal(6, reloaded.Collections[0].Children.Count);
            Assert.Contains(reloaded.Collections[0].Children, c => c.Name == "Users" && c.Request!.Path == "/users-upper");
            Assert.Contains(reloaded.Collections[0].Children, c => c.Name == "users" && c.Request!.Path == "/users-lower");
            Assert.Contains(reloaded.Collections[0].Children, c => c.Name == "CON" && c.Request!.Path == "/con");

            // Traversal inside manifest Folders[].Path must be rejected.
            string badManifestDir = NewTempDir();
            try
            {
                File.WriteAllText(Path.Combine(badManifestDir, "certapi-workspace.json"),
                    """{"schemaVersion":1,"folders":[{"path":"../escape","id":"x","name":"Evil"}]}""");
                Assert.Throws<InvalidOperationException>(() => FolderWorkspace.Load(badManifestDir, prot));
            }
            finally { SafeDelete(badManifestDir); }

            // Symlink / directory junction inside collections/ must be rejected on both Load and Save.
            string linkPath = Path.Combine(dir, "collections", "linked-escape");
            bool linkCreated = TryCreateDirectoryLink(linkPath, outside);
            Assert.True(linkCreated, "Expected to create a directory junction/symlink for reparse-point rejection test.");

            Assert.Throws<InvalidOperationException>(() => FolderWorkspace.Load(dir, prot));
            Assert.Throws<InvalidOperationException>(() => FolderWorkspace.Save(state, dir, prot));
        }
        finally
        {
            SafeDelete(dir);
            SafeDelete(outside);
        }
    }

    [Fact]
    public void FolderWorkspace_fails_closed_when_protector_unavailable_and_allows_strip_secrets()
    {
        string dir = NewTempDir();
        try
        {
            var unavailable = new TestProtector(available: false);
            var env = new ApiEnvironment { Name = "Prod" };
            env.Variables.Add(new Variable { Key = "API_SECRET", Value = "top-secret-value", Secret = true });
            var state = new AppState { Environments = { env } };

            // Must fail closed before writing anything when secrets exist and protector is unavailable.
            var ex = Assert.Throws<InvalidOperationException>(() =>
                FolderWorkspace.Save(state, dir, unavailable, stripSecrets: false));
            Assert.Contains("--strip-secrets", ex.Message);
            Assert.False(File.Exists(Path.Combine(dir, ".env.local")));

            // Explicit stripSecrets: true succeeds with zero .env.local and placeholder only.
            FolderWorkspace.Save(state, dir, unavailable, stripSecrets: true);
            Assert.False(File.Exists(Path.Combine(dir, ".env.local")));
            string envText = File.ReadAllText(Path.Combine(dir, "environments", "prod.env"));
            Assert.DoesNotContain("top-secret-value", envText);
            Assert.Contains("API_SECRET={{secret}}", envText);

            var loaded = FolderWorkspace.Load(dir, unavailable);
            Assert.Single(loaded.Environments);
            var v = loaded.Environments[0].Variables.Single(x => x.Key == "API_SECRET");
            Assert.True(v.Secret);
            Assert.Equal("", v.Value);
        }
        finally
        {
            SafeDelete(dir);
        }
    }

    [Fact]
    public void WorkspaceCommand_init_export_import_status_and_safe_mode()
    {
        string dir = NewTempDir();
        try
        {
            string sourceFile = Path.Combine(dir, "source.json");
            string targetFile = Path.Combine(dir, "target.json");
            string initDir = Path.Combine(dir, "init-ws");
            string exportDir = Path.Combine(dir, "git-ws");

            // Create source state.json with a request and an environment
            var src = new AppState();
            var folder = new CollectionNode { Name = "Api", IsFolder = true };
            folder.Children.Add(new CollectionNode
            {
                Name = "Health",
                IsFolder = false,
                Request = new RequestModel { Method = "GET", BaseUrl = "https://example.test", Path = "/health" }
            });
            src.Collections.Add(folder);
            var env = new ApiEnvironment { Name = "Dev" };
            env.Variables.Add(new Variable { Key = "HOST", Value = "https://example.test", Secret = false });
            src.Environments.Add(env);
            src.SaveTo(sourceFile);

            var services = new CliServices
            {
                WorkingDirectory = dir,
                LiveStatePath = Path.Combine(dir, "live.json"),
                UserConfigPath = null,
                IsGuiRunning = () => false
            };

            // 1. workspace init
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int code = CliApp.Run(["workspace", "init", initDir, "--json"], stdout, stderr, services: services);
            Assert.Equal(ExitCodes.Ok, code);
            Assert.True(File.Exists(Path.Combine(initDir, "certapi-workspace.json")));
            Assert.True(File.Exists(Path.Combine(initDir, ".gitignore")));

            // 2. workspace export-dir
            stdout = new StringWriter();
            stderr = new StringWriter();
            code = CliApp.Run(["workspace", "export-dir", exportDir, "--workspace", sourceFile, "--json"], stdout, stderr, services: services);
            Assert.Equal(ExitCodes.Ok, code);
            using (var doc = JsonDocument.Parse(stdout.ToString()))
            {
                Assert.Equal(1, doc.RootElement.GetProperty("requests").GetInt32());
                Assert.Equal(1, doc.RootElement.GetProperty("environments").GetInt32());
            }

            // 3. workspace status (allowed under --safe-mode!)
            stdout = new StringWriter();
            stderr = new StringWriter();
            code = CliApp.Run(["--safe-mode", "workspace", "status", exportDir, "--json"], stdout, stderr, services: services);
            Assert.Equal(ExitCodes.Ok, code);
            using (var doc = JsonDocument.Parse(stdout.ToString()))
            {
                Assert.True(doc.RootElement.GetProperty("hasManifest").GetBoolean());
                Assert.True(doc.RootElement.GetProperty("gitIgnoreProtectsSecrets").GetBoolean());
                Assert.True(doc.RootElement.GetProperty("gitIgnoreProtectsHistory").GetBoolean());
            }

            // 4. --safe-mode blocks init, export-dir, import-dir (exit 2)
            foreach (string[] blocked in new[]
            {
                new[] { "--safe-mode", "workspace", "init", Path.Combine(dir, "blocked-init") },
                new[] { "--safe-mode", "workspace", "export-dir", Path.Combine(dir, "blocked-exp"), "--workspace", sourceFile },
                new[] { "--safe-mode", "workspace", "import-dir", exportDir, "--workspace", targetFile }
            })
            {
                stdout = new StringWriter();
                stderr = new StringWriter();
                code = CliApp.Run(blocked, stdout, stderr, services: services);
                Assert.Equal(ExitCodes.Usage, code);
                Assert.Contains("safe mode", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
            }

            // 5. workspace import-dir into targetFile (fresh CliServices since --safe-mode is sticky on a services instance)
            var freshServices = new CliServices
            {
                WorkingDirectory = dir,
                LiveStatePath = Path.Combine(dir, "live.json"),
                UserConfigPath = null,
                IsGuiRunning = () => false
            };
            stdout = new StringWriter();
            stderr = new StringWriter();
            code = CliApp.Run(["workspace", "import-dir", exportDir, "--workspace", targetFile, "--replace", "--json"], stdout, stderr, services: freshServices);
            Assert.Equal(ExitCodes.Ok, code);
            var imported = AppState.LoadFrom(targetFile);
            Assert.Single(imported.Collections);
            Assert.Single(imported.Environments);
            Assert.Equal("Health", imported.Collections[0].Children[0].Name);
        }
        finally
        {
            SafeDelete(dir);
        }
    }

    [Fact]
    public async Task Live_commands_and_LocalUiServer_work_seamlessly_against_folder_workspace()
    {
        string dir = NewTempDir();
        try
        {
            await using var mock = MockServer.Start(0, MockTlsMode.Http);
            string baseUrl = mock.BaseUrl;

            string wsDir = Path.Combine(dir, "team-ws");
            var state = new AppState();
            var folder = new CollectionNode { Name = "Smoke", IsFolder = true, DefaultBaseUrl = baseUrl };
            var req = new RequestModel { Method = "GET", BaseUrl = baseUrl, Path = "/status/200" };
            req.Assertions.Add(new AssertionRule { Enabled = true, Target = AssertTarget.Status, Op = AssertOp.Equals, Value = "200" });
            folder.Children.Add(new CollectionNode { Name = "Ping", IsFolder = false, Request = req });
            state.Collections.Add(folder);

            var env = new ApiEnvironment { Name = "Local" };
            env.Variables.Add(new Variable { Key = "BASE", Value = baseUrl, Secret = false });
            state.Environments.Add(env);
            FolderWorkspace.Save(state, wsDir, SecretProtection.Default, stripSecrets: true);

            var services = new CliServices
            {
                WorkingDirectory = dir,
                LiveStatePath = Path.Combine(dir, "unused.json"),
                UserConfigPath = null,
                IsGuiRunning = () => false
            };

            // 1. send --workspace <dir> --env Local
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int code = CliApp.Run(["send", "{{BASE}}/status/200", "--workspace", wsDir, "--env", "Local", "--no-auto-token"], stdout, stderr, services: services);
            Assert.Equal(ExitCodes.Ok, code);

            // 2. run --all --workspace <dir> --no-record
            stdout = new StringWriter();
            stderr = new StringWriter();
            code = CliApp.Run(["run", "--all", "--workspace", wsDir, "--no-record", "--no-auto-token", "--json"], stdout, stderr, services: services);
            Assert.Equal(ExitCodes.Ok, code);
            Assert.Contains("Ping", stdout.ToString());

            // 3. batch --workspace <dir>
            stdout = new StringWriter();
            stderr = new StringWriter();
            using (var input = new StringReader($"{baseUrl}/status/200\n"))
            {
                code = CliApp.Run(["batch", "-", "--workspace", wsDir, "--json"], input, stdout, stderr, services: services);
                Assert.Equal(ExitCodes.Ok, code);
            }

            // 4. fuzz --workspace <dir> --save-collection Discovered
            stdout = new StringWriter();
            stderr = new StringWriter();
            using (var wl = new StringReader("/status/200\n"))
            {
                code = CliApp.Run(["fuzz", baseUrl, "-w", "-", "--workspace", wsDir, "--save-collection", "Discovered", "--quiet"], wl, stdout, stderr, services: services);
                Assert.Equal(ExitCodes.Ok, code);
            }
            var afterFuzz = FolderWorkspace.Load(wsDir, SecretProtection.Default);
            Assert.Contains(afterFuzz.Collections, c => c.Name == "Discovered");

            // 5. WorkspaceWal places .certapi.history.wal/.idx INSIDE the folder workspace
            var wal = WorkspaceWal.ForWorkspace(wsDir);
            Assert.Equal(Path.Combine(Path.GetFullPath(wsDir), ".certapi.history.wal"), wal.WalPath);
            Assert.Equal(Path.Combine(Path.GetFullPath(wsDir), ".certapi.history.idx"), wal.IndexPath);
            wal.Append(new HistoryEntry { Method = "GET", BaseUrl = baseUrl, Url = "/status/200", StatusCode = 200 });
            Assert.True(File.Exists(wal.WalPath));

            // 6. LocalUiServer serves /api/workspace cleanly on a folder workspace
            await using var ui = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsDir,
                BaseDirectory = dir
            });
            using var http = new HttpClient();
            using var bootReq = new HttpRequestMessage(HttpMethod.Post, $"{ui.BaseUrl}/api/auth/session")
            {
                Content = new StringContent($"{{\"token\":\"{ui.BootstrapToken}\"}}", Encoding.UTF8, "application/json")
            };
            bootReq.Headers.Add("Origin", ui.BaseUrl);
            bootReq.Headers.Add("Sec-Fetch-Site", "same-origin");
            using var bootResp = await http.SendAsync(bootReq);
            Assert.Equal(System.Net.HttpStatusCode.OK, bootResp.StatusCode);
            string setCookie = bootResp.Headers.GetValues("Set-Cookie").First();
            string cookiePair = setCookie.Split(';')[0];
            using var bootDoc = JsonDocument.Parse(await bootResp.Content.ReadAsStringAsync());
            string csrf = bootDoc.RootElement.GetProperty("csrfToken").GetString()!;

            using var wsReq = new HttpRequestMessage(HttpMethod.Get, $"{ui.BaseUrl}/api/workspace");
            wsReq.Headers.Add("Cookie", cookiePair);
            wsReq.Headers.Add("X-Certapi-Token", csrf);
            using var wsResp = await http.SendAsync(wsReq);
            Assert.Equal(System.Net.HttpStatusCode.OK, wsResp.StatusCode);
            using var wsDoc = JsonDocument.Parse(await wsResp.Content.ReadAsStringAsync());
            Assert.True(wsDoc.RootElement.GetProperty("collectionCount").GetInt32() >= 2);
            Assert.Single(wsDoc.RootElement.GetProperty("history").EnumerateArray());
        }
        finally
        {
            SafeDelete(dir);
        }
    }

    [Fact]
    public void FolderWorkspace_hardening_node_names_templates_headers_env_ids_body_newline_and_clean_abort()
    {
        string dir = NewTempDir();
        try
        {
            var prot = new TestProtector(available: true);
            var unavail = new TestProtector(available: false);

            // 1. Auto-named node with URL password must NEVER leak into filename, # @name, or manifest — even under --strip-secrets.
            string strippedDir = Path.Combine(dir, "stripped");
            var req = new RequestModel
            {
                Method = "GET",
                BaseUrl = "https://api.corp.test",
                Path = "/v1/orders",
                Body = "line1\nline2\n"
            };
            // Composite variable templates MUST survive --strip-secrets and NOT fail closed when DPAPI unavailable!
            req.Headers.Add(new HeaderRow { Enabled = true, Name = "", Value = "" }); // blank GUI placeholder
            req.Headers.Add(new HeaderRow { Enabled = true, Name = "#X-Comment-Like", Value = "v1" });
            req.Headers.Add(new HeaderRow { Enabled = true, Name = "Authorization", Value = "Bearer {{jwt}}" });
            req.Headers.Add(new HeaderRow { Enabled = true, Name = "Cookie", Value = "sid={{sid}}" });
            req.QueryParams.Add(new ParamRow { Enabled = true, Key = "clientPassword", Value = "QUERY_CLIENT_PW" });

            var folder = new CollectionNode { IsFolder = true, Name = "https://u:FOLDER_PW@corp.test/f" };
            folder.Children.Add(new CollectionNode
            {
                IsFolder = false,
                Name = "GET https://svc:NAME_HUNTER2@api.corp.test/v1/orders?api_key=NAME_QUERY_SEC",
                Request = req
            });
            var envA = new ApiEnvironment { Id = "env-id-1", Name = "SharedName" };
            envA.Variables.Add(new Variable { Key = "KEY", Value = "SECRET_A", Secret = true });
            envA.Variables.Add(new Variable { Key = "LITERAL_PLACEHOLDER", Value = "{{secret}}", Secret = false });
            var envB = new ApiEnvironment { Id = "env-id-2", Name = "SharedName" };
            envB.Variables.Add(new Variable { Key = "KEY", Value = "SECRET_B", Secret = true });

            var state = new AppState { Collections = { folder }, Environments = { envA, envB } };

            // 2. Fail-closed on brand-new directory leaves ZERO directories on disk!
            string abortedDir = Path.Combine(dir, "aborted-fresh");
            Assert.Throws<InvalidOperationException>(() => FolderWorkspace.Save(state, abortedDir, unavail, stripSecrets: false));
            Assert.False(Directory.Exists(abortedDir));
            Assert.False(WorkspaceStore.Exists(abortedDir));

            // 3. --strip-secrets export: zero leaks in filenames or tracked content, templates preserved!
            FolderWorkspace.Save(state, strippedDir, unavail, stripSecrets: true);
            foreach (string f in Directory.EnumerateFiles(strippedDir, "*", SearchOption.AllDirectories))
            {
                Assert.DoesNotContain("NAME_HUNTER2", f, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("FOLDER_PW", f, StringComparison.OrdinalIgnoreCase);
                string txt = File.ReadAllText(f, Encoding.UTF8);
                Assert.DoesNotContain("NAME_HUNTER2", txt, StringComparison.Ordinal);
                Assert.DoesNotContain("NAME_QUERY_SEC", txt, StringComparison.Ordinal);
                Assert.DoesNotContain("FOLDER_PW", txt, StringComparison.Ordinal);
                Assert.DoesNotContain("QUERY_CLIENT_PW", txt, StringComparison.Ordinal);
            }
            var strippedLoaded = FolderWorkspace.Load(strippedDir, unavail);
            var sReq = strippedLoaded.Collections[0].Children[0].Request!;
            Assert.Equal("Bearer {{jwt}}", sReq.Headers.Single(h => h.Name == "Authorization").Value);
            Assert.Equal("sid={{sid}}", sReq.Headers.Single(h => h.Name == "Cookie").Value);
            Assert.Equal("v1", sReq.Headers.Single(h => h.Name == "#X-Comment-Like").Value);
            Assert.Equal("line1\nline2\n", sReq.Body);

            // 4. Full round-trip with protector: duplicate env names keep separate secrets & literal "{{secret}}" stays non-secret!
            string fullDir = Path.Combine(dir, "full");
            FolderWorkspace.Save(state, fullDir, prot, stripSecrets: false);
            var fullLoaded = FolderWorkspace.Load(fullDir, prot);
            Assert.Equal("SECRET_A", fullLoaded.Environments.Single(e => e.Id == "env-id-1").Variables.Single(v => v.Key == "KEY").Value);
            Assert.Equal("SECRET_B", fullLoaded.Environments.Single(e => e.Id == "env-id-2").Variables.Single(v => v.Key == "KEY").Value);
            var litVar = fullLoaded.Environments.Single(e => e.Id == "env-id-1").Variables.Single(v => v.Key == "LITERAL_PLACEHOLDER");
            Assert.False(litVar.Secret);
            Assert.Equal("{{secret}}", litVar.Value);
            Assert.Equal("QUERY_CLIENT_PW", fullLoaded.Collections[0].Children[0].Request!.QueryParams.Single(p => p.Key == "clientPassword").Value);

            // 5. Template-only workspace saves cleanly even with unavailable protector (no false fail-closed!).
            string templateDir = Path.Combine(dir, "template-only");
            var tmplReq = new RequestModel { Method = "GET", BaseUrl = "https://api.test", Path = "/ok" };
            tmplReq.Headers.Add(new HeaderRow { Enabled = true, Name = "Authorization", Value = "Bearer {{jwt}}" });
            var tmplState = new AppState
            {
                Collections = { new CollectionNode { Name = "Ping", Request = tmplReq } }
            };
            FolderWorkspace.Save(tmplState, templateDir, unavail, stripSecrets: false);
            Assert.True(WorkspaceStore.Exists(templateDir));

            // 6. Init --force preserves existing .http files while rewriting certapi-workspace.json.
            FolderWorkspace.Init(templateDir, force: true);
            Assert.Single(Directory.EnumerateFiles(Path.Combine(templateDir, "collections"), "*.http", SearchOption.AllDirectories));

            // 7. Corrupt manifest exits 3 (CliDataException), and explicit --workspace on init/status exits 2.
            string corruptDir = Path.Combine(dir, "corrupt");
            Directory.CreateDirectory(corruptDir);
            File.WriteAllText(Path.Combine(corruptDir, "certapi-workspace.json"), "{ not valid json");
            var services = new CliServices { WorkingDirectory = dir, LiveStatePath = Path.Combine(dir, "live.json"), UserConfigPath = null, IsGuiRunning = () => false };
            Assert.Equal(ExitCodes.Data, CliApp.Run(["workspace", "status", corruptDir], new StringWriter(), new StringWriter(), services: services));
            Assert.Equal(ExitCodes.Usage, CliApp.Run(["workspace", "status", templateDir, "--workspace", "x.json"], new StringWriter(), new StringWriter(), services: services));
            Assert.Equal(ExitCodes.Usage, CliApp.Run(["workspace", "init", Path.Combine(dir, "bad"), "--workspace", "x.json"], new StringWriter(), new StringWriter(), services: services));
        }
        finally
        {
            SafeDelete(dir);
        }
    }

    private static bool TryCreateDirectoryLink(string linkPath, string targetDir)
    {
        if (OperatingSystem.IsWindows())
        {
            // Junctions work on Windows without Administrator privileges and set FileAttributes.ReparsePoint.
            using var proc = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkPath}\" \"{targetDir}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            proc?.WaitForExit(5000);
            return proc?.ExitCode == 0 && Directory.Exists(linkPath);
        }
        else
        {
            Directory.CreateSymbolicLink(linkPath, targetDir);
            return Directory.Exists(linkPath);
        }
    }
}
