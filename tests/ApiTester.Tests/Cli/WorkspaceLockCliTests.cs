using System.IO;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests.Cli;

/// <summary>
/// A command that loads the workspace, works for a while and then saves must not undo what another
/// certapi process saved in between. Each test holds the workspace lock as that other process: the
/// command loads the file (reading does not wait for the lock), does its work, and its save waits;
/// meanwhile the other process saves a change. Saving the copy the command loaded would lose it.
/// </summary>
public class WorkspaceLockCliTests
{
    private const string SavedMeanwhile = "Saved meanwhile";

    private static async Task<int> WhileAnotherProcessSaves(string ws, Func<int> command)
    {
        using var held = new ManualResetEventSlim();
        var other = Task.Run(() => AppState.RunWithStateLock(ws, () =>
        {
            held.Set();
            Thread.Sleep(1500);   // the command loads and works meanwhile; its save waits on this lock
            var s = AppState.LoadFrom(ws);
            s.Environments.Add(new ApiEnvironment { Name = SavedMeanwhile });
            s.SaveTo(ws);
        }));
        held.Wait();
        var run = Task.Run(command);
        await other;
        return await run;
    }

    private static string NewWorkspace(Action<AppState>? setup = null)
    {
        string ws = Path.Combine(Path.GetTempPath(), "certapi-lock-" + Guid.NewGuid().ToString("N") + ".json");
        var state = new AppState();
        setup?.Invoke(state);
        state.SaveTo(ws);
        return ws;
    }

    private static void Delete(string ws)
    {
        foreach (var f in Directory.GetFiles(Path.GetDirectoryName(ws)!, Path.GetFileName(ws) + "*"))
            try { File.Delete(f); } catch { }
    }

    /// <summary>Another program can have the file open: for writing while sharing it, which stops a read
    /// but not a replace, or for itself alone. Going on without the workspace is right for sending;
    /// saving over a workspace that was never read empties it.</summary>
    [Theory]
    [InlineData(1500, FileShare.ReadWrite | FileShare.Delete)]
    [InlineData(6000, FileShare.ReadWrite | FileShare.Delete)]
    [InlineData(1500, FileShare.None)]
    public async Task A_send_that_cannot_read_the_workspace_never_replaces_it(int heldFor, FileShare sharing)
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        string live = NewWorkspace(s => s.Environments.Add(new ApiEnvironment { Name = "keep me" }));
        try
        {
            var held = new FileStream(live, FileMode.Open, FileAccess.ReadWrite, sharing);
            var release = Task.Run(async () => { await Task.Delay(heldFor); held.Dispose(); });
            var err = new StringWriter();
            await Task.Run(() => CliApp.Run(new[] { "send", srv.BaseUrl + "echo", "--capture", "verb=method", "--no-config" },
                new StringWriter(), err, new MemoryStream(), new CliServices { LiveStatePath = live, UserConfigPath = null }));
            await release;

            Assert.Contains(AppState.LoadFrom(live).Environments, e => e.Name == "keep me");
        }
        finally { Delete(live); }
    }

    [Fact]
    public async Task Run_keeps_a_save_made_during_the_run_and_applies_its_results_captures_and_tokens()
    {
        var scenario = MockScenario.Parse(System.Text.Json.JsonSerializer.Serialize(new
        {
            routes = new object[] { new { match = new { path = "/login" }, respond = new { status = 200, body = "{\"t\":\"captured-value\",\"access_token\":\"run-token\"}" } } }
        }));
        await using var srv = MockServer.Start(0, MockTlsMode.Http, scenario: scenario);
        string nodeId = "";
        string ws = NewWorkspace(s =>
        {
            var request = new RequestModel { Method = "GET", Path = $"{srv.BaseUrl}login" };
            request.Captures.Add(new CaptureRule { Enabled = true, Variable = "tok", Source = CaptureSource.Body, Path = "t" });
            var node = new CollectionNode { Name = "login", Request = request };
            nodeId = node.Id;
            s.Collections.Add(node);
        });
        try
        {
            int code = await WhileAnotherProcessSaves(ws, () =>
                CliApp.Run(new[] { "run", "--all", "--workspace", ws, "--record" }, new StringWriter(), new StringWriter()));

            Assert.Equal(0, code);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == SavedMeanwhile);
            Assert.Contains(after.Environments.SelectMany(e => e.Variables), v => v.Key == "tok" && v.Value == "captured-value");
            Assert.Contains(after.SessionTokens, t => t.Token == "run-token");
            var node = Assert.Single(after.Collections);
            Assert.Equal(nodeId, node.Id);
            Assert.Equal(200, node.LastStatusCode);
            Assert.NotNull(node.KnownGood);
        }
        finally { Delete(ws); }
    }

    [Fact]
    public async Task Fuzz_save_collection_keeps_a_save_made_during_the_scan()
    {
        await using var srv = MockServer.Start(0, MockTlsMode.Http);
        string ws = NewWorkspace();
        string wordlist = Path.Combine(Path.GetTempPath(), "certapi-lock-wl-" + Guid.NewGuid().ToString("N") + ".txt");
        File.WriteAllText(wordlist, "/\n/health\n");
        try
        {
            int code = await WhileAnotherProcessSaves(ws, () =>
                CliApp.Run(new[] { "fuzz", srv.BaseUrl, "-w", wordlist, "--workspace", ws, "--save-collection", "Discovered" },
                    new StringWriter(), new StringWriter()));

            Assert.Equal(0, code);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == SavedMeanwhile);
            Assert.Contains(after.Collections, c => c.Name == "Discovered");
        }
        finally { Delete(ws); File.Delete(wordlist); }
    }

    [Fact]
    public async Task Token_save_keeps_a_save_made_during_the_token_request()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("CA");
        using var serverCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var clientCert = SelfSignedCertificateFactory.CreateSignedCertificate("CliClient", ca, false, true);
        await using var srv = await LoopbackMtlsServer.StartOAuthTokenAsync(serverCert, clientCert.Thumbprint!, "app", "s3cret");
        var services = new CliServices
        {
            LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
            ListCertificates = _ => new[]
            {
                new CertificateInfo
                {
                    Subject = "CN=CliClient", Issuer = "CN=CA", Thumbprint = clientCert.Thumbprint!,
                    NotBefore = DateTime.Now.AddDays(-1), NotAfter = DateTime.Now.AddDays(30),
                    HasClientAuthEku = true, Certificate = clientCert
                }
            }
        };
        string ws = NewWorkspace();
        try
        {
            int code = await WhileAnotherProcessSaves(ws, () => CliApp.Run(
                new[] { "token", "--token-url", srv.BaseUrl, "--cert", "CliClient", "--insecure",
                        "--client-id", "app", "--client-secret", "s3cret",
                        "--save", "--for", "https://api.example.com", "--workspace", ws },
                new StringReader(""), new StringWriter(), new StringWriter(), new MemoryStream(), services));

            Assert.Equal(0, code);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == SavedMeanwhile);
            Assert.Contains(after.SessionTokens, t => t.Token == "at-client_credentials" && t.Origin == "https://api.example.com:443");
        }
        finally { Delete(ws); }
    }

    [Fact]
    public async Task Trust_add_keeps_a_save_made_meanwhile()
    {
        string ws = NewWorkspace();
        string thumbprint = new string('A', 40);
        try
        {
            int code = await WhileAnotherProcessSaves(ws, () =>
                CliApp.Run(new[] { "trust", "add", "api.corp", "--thumbprint", thumbprint, "--workspace", ws },
                    new StringWriter(), new StringWriter()));

            Assert.Equal(0, code);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == SavedMeanwhile);
            Assert.Contains(after.TrustedServerCerts, t => t.Thumbprint == thumbprint);
        }
        finally { Delete(ws); }
    }

    [Fact]
    public async Task Trust_remove_keeps_a_save_made_meanwhile()
    {
        string thumbprint = new string('B', 40);
        string ws = NewWorkspace(s => TrustService.Trust(s, "api.corp", thumbprint, "CN=api.corp", PinKind.Leaf));
        try
        {
            int code = await WhileAnotherProcessSaves(ws, () =>
                CliApp.Run(new[] { "trust", "remove", "api.corp", "--workspace", ws }, new StringWriter(), new StringWriter()));

            Assert.Equal(0, code);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == SavedMeanwhile);
            Assert.Empty(after.TrustedServerCerts);
        }
        finally { Delete(ws); }
    }

    [Fact]
    public async Task Import_keeps_a_save_made_meanwhile()
    {
        string ws = NewWorkspace();
        try
        {
            int code = await WhileAnotherProcessSaves(ws, () =>
                CliApp.Run(new[] { "import", "curl", "curl https://api.example.com/items", "--workspace", ws },
                    new StringWriter(), new StringWriter()));

            Assert.Equal(0, code);
            var after = AppState.LoadFrom(ws);
            Assert.Contains(after.Environments, e => e.Name == SavedMeanwhile);
            Assert.Single(after.Collections);
        }
        finally { Delete(ws); }
    }
}
