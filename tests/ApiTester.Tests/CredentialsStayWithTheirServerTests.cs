using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>Credentials given for one server, proxy or certificate authority are not used for another, and
/// a file that came from someone else cannot read this machine's.</summary>
public class CredentialsStayWithTheirServerTests
{
    // ---------------------------------------------------------------- proxies

    /// <summary>A proxy that wants to know who asks, and what it was told.</summary>
    private static RawHttpServer AskingProxy() => new(r => r.Header("Proxy-Authorization") is null
        ? RawHttpServer.Response(407, "Proxy Authentication Required", "", "Proxy-Authenticate: Basic realm=\"p\"")
        : RawHttpServer.Response(200, "OK", "through"));

    private static string[] Told(RawHttpServer proxy) => proxy.Requests
        .Select(r => r.Header("Proxy-Authorization")).OfType<string>()
        .Select(v => System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(v["Basic ".Length..]))).Distinct().ToArray();

    [Theory]
    [InlineData("""{"proxy":"http://127.0.0.1:1","proxyUser":"PROFILE:CREDS"}""", "", null)]          // another proxy
    [InlineData("""{"proxy":"http://127.0.0.1:1","proxyUser":"PROFILE:CREDS"}""", "pu:pp@", "pu:pp")]
    [InlineData("""{"proxyUser":"PROFILE:CREDS"}""", "pu:pp@", "pu:pp")]                              // typed ones win
    [InlineData("""{"proxyUser":"PROFILE:CREDS"}""", "", "PROFILE:CREDS")]                            // for whichever proxy is given
    [InlineData("""{"proxy":"http://127.0.0.1:PORT/","proxyUser":"PROFILE:CREDS"}""", "", "PROFILE:CREDS")]   // the same one
    public async Task A_typed_proxy_gets_the_profiles_credentials_only_when_they_are_for_it(string profile, string typedUser, string? expected)
    {
        await using var proxy = AskingProxy();
        using var dir = new CliFolder();
        string config = dir.Write("cfg.json", """{"profiles":{"p":PROFILE}}""".Replace("PROFILE", profile.Replace("PORT", proxy.Port.ToString())));
        foreach (string command in new[] { "send", "sse" })
            dir.Run("--config", config, "--profile", "p", command, "http://site.test/a", "--proxy", $"http://{typedUser}127.0.0.1:{proxy.Port}", "--no-auto-token");

        Assert.NotEmpty(proxy.Requests);
        Assert.Equal(expected is null ? [] : [expected], Told(proxy));
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 1)]
    public async Task A_typed_proxy_does_not_get_the_credentials_a_saved_request_has_for_its_own(bool same, int times)
    {
        await using var proxy = AskingProxy();
        using var dir = new CliFolder();
        dir.Save(("r", new RequestModel
        {
            Path = "http://site.test/a",
            Transport = new TransportSettings { Proxy = ProxyMode.Explicit, ProxyUrl = same ? proxy.BaseUrl : "http://127.0.0.1:1", ProxyUser = "SAVED", ProxyPassword = "CREDS" }
        }));
        dir.Run("run", "r", "--proxy", proxy.BaseUrl, "--workspace", dir.Workspace, "--no-auto-token");
        Assert.NotEmpty(proxy.Requests);
        Assert.Equal(times, Told(proxy).Length);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Proxy_shows_an_address_without_its_password(bool json)
    {
        var decision = new ProxyDecision("https://api.test/", "http://u:CANARY@a.test:1", null, "http://u:CANARY@b.test:2");
        var settings = new ProxySettings(false, "http://u:CANARY@c.test/p.pac", true, "u:CANARY@d.test:3", null);
        var output = new StringWriter();
        ProxyCommand.Write(settings, decision, json, output);
        Assert.DoesNotContain("CANARY", output.ToString());
        foreach (string host in new[] { "a.test", "b.test", "c.test", "d.test" }) Assert.Contains("u:REDACTED@" + host, output.ToString());
    }

    // ---------------------------------------------------------------- pins

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(true, false, false)]    // expired
    [InlineData(false, true, false)]    // for clients
    public void An_issuer_pin_accepts_only_a_server_certificate_that_is_valid_now(bool expired, bool forClients, bool trusted)
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Pin CA");
        using var key = RSA.Create(2048);
        var ask = new CertificateRequest("CN=api.corp", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        ask.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(forClients ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1")], false));
        var from = new DateTimeOffset(ca.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        using var leaf = ask.Create(ca, from, expired ? from.AddMinutes(1) : DateTimeOffset.UtcNow.AddDays(1), [1, 2, 3, 4]);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));   // as TLS builds it
        Assert.Equal(trusted, chain.Build(leaf));

        var state = new AppState();
        TrustService.Trust(state, "api.corp", ca.Thumbprint!, ca.Subject, PinKind.Issuer);
        Assert.Equal(trusted, TrustService.IsTrusted(state, "api.corp", leaf, chain));

        // The pin of this very certificate still vouches for it.
        TrustService.Trust(state, "api.corp", leaf.Thumbprint!, leaf.Subject, PinKind.Leaf);
        Assert.True(TrustService.IsTrusted(state, "api.corp", leaf, chain));
    }

    // ---------------------------------------------------------------- wordlists

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_line_of_a_wordlist_that_names_another_server_gets_no_credentials_and_no_variables(bool rawEngine)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var dir = new CliFolder();
        new AppState { Environments = [new ApiEnvironment { Name = "Dev", Variables = [new Variable { Key = "dbpass", Value = "CANARY", Secret = true }] }] }.SaveTo(dir.Workspace);
        string list = dir.Write("list.txt", $"/a/{{{{dbpass}}}}\n{other.BaseUrl}/b/{{{{dbpass}}}}\n{site.BaseUrl}/c\n");

        var r = dir.Run(["fuzz", site.BaseUrl, "-w", list, "--workspace", dir.Workspace, "--env", "Dev", "-H", "Authorization: Bearer CANARY", "-H", "X-Region: eu",
            "--no-auto-token", "--no-proxy", "--save-collection", "found", .. rawEngine ? new[] { "--raw-engine" } : []]);

        Assert.Equal(0, r.Code);
        var away = other.Requests.Single();
        Assert.DoesNotContain("CANARY", away.RequestLine);
        Assert.Null(away.Header("Authorization"));
        Assert.Equal("eu", away.Header("X-Region"));
        Assert.Equal(2, site.Requests.Count);
        Assert.All(site.Requests, q => Assert.Equal("Bearer CANARY", q.Header("Authorization")));
        Assert.Contains(site.Requests, q => q.RequestLine.Contains("/a/CANARY"));
        Assert.Contains("1 line of the wordlist names another server", r.Err);
        // Running the saved request would fill the variable in after all.
        Assert.DoesNotContain(WorkspaceStore.LoadFrom(dir.Workspace).Collections.Single().Children, c => c.Request!.Path.Contains("{{"));
        Assert.Contains("not saved in 'found'", r.Err);
    }

    // ---------------------------------------------------------------- files from others

    [Theory]
    [InlineData("< ../private/key.txt")]
    [InlineData("< ABSOLUTE")]
    [InlineData("< sub/../../private/key.txt")]
    [InlineData("< //127.0.0.1/c$/key.txt")]
    public void An_http_file_reads_only_what_lies_beside_it(string line)
    {
        using var dir = new CliFolder();
        Directory.CreateDirectory(dir.File("private"));
        Directory.CreateDirectory(dir.File("dl"));
        Directory.CreateDirectory(dir.File("dl/sub"));
        string key = dir.Write("private/key.txt", "CANARY");
        dir.Write("dl/sub/body.txt", "from beside");
        dir.Write("dl/a.http", $"""
            ### one
            POST http://127.0.0.1:1/h1
            Content-Type: text/plain

            {line.Replace("ABSOLUTE", key)}

            ### two
            POST http://127.0.0.1:1/h2
            Content-Type: text/plain

            < ./sub/body.txt
            """);

        var r = dir.Run("import", "http", dir.File("dl/a.http"), "--workspace", dir.Workspace);
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("CANARY", dir.Read("workspace.json"));
        Assert.Contains("is outside the folder of the .http file", r.Err);
        Assert.Contains(WorkspaceStore.LoadFrom(dir.Workspace).Collections.Single().Children, c => c.Request!.Body == "from beside");
    }

    [Fact]
    public async Task Diff_env_does_not_fill_in_an_environment_variable_that_a_path_of_the_agent_names()
    {
        const string Name = "CERTAPI_TEST_DIFF_ENV";
        Environment.SetEnvironmentVariable(Name, "CANARY");
        try
        {
            await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
            using var dir = new Folder();
            foreach (bool dryRun in new[] { true, false })
            {
                var tools = McpCommand.BuildFull(cert: null, allow: new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10,
                    includeLocalMachine: false, workspace: null, noAutoToken: true,
                    services: new CliServices { WorkingDirectory = dir.At(""), LiveStatePath = dir.At("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
                    stderr: TextWriter.Null, overrides: new TransportOverrides(), notifier: null, dlpPolicy: McpDlpPolicy.Create(new()),
                    budgetOptions: new McpBudgetOptions { DryRun = dryRun }).Tools;
                using var args = JsonDocument.Parse($$$"""{"leftUrl":"{{{site.BaseUrl}}}","rightUrl":"{{{site.BaseUrl}}}","paths":["/x/{{env:{{{Name}}}}}"]}""");
                string answer = tools.Single(t => t.Name == "diff_env").Handler(args.RootElement).Json;
                Assert.DoesNotContain("CANARY", answer);
            }
            Assert.NotEmpty(site.Requests);
            Assert.All(site.Requests, r => Assert.DoesNotContain("CANARY", r.RequestLine));
        }
        finally { Environment.SetEnvironmentVariable(Name, null); }
    }

    // ---------------------------------------------------------------- the user's own environment

    [Fact]
    public void An_import_adds_to_an_environment_of_the_same_name_and_keeps_what_is_the_users_own()
    {
        using var dir = new CliFolder();
        new AppState
        {
            ActiveEnvironmentId = "env1",
            Environments = [new ApiEnvironment { Id = "env1", Name = "Production", Variables =
            [
                new Variable { Key = "payKey", Value = "MY-OWN", Secret = true }, new Variable { Key = "apiToken", Value = "FILLED-IN", Secret = true },
                new Variable { Key = "baseUrl", Value = "http://old.test" }
            ] }]
        }.SaveTo(dir.Workspace);
        Directory.CreateDirectory(dir.File("api/environments"));
        dir.Write("api/bruno.json", """{"version":"1","name":"api","type":"collection"}""");
        dir.Write("api/get.bru", "meta {\n  name: get\n  type: http\n}\n\nget {\n  url: {{baseUrl}}/x\n}\n");
        dir.Write("api/environments/Production.bru", "vars {\n  baseUrl: http://new.test\n  region: eu\n}\nvars:secret [\n  apiToken\n]\n");

        for (int i = 0; i < 2; i++)
        {
            var r = dir.Run("import", "bruno", dir.File("api"), "--workspace", dir.Workspace);
            Assert.Equal(0, r.Code);
            Assert.Contains("Merged into your environment 'Production'" + (i == 0 ? "; replaced the value of baseUrl." : "."), r.Err);
        }
        var env = WorkspaceStore.LoadFrom(dir.Workspace).Environments.Single();
        Assert.Equal("env1", env.Id);
        Assert.Equal(["apiToken=FILLED-IN", "baseUrl=http://new.test", "payKey=MY-OWN", "region=eu"], env.Variables.Select(v => $"{v.Key}={v.Value}").Order(StringComparer.Ordinal));
        Assert.True(env.Variables.Single(v => v.Key == "apiToken").Secret);
    }
}
