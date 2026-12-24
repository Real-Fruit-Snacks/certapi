using System.IO;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests.Cli;

/// <summary>Commands read only the parts of a workspace they use: what they leave out must neither be
/// missed nor be lost.</summary>
public class WorkspacePartsCliTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-parts-").FullName;
    private string Live => Path.Combine(_dir, "state.json");

    public void Dispose() { try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } }

    private (int Code, string Out, string Err) Run(params string[] args)
    {
        var (so, se) = (new StringWriter(), new StringWriter());
        int code = CliApp.Run(args.Append("--no-config").ToArray(), new StringReader(""), so, se, new MemoryStream(),
            new CliServices { LiveStatePath = Live, UserConfigPath = null });
        return (code, so.ToString(), se.ToString());
    }

    private void SaveWithRecordedResponse(string url)
    {
        var state = new AppState();
        state.Collections.Add(new CollectionNode
        {
            Name = "health", Request = new RequestModel { Method = "GET", Path = url },
            KnownGood = new ResponseSnapshot(200, new[] { new KeyValuePair<string, string>("Set-Cookie", "sid=topsecret") }, Encoding.UTF8.GetBytes("{\"ok\":true}"), "application/json")
        });
        state.Environments.Add(new ApiEnvironment { Name = "dev" });
        state.SaveTo(Live);
    }

    private JsonNode StoredResponse() => JsonNode.Parse(File.ReadAllText(Live))!["Collections"]![0]!["KnownGood"]!;

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_recorded_response_is_decrypted_only_when_asked_for_and_saved_back_as_it_was()
    {
        SaveWithRecordedResponse("https://example.invalid/");
        string stored = StoredResponse().ToJsonString();
        Assert.DoesNotContain("topsecret", stored);

        var state = CliWorkspace.Load(null, Live);
        var node = state.Collections[0];
        Assert.StartsWith(SecretProtection.Prefix, Encoding.UTF8.GetString(node.KnownGood!.Body));
        var read = state.KnownGoodOf(node)!;
        Assert.Equal("{\"ok\":true}", Encoding.UTF8.GetString(read.Body));
        Assert.Equal("sid=topsecret", read.Headers.Single().Value);

        Assert.Equal(0, Run("trust", "add", "a.example", "--thumbprint", new string('A', 40)).Code);   // loads and saves
        Assert.Single(AppState.LoadFrom(Live).TrustedServerCerts);
        Assert.Equal(stored, StoredResponse().ToJsonString());
    }

    [Fact]
    public void A_recorded_response_of_another_user_is_kept_and_named_when_it_is_needed()
    {
        SaveWithRecordedResponse("https://example.invalid/");
        // Ciphertext this user's key does not open, as in a file from another machine.
        var file = JsonNode.Parse(File.ReadAllText(Live))!;
        string foreign = Convert.ToBase64String(Encoding.UTF8.GetBytes(SecretProtection.Prefix + Convert.ToBase64String(new byte[200])));
        file["Collections"]![0]!["KnownGood"]!["Body"] = foreign;
        File.WriteAllText(Live, file.ToJsonString());

        Assert.Equal(0, Run("trust", "add", "a.example", "--thumbprint", new string('A', 40)).Code);
        Assert.Equal(foreign, (string?)StoredResponse()["Body"]);

        var diff = Run("send", "https://example.invalid/", "--diff", "known-good");
        Assert.NotEqual(0, diff.Code);
        Assert.Contains("'health' was encrypted for another Windows user or machine", diff.Err);
    }

    /// <summary>A certificate pinned with trust add is all these commands need from the workspace, and
    /// without it the same site is refused.</summary>
    [Theory]
    [InlineData("crawl", "{0}/", "--max-pages", "1")]
    [InlineData("cors", "{0}/", "--origin", "https://app.example")]
    [InlineData("bench", "{0}/", "-n", "2", "-c", "1")]
    [InlineData("audit", "{0}/", "--fail-on", "high")]
    [InlineData("sse", "{0}/sse", "--max-events", "1")]
    [InlineData("ws", "{1}/ws", "--message", "hi", "--expect", "1")]
    public async Task A_pinned_certificate_is_trusted_by_the_commands_that_read_only_pins(params string[] command)
    {
        using var certificate = MockCertificates.Generate(MockTlsMode.Https, _dir, MockTlsDefect.SelfSigned).ServerCertificate!;
        await using var site = MockServer.Start(0, MockTlsMode.Https, certificate);
        string[] args = command.Select(a => string.Format(a, $"https://127.0.0.1:{site.Port}", $"wss://127.0.0.1:{site.Port}")).ToArray();

        var state = new AppState();
        state.SaveTo(Live);
        var without = Run(args);
        TrustService.Trust(state, "127.0.0.1", certificate);
        state.SaveTo(Live);
        var with = Run(args);

        Assert.True((with.Code, without.Code) == (0, 1), $"with the pin {with.Code}, without {without.Code}\n{with.Out}{with.Err}\n---\n{without.Out}{without.Err}");
    }

    [Fact]
    public async Task Ws_and_sse_still_attach_the_token_captured_for_a_site()
    {
        await using var site = MockServer.Start(0, MockTlsMode.Http);
        var state = new AppState();
        state.SessionTokens.Add(new SessionToken { Origin = $"http://127.0.0.1:{site.Port}", Token = "tok-123", CapturedUtc = DateTime.UtcNow });
        state.SaveTo(Live);
        Assert.Contains("using captured token for 127.0.0.1", Run("sse", $"http://127.0.0.1:{site.Port}/sse", "--max-events", "1").Err);
    }
}
