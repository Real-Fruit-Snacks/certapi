using System.IO;
using System.Text.Json.Nodes;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A folder workspace written while fewer names counted as a credential's has their values in
/// its tracked files. It still loads whole, and the next save moves them to .env.local.</summary>
public sealed class FolderWorkspaceNewSecretNamesTests : IDisposable
{
    private static readonly FakeUser Me = new(1);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "certapi-names-" + Guid.NewGuid().ToString("N"));

    public FolderWorkspaceNewSecretNamesTests() => FolderWorkspace.Init(_root);
    public void Dispose() => Directory.Delete(_root, recursive: true);

    private const string JsonBody = "{\"user\":\"bob\",\"accessKey\":\"V-access\",\"password\":\"V-pw\"}";

    // As 3.3.2 wrote it.
    private const string RequestFile = """
        # @name r1
        # @certapi.id id-1
        # @certapi.order 0
        # @certapi.baseUrl https://api.example
        # @certapi.disabledParam {"enabled":false,"key":"jwt","value":"V-jwt"}
        # @certapi.disabledParam {"enabled":false,"key":"sig","value":"{{secret}}"}
        # @certapi.disabledHeader {"enabled":false,"name":"X-Key","value":"V-key"}
        # @certapi.disabledHeader {"enabled":false,"name":"X-Session","value":"{{secret}}"}
        POST https://api.example/p1?access_key=V-qaccess&api_key={{secret}}&passwd=V-passwd&token={{secret}}
        Accept: a/b
        Ocp-Apim-Subscription-Key: V-ocp
        Authorization: {{secret}}
        X-Functions-Key: V-fn
        X-Api-Key: {{secret}}
        Idempotency-Key: readable

        {
          "user": "bob",
          "accessKey": "V-access",
          "password": "REDACTED"
        }

        """;

    private const string MultipartFile = """
        # @name r2
        # @certapi.id id-2
        # @certapi.order 1
        # @certapi.baseUrl https://api.example
        # @certapi.multipart true
        # @certapi.formPart {"enabled":true,"name":"access_key","isFile":false,"value":"V-form"}
        # @certapi.formPart {"enabled":true,"name":"password","isFile":false,"value":"{{secret}}"}
        # @certapi.formPart {"enabled":true,"name":"secret","isFile":false,"value":"{{secret}}"}
        # @certapi.rawPath /deep?access_key=V-deep&api_key=REDACTED&z=1
        POST https://api.example/deep?access_key=V-deep&api_key=REDACTED&z=1

        """;

    private static readonly Dictionary<string, string> ByPlace = new()
    {
        ["req/id-1/body"] = JsonBody,
        ["req/id-1/header/disabled/1"] = "V-session",
        ["req/id-1/header/enabled/2"] = "V-auth",
        ["req/id-1/header/enabled/4"] = "V-api",
        ["req/id-1/param/disabled/1"] = "V-sig",
        ["req/id-1/param/enabled/1"] = "V-qapi",
        ["req/id-1/param/enabled/3"] = "V-token",
        ["req/id-2/formPart/1"] = "V-formpw",
        ["req/id-2/formPart/2"] = "V-formsecret",
        ["req/id-2/path"] = "/deep?access_key=V-deep&api_key=V-deepapi&z=1",
    };

    // As an earlier build of this release wrote it.
    private static readonly Dictionary<string, string> ByName = new()
    {
        ["req/id-1/body"] = JsonBody,
        ["req/id-1/named/header/disabled/0/x-session"] = "V-session",
        ["req/id-1/named/header/enabled/0/authorization"] = "V-auth",
        ["req/id-1/named/header/enabled/0/x-api-key"] = "V-api",
        ["req/id-1/named/param/disabled/0/sig"] = "V-sig",
        ["req/id-1/named/param/enabled/0/api_key"] = "V-qapi",
        ["req/id-1/named/param/enabled/0/token"] = "V-token",
        ["req/id-2/named/formPart/0/password"] = "V-formpw",
        ["req/id-2/named/formPart/0/secret"] = "V-formsecret",
        ["req/id-2/path"] = "/deep?access_key=V-deep&api_key=V-deepapi&z=1",
    };

    private void Write(Dictionary<string, string> stored, string request = RequestFile)
    {
        string collections = Path.Combine(_root, "collections");
        File.WriteAllText(Path.Combine(collections, "r1.http"), request.ReplaceLineEndings("\n"));
        File.WriteAllText(Path.Combine(collections, "r2.http"), MultipartFile.ReplaceLineEndings("\n"));
        File.WriteAllText(Path.Combine(_root, ".env.local"), new JsonObject
        {
            ["schemaVersion"] = 1,
            ["secrets"] = new JsonObject(stored.Select(s => KeyValuePair.Create(s.Key, (JsonNode?)Me.Protect(s.Value))))
        }.ToJsonString());
    }

    private RequestModel[] Load()
    {
        var state = FolderWorkspace.Load(_root, Me);
        Assert.Empty(state.SecretWarnings);
        return state.Collections.Select(c => c.Request!).ToArray();
    }

    private static string Rows(RequestModel r) => string.Join(" ",
        r.Headers.Select(h => $"{h.Name}={h.Value}").Concat(r.QueryParams.Select(p => $"{p.Key}={p.Value}")).Concat(r.FormParts.Select(p => $"{p.Name}={p.Value}")).Order(StringComparer.Ordinal));

    private void AssertWhole(string auth = "V-auth")
    {
        var r = Load();
        Assert.Equal($"Accept=a/b Authorization={auth} Idempotency-Key=readable Ocp-Apim-Subscription-Key=V-ocp X-Api-Key=V-api X-Functions-Key=V-fn X-Key=V-key X-Session=V-session " +
            "access_key=V-qaccess api_key=V-qapi jwt=V-jwt passwd=V-passwd sig=V-sig token=V-token", Rows(r[0]));
        Assert.Equal(JsonBody, r[0].Body);
        Assert.Equal("access_key=V-form password=V-formpw secret=V-formsecret", Rows(r[1]));
        Assert.Equal("/deep?access_key=V-deep&api_key=V-deepapi&z=1", r[1].Path);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Every_value_loads_and_moves_out_of_the_tracked_files(bool byPlace)
    {
        Write(byPlace ? ByPlace : ByName);
        AssertWhole();

        var state = FolderWorkspace.Load(_root, Me);
        state.SavedBaseUrls.Add("https://other.example/");
        FolderWorkspace.Save(state, _root, Me);
        AssertWhole();
        string tracked = string.Concat(Directory.GetFiles(_root, "*", SearchOption.AllDirectories).Where(f => !f.EndsWith(".env.local", StringComparison.Ordinal)).Select(File.ReadAllText));
        Assert.DoesNotContain("V-", tracked);
        Assert.Contains("Idempotency-Key: readable", tracked);
    }

    [Fact]
    public void A_value_typed_over_a_placeholder_does_not_shift_the_others()
    {
        Write(ByPlace, RequestFile.Replace("Authorization: {{secret}}", "Authorization: TYPED"));
        AssertWhole("TYPED");
        Write(ByPlace, RequestFile.Replace("Accept: a/b", "Accept: a/b\n# a comment").Replace("Idempotency-Key: readable", "Idempotency-Key: readable\nX-License-Key: V-new"));
        Assert.Contains("Authorization=V-auth Idempotency-Key=readable Ocp-Apim-Subscription-Key=V-ocp X-Api-Key=V-api X-Functions-Key=V-fn X-Key=V-key X-License-Key=V-new", Rows(Load()[0]));
    }
}
