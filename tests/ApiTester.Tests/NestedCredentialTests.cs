using System.Diagnostics;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A field named like a credential whose value is a list or an object: what is in it is the
/// credential, whatever the fields in there are called.</summary>
public class NestedCredentialTests
{
    /// <summary>JSON in which every CANARY has to go and every "kept" has to stay.</summary>
    public static TheoryData<string> Bodies => new()
    {
        """{"password":["CANARY","CANARY"],"user":"kept"}""",
        """{"api_key":["CANARY"],"n":"kept"}""",
        """{"client_secret":{"current":"CANARY","previous":"CANARY"}}""",
        """{"secret":{"value":"CANARY","id":"CANARY"},"value":"kept","id":"kept"}""",
        """{"password":[["CANARY"],[{"x":["CANARY"]}]],"after":["kept",{"x":"kept"}]}""",
        """{"credentials":{"username":"kept","access_token":"CANARY","deep":{"a":{"b":["CANARY"]}}}}""",
        """{"token":{"type":"kept","expires_in":"kept","expiresAt":"kept","scope":["kept","kept"],"value":"CANARY"}}""",
        """{"password":{"type":["kept"],"format":"kept","description":"kept","default":"CANARY","enum":["CANARY"]}}""",
        """{"password":{"name":{"first":"CANARY"}}}""",
        """{"session":{"id":"CANARY"},"sessions":[{"id":"kept"}]}""",
        """[{"pin":[{"v":"CANARY"}]},{"pins":["kept"],"max_tokens":["kept"],"sort_key":{"by":"kept"},"nextPageToken":{"v":"kept"}}]""",
        """{"password":{"":"CANARY"},"":"kept"}""",
        """{"pass\u0077ord":["CANARY"]}""",
    };

    private static readonly (string Name, Func<string, string> Redact)[] Redactors =
    [
        ("a note", s => MarkdownSecrets.RedactBody(s, "application/json")),
        ("a note, from a form", s => MarkdownSecrets.RedactBody(s, "application/x-www-form-urlencoded")),
        ("text that does not parse", s => MarkdownSecrets.RedactJsonText(s)),
        ("text with a variable in it", s => MarkdownSecrets.RedactBody("[" + s + ",{{v}}]", "application/json")),
        ("text of a folder workspace", s => MarkdownSecrets.ReplaceInBody(s, "application/json", (_, _) => "\"REDACTED\"")),
        ("a cassette", s => CassetteArchive.RedactTextPayload(s, "application/json")),
        ("a cassette, in lines", s => CassetteArchive.RedactTextPayload(s + "\n" + s, "application/x-ndjson")),
        ("a cassette, as events", s => CassetteArchive.RedactTextPayload("data: " + s + "\n\n", "text/event-stream")),
    ];

    private static int Count(string text, string word) => text.Split(word).Length - 1;

    [Theory]
    [MemberData(nameof(Bodies))]
    public void What_is_below_a_credential_is_hidden_and_the_rest_is_kept(string json)
    {
        foreach (var (name, redact) in Redactors)
        {
            string shown = redact(json);
            Assert.False(shown.Contains("CANARY", StringComparison.Ordinal), $"{name}: {shown}");
            int times = name.EndsWith("lines", StringComparison.Ordinal) ? 2 : 1;
            Assert.True(times * Count(json, "kept") == Count(shown, "kept"), $"{name}: {shown}");
        }
    }

    [Theory]
    [InlineData("""{"password":[],"secret":{},"token":[""],"pin":null}""")]
    [InlineData("""{"password":["{{pw}}"],"secret":{"value":"{{ s }}","on":true,"off":[false,null]}}""")]
    [InlineData("""{"tokens":["a"],"keys":[{"id":1}],"tokenCount":{"day":5},"author":{"id":7}}""")]
    public void Nothing_to_hide_is_left_as_it_is_written(string json)
    {
        foreach (var (name, redact) in Redactors)
            Assert.True(redact(json).Contains(json, StringComparison.Ordinal), name);
    }

    [Fact]
    public void Numbers_go_as_strings_do_and_keep_their_type_where_that_is_asked_for()
    {
        const string json = """{"pin":[1234,-5.5e3],"otp":{"v":98,"on":true},"n":[1234]}""";

        Assert.Equal("""{"pin":["REDACTED","REDACTED"],"otp":{"v":"REDACTED","on":true},"n":[1234]}""", MarkdownSecrets.RedactJsonText(json));
        Assert.Equal("""{"pin":["[REDACTED]","[REDACTED]"],"otp":{"v":"[REDACTED]","on":true},"n":[1234]}""", CassetteArchive.RedactTextPayload(json, "application/json"));
        Assert.Equal("""{"pin":[0,0],"otp":{"v":0,"on":true},"n":[1234]}""", CassetteArchive.RedactTextPayload(json, "application/json", preserveNumericType: true));
    }

    [Theory]
    [InlineData("""{"user":"kept","password":["CANARY""")]
    [InlineData("""{"user":"kept","password":"CANARY""")]
    [InlineData("""{"user":"kept","secret":{"value":"CANARY""")]
    [InlineData("{\"password\":\"CANARY\n,\"user\":\"kept\"}")]
    [InlineData("""{"password": /* old */ "CANARY", "user":"kept",}""")]
    [InlineData("""{"password":[CANARY_{{n}}, 12345],"user":"kept"}""", "12345")]
    public void Text_that_is_cut_off_or_broken_hides_it_too(string text, string secret = "CANARY\"")
    {
        foreach (string shown in new[] { MarkdownSecrets.RedactBody(text, "application/json"), CassetteArchive.RedactTextPayload(text, "application/json") })
        {
            Assert.DoesNotContain(secret.TrimEnd('"'), shown.Replace("CANARY_{{n}}", ""));
            Assert.Contains("kept", shown);
        }
    }

    /// <summary>What a folder workspace leaves out of its file, it has to bring back: both ends use one reader.</summary>
    [Theory]
    [MemberData(nameof(Bodies))]
    public void A_folder_workspace_brings_every_one_of_them_back(string json)
    {
        string folder = Path.Combine(Path.GetTempPath(), "ca-" + Guid.NewGuid().ToString("N"));
        try
        {
            var state = new AppState();
            state.Collections.Add(new CollectionNode { Name = "r", Request = new RequestModel { Method = "POST", BaseUrl = "https://a.test", Path = "/", ContentType = "application/json", Body = json } });
            FolderWorkspace.Save(state, folder, new PlainProtector());

            foreach (string file in Directory.EnumerateFiles(folder, "*.http", SearchOption.AllDirectories))
                Assert.DoesNotContain("CANARY", File.ReadAllText(file));
            string? back = Assert.Single(FolderWorkspace.Load(folder, new PlainProtector()).Collections).Request!.Body;
            Assert.Equal(json, back);

            // A change to another field, by hand or from Git, leaves the credentials to be filled in one by one.
            string request = Assert.Single(Directory.EnumerateFiles(folder, "*.http", SearchOption.AllDirectories));
            string text = File.ReadAllText(request);
            if (!text.Contains("kept", StringComparison.Ordinal)) return;
            File.WriteAllText(request, text.Replace("kept", "edited"));
            back = Assert.Single(FolderWorkspace.Load(folder, new PlainProtector()).Collections).Request!.Body;
            using var expected = JsonDocument.Parse(json.Replace("kept", "edited"));
            using var actual = JsonDocument.Parse(back!);
            Assert.True(JsonElement.DeepEquals(expected.RootElement, actual.RootElement), back);
        }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    [Fact]
    public void A_body_of_brackets_is_only_a_body()
    {
        string brackets = "{\"password\":" + new string('[', 300_000) + "\"CANARY\"";
        Assert.DoesNotContain("CANARY", MarkdownSecrets.RedactBody(brackets, "application/json"));
    }

    private sealed class PlainProtector : ISecretProtector
    {
        // A stored value of less than 32 bytes is not taken for an encrypted one.
        public bool IsAvailable => true;
        public string? Protect(string plaintext) => SecretProtection.Prefix + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(plaintext.PadRight(32)));
        public string? Unprotect(string stored) => System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(stored[SecretProtection.Prefix.Length..])).TrimEnd(' ');
    }

    /// <summary>A line of escaped quotes without a last one: where it ends is looked up once, not once for
    /// every quote.</summary>
    [Fact]
    public void Many_escaped_quotes_take_as_long_as_they_are()
    {
        static TimeSpan Taken(int count)
        {
            string text = "{\"password\":\"CANARY\",\n\"note\":" + string.Concat(Enumerable.Repeat("\"\\", count));
            var watch = Stopwatch.StartNew();
            Assert.DoesNotContain("CANARY", MarkdownSecrets.RedactJsonText(text));
            return watch.Elapsed;
        }
        Taken(100);
        Assert.True(Taken(200_000) < TimeSpan.FromSeconds(10));
    }

    /// <summary>Text that does not parse, with a lot of numbers after a name: the name is looked up once, not
    /// once for every number.</summary>
    [Fact]
    public void Many_numbers_after_a_long_name_take_as_long_as_they_are()
    {
        static TimeSpan Taken(int count)
        {
            string text = $$"""{"n{{string.Concat(Enumerable.Repeat("[x]", 20_000))}}":{{string.Join(' ', Enumerable.Repeat("1234", count))}},"password":"CANARY",}""";
            var watch = Stopwatch.StartNew();
            Assert.DoesNotContain("CANARY", MarkdownSecrets.RedactJsonText(text));
            return watch.Elapsed;
        }
        Taken(100);   // compiled by now
        // Looked up for every number, it takes minutes.
        Assert.True(Taken(200_000) < TimeSpan.FromSeconds(10));
    }
}
