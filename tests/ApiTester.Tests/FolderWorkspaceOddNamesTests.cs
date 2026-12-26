using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What a folder workspace says it saved, it can read again: methods, variable names and addresses
/// that are not the usual ones included.</summary>
public class FolderWorkspaceOddNamesTests
{
    private sealed class PlainProtector : ISecretProtector
    {
        public bool IsAvailable => true;
        public string? Protect(string plaintext) => SecretProtection.Prefix + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(plaintext.PadRight(32)));
        public string? Unprotect(string stored) => System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(stored[SecretProtection.Prefix.Length..])).TrimEnd(' ');
    }

    private static T InFolder<T>(Func<string, T> use)
    {
        string folder = Path.Combine(Path.GetTempPath(), "ca-" + Guid.NewGuid().ToString("N"));
        try { return use(folder); }
        finally { if (Directory.Exists(folder)) Directory.Delete(folder, true); }
    }

    private static AppState With(RequestModel request) =>
        new() { Collections = { new CollectionNode { Name = "purge", Request = request }, new CollectionNode { Name = "ok", Request = new RequestModel { BaseUrl = "https://a.test", Path = "/ok" } } } };

    private static RequestModel Reloaded(RequestModel request) => InFolder(folder =>
    {
        FolderWorkspace.Save(With(request), folder, new PlainProtector());
        var back = FolderWorkspace.Load(folder, new PlainProtector());
        Assert.Equal(2, back.Collections.Count);
        // A second save changes nothing.
        string file = Directory.EnumerateFiles(folder, "purge*.http", SearchOption.AllDirectories).Single(), text = File.ReadAllText(file);
        FolderWorkspace.Save(back, folder, new PlainProtector());
        Assert.Equal(text, File.ReadAllText(file));
        return back.Collections.Single(c => c.Name == "purge").Request!;
    });

    [Theory]
    [InlineData("{{verb}}", "{{verb}}")]
    [InlineData("{{ my verb }}", "{{ my verb }}")]
    [InlineData("x-{{verb}}", "X-{{verb}}")]
    [InlineData("FOO.BAR", "FOO.BAR")]
    [InlineData("a+b", "A+B")]
    [InlineData("M!#$%&'*^_`|~", "M!#$%&'*^_`|~")]
    [InlineData("A-METHOD-NAME-OF-MORE-THAN-24-CHARACTERS", "A-METHOD-NAME-OF-MORE-THAN-24-CHARACTERS")]
    [InlineData(" post ", "POST")]
    [InlineData("", "GET")]
    public void A_method_comes_back(string method, string kept)
    {
        var back = Reloaded(new RequestModel { Method = method, BaseUrl = "https://a.test", Path = "/x", Body = "b" });
        Assert.Equal((kept, "https://a.test", "/x", "b"), (back.Method, back.BaseUrl, back.Path, back.Body));
        Assert.Equal(kept, Reloaded(new RequestModel { Method = method, BaseUrl = "https://a.test", Path = "/x?a=1#f" }).Method);
    }

    [Theory]
    [InlineData("GET IT")]
    [InlineData("GET\nX-Injected: 1")]
    [InlineData("#PURGE")]
    [InlineData("// PURGE")]
    [InlineData("{{verb")]
    [InlineData("{{ verb\n}}")]
    [InlineData("{{verb\r}}")]
    [InlineData("M\u00c9THODE")]
    public void A_method_that_is_none_is_refused_and_nothing_is_written(string method) => InFolder<object?>(folder =>
    {
        FolderWorkspace.Save(With(new RequestModel { BaseUrl = "https://a.test", Path = "/x" }), folder, new PlainProtector());
        var state = FolderWorkspace.Load(folder, new PlainProtector());
        state.Collections.Single(c => c.Name == "purge").Request!.Method = method;

        var refused = Assert.Throws<InvalidOperationException>(() => FolderWorkspace.Save(state, folder, new PlainProtector()));

        Assert.Contains("'purge' cannot be saved", refused.Message);
        Assert.DoesNotContain('\n', refused.Message);
        Assert.Equal("GET", FolderWorkspace.Load(folder, new PlainProtector()).Collections.Single(c => c.Name == "purge").Request!.Method);
        return null;
    });

    [Theory]
    [InlineData("# Notes\n### e.g. see\ne.g. https://docs.test/\n")]
    [InlineData("### list\n* https://docs.test/\n- https://docs.test/\n")]
    [InlineData("### variable\n{{verb}} https://docs.test/\n")]
    public void A_body_that_mentions_an_address_is_still_one_request(string body) => InFolder<object?>(folder =>
    {
        FolderWorkspace.Save(With(new RequestModel { Method = "POST", BaseUrl = "https://a.test", Path = "/x" }), folder, new PlainProtector());
        string file = Directory.EnumerateFiles(folder, "purge*.http", SearchOption.AllDirectories).Single();
        File.AppendAllText(file, "\n" + body);   // typed in by hand

        Assert.Equal(body.TrimEnd('\n'), FolderWorkspace.Load(folder, new PlainProtector()).Collections.Single(c => c.Name == "purge").Request!.Body!.TrimEnd('\n'));
        return null;
    });

    [Theory]
    [InlineData("/a\nX-Injected: 1", "/a%0AX-Injected: 1")]
    [InlineData("/a\r\n\r\nbody", "/a%0D%0A%0D%0Abody")]
    [InlineData("/a?q=1\n2", "/a?q=1%0A2")]
    [InlineData("/a?token=s3cret\nmore", "/a?token=s3cret%0Amore")]
    [InlineData("/plain/{{id}}", "/plain/{{id}}")]
    public void A_line_break_in_an_address_stays_in_the_address(string path, string kept)
    {
        var back = Reloaded(new RequestModel { Method = "POST", BaseUrl = "https://a.test", Path = path, Body = "b" });

        Assert.Equal((kept, "b"), (back.Path, back.Body));
        Assert.Empty(back.Headers);
        Assert.Equal("https://a.test/b%0A", Reloaded(new RequestModel { BaseUrl = "https://a.test/b\n", Path = "/x" }).BaseUrl);
    }

    [Fact]
    public void Every_variable_comes_back_under_its_name()
    {
        string[] names = ["#note", "a=b", "a\nb", "a\r\n#c=d", "# @certapi.id 7", "\"quoted\"", "#q\"=\\", "plain", "sp ace", "#url"];
        InFolder<object?>(folder =>
        {
            var state = new AppState();
            var env = new ApiEnvironment { Name = "dev" };
            foreach (string name in names)
            {
                env.Variables.Add(new Variable { Key = name, Value = "v of " + name });
                env.Variables.Add(new Variable { Key = name + "=s", Value = "s3cret of " + name, Secret = true });
            }
            env.Variables.Add(new Variable { Key = "#at", Value = "https://me:s3cret@a.test/" });
            state.Environments.Add(env);
            FolderWorkspace.Save(state, folder, new PlainProtector());

            string file = Directory.EnumerateFiles(folder, "*.env", SearchOption.AllDirectories).Single();
            Assert.DoesNotContain("s3cret", File.ReadAllText(file));
            var back = FolderWorkspace.Load(folder, new PlainProtector());
            static IEnumerable<string> Shown(ApiEnvironment e) => e.Variables.Select(v => $"{v.Key}|{v.Value}|{v.Secret}").Order(StringComparer.Ordinal);
            Assert.Equal(Shown(env), Shown(back.Environments.Single()));

            // One value changes, and one variable goes: the other lines and a comment stay as they are.
            File.AppendAllText(file, "# a comment = of mine\n");
            string[] before = File.ReadAllLines(file);
            back.Environments[0].Variables.Single(v => v.Key == "a=b").Value = "new";
            back.Environments[0].Variables.RemoveAll(v => v.Key == "#note");
            FolderWorkspace.Save(back, folder, new PlainProtector());
            string[] after = File.ReadAllLines(file);
            Assert.Equal(before.Length - 1, after.Length);
            Assert.Equal(["# @certapi.variable \"a=b\"=new"], after.Except(before));
            Assert.Contains("# a comment = of mine", after);
            return null;
        });
    }

    [Fact]
    public void A_usual_name_is_written_as_before() => InFolder<object?>(folder =>
    {
        var state = new AppState { Environments = { new ApiEnvironment { Name = "dev", Variables = { new Variable { Key = "host", Value = "a.test" }, new Variable { Key = "a \"b\"", Value = "1" } } } } };
        FolderWorkspace.Save(state, folder, new PlainProtector());

        string text = File.ReadAllText(Directory.EnumerateFiles(folder, "*.env", SearchOption.AllDirectories).Single());
        Assert.EndsWith("a \"b\"=1\nhost=a.test\n", text);
        return null;
    });
}
