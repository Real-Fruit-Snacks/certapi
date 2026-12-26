using System.Text.RegularExpressions;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Every request, environment and chain of a workspace has a note of its own, however long its name is
/// and whatever a file name leaves out of it, and the links lead there.</summary>
public class MarkdownNoteNameTests
{
    private static CollectionNode Request(string id, string name) =>
        new() { Id = id, Name = name, Request = new RequestModel { Method = "GET", BaseUrl = "https://api.example", Path = "/" + id } };

    private static Dictionary<string, string> Notes(AppState state, bool index = false)
    {
        // On a thread of its own: a loop that never ends fails the test instead of stopping the run.
        var built = Task.Run(() => MarkdownExport.Build(state, new MarkdownExportOptions { Into = "v", Index = index }));
        Assert.True(built.Wait(TimeSpan.FromSeconds(20)), "the export does not end");
        // Throws for two files of one name.
        return built.Result.ToDictionary(f => f.RelativePath.Replace('\\', '/'), f => f.Content, StringComparer.OrdinalIgnoreCase);
    }

    private static void LinksLead(Dictionary<string, string> notes)
    {
        var names = notes.Keys.Select(p => p[(p.LastIndexOf('/') + 1)..^3]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, text) in notes)
            // "Collection: [[Orders]]" leads to a note about the folder that the reader may write.
            foreach (Match link in Regex.Matches(text, @"(?<!Collection: )\[\[([^\]|]+)"))
                Assert.True(names.Contains(link.Groups[1].Value), $"{path} links to {link.Groups[1].Value}");
    }

    [Theory]
    [InlineData(119)]
    [InlineData(120)]
    [InlineData(125)]
    [InlineData(300)]
    public void Requests_with_the_same_long_name(int length)
    {
        var state = new AppState();
        string name = new('x', length);
        for (int i = 0; i < 12; i++) state.Collections.Add(Request("r" + i, name));
        state.Collections.Add(Request("other", new string('x', length) + " and what it ends with"));

        var notes = Notes(state);
        Assert.Equal(13, notes.Count);
        Assert.All(notes.Keys, path => Assert.True(path.Length <= "v/".Length + 120 + ".md".Length, path));
        for (int i = 0; i < 12; i++) Assert.Single(notes.Values, text => Regex.IsMatch(text, $"/r{i}\\b"));
    }

    [Fact]
    public void A_name_is_not_cut_in_the_middle_of_a_character()
    {
        var state = new AppState();
        state.Collections.Add(Request("a", new string('x', 119) + "😀😀"));
        string path = Assert.Single(Notes(state).Keys);
        Assert.DoesNotContain(path, c => char.IsSurrogate(c));
    }

    [Fact]
    public void Environments_and_chains_whose_names_differ_in_what_a_file_name_leaves_out()
    {
        var state = new AppState();
        foreach (var (name, key) in new[] { ("eu/prod", "a"), ("eu:prod", "b"), ("EU?PROD", "c") })
        {
            state.Environments.Add(new ApiEnvironment { Name = name, Variables = { new Variable { Key = key, Value = "1" } } });
            state.Chains.Add(new RequestChain { Name = name, EnvironmentName = name, Steps = { new ChainStep { RequestId = "r" } } });
        }
        state.Collections.Add(Request("r", "eu/prod"));

        var notes = Notes(state);
        Assert.Equal(7, notes.Count);
        Assert.Equal(3, notes.Keys.Count(p => p.StartsWith("v/environments/")));
        Assert.Equal(3, notes.Keys.Count(p => p.StartsWith("v/chains/")));
        LinksLead(notes);
        // Each chain names its own environment.
        var environments = notes.Where(n => n.Key.StartsWith("v/environments/")).Select(n => n.Key[(n.Key.LastIndexOf('/') + 1)..^3]).ToList();
        Assert.All(environments, e => Assert.Single(notes, n => n.Key.StartsWith("v/chains/") && n.Value.Contains($"Environment: [[{e}]]")));
    }

    [Fact]
    public void A_request_called_as_the_index_and_folders_called_as_the_others()
    {
        var state = new AppState();
        state.Collections.Add(Request("i", "index"));
        state.Collections.Add(new CollectionNode { IsFolder = true, Name = "environments", Children = { Request("d", "Dev") } });
        state.Environments.Add(new ApiEnvironment { Name = "Dev" });

        var notes = Notes(state, index: true);
        Assert.Equal(4, notes.Count);
        LinksLead(notes);
    }

    [Fact]
    public void Ordinary_names_are_what_they_were()
    {
        var state = new AppState();
        state.Collections.Add(new CollectionNode { IsFolder = true, Name = "Orders", Children = { Request("a", "Get"), Request("b", "Create") } });
        state.Collections.Add(new CollectionNode { IsFolder = true, Name = "Users", Children = { Request("c", "Get") } });
        state.Environments.Add(new ApiEnvironment { Name = "Dev" });
        state.Chains.Add(new RequestChain { Name = "Sign in", EnvironmentName = "Dev", Steps = { new ChainStep { RequestId = "a" } } });

        var notes = Notes(state);
        Assert.Equal(["v/Orders/Create.md", "v/Orders/Get.md", "v/Users/Get (Users).md", "v/chains/Sign in.md", "v/environments/Dev.md"],
            notes.Keys.Order(StringComparer.Ordinal));
        LinksLead(notes);
    }
}
