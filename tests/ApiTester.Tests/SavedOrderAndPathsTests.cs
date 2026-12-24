using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The order requests are kept in, chains that share a name, and paths a profile gives.</summary>
public sealed class SavedOrderAndPathsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-order-").FullName;
    private string In(params string[] names) => Path.Combine([_dir, .. names]);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private static CollectionNode Node(string name) =>
        new() { Id = "id-" + name, Name = name, Request = new RequestModel { Method = "GET", BaseUrl = "https://api.example", Path = "/x" } };

    private static AppState State(params string[] names)
    {
        var state = new AppState();
        state.Collections.AddRange(names.Select(Node));
        return state;
    }

    private string[] SavedOver(params string[][] versions)
    {
        string folder = In(Guid.NewGuid().ToString("N"));
        FolderWorkspace.Init(folder);
        foreach (var names in versions) FolderWorkspace.Save(State(names), folder);
        return FolderWorkspace.Load(folder).Collections.Select(n => n.Name).ToArray();
    }

    [Fact]
    public void A_request_put_before_others_is_read_back_before_them()
    {
        Assert.Equal(["sign in", "orders"], SavedOver(["orders"], ["sign in", "orders"]));
        Assert.Equal(["zoo", "apple", "bee"], SavedOver(["apple", "bee"], ["zoo", "apple", "bee"]));
        Assert.Equal(["a", "z", "b", "c"], SavedOver(["a", "b", "c"], ["a", "z", "b", "c"]));
        Assert.Equal(["c", "b", "a"], SavedOver(["a", "b", "c"], ["c", "b", "a"]));
    }

    [Fact]
    public void Every_order_of_four_requests_survives_a_save_over_every_other()
    {
        string[][] orders = Permutations(["a", "b", "c", "d"]).ToArray();
        foreach (var before in orders.Where((_, i) => i % 5 == 0))
            foreach (var after in orders)
                Assert.Equal(after, SavedOver(before, after));

        static IEnumerable<string[]> Permutations(string[] items) => items.Length < 2 ? [items]
            : items.SelectMany(first => Permutations(items.Where(i => i != first).ToArray()).Select(rest => (string[])[first, .. rest]));
    }

    [Fact]
    public void Two_chains_or_environments_of_one_name_are_both_merged()
    {
        AppState Incoming()
        {
            var state = State("orders", "ping");
            state.Chains.Add(new() { Id = "c1", Name = "smoke", Steps = { new() { RequestId = "id-orders" } } });
            state.Chains.Add(new() { Id = "c2", Name = "smoke", Steps = { new() { RequestId = "id-ping" } } });
            state.Environments.Add(new() { Id = "e1", Name = "dev" });
            state.Environments.Add(new() { Id = "e2", Name = "dev" });
            return state;
        }

        var target = new AppState();
        WorkspaceMerge.Into(target, Incoming());
        Assert.Equal(["id-orders", "id-ping"], target.Chains.Select(c => c.Steps.Single().RequestId));
        Assert.Equal(2, target.Environments.Count);

        // A second time: the same two, neither doubled nor swapped.
        WorkspaceMerge.Into(target, Incoming());
        Assert.Equal(["id-orders", "id-ping"], target.Chains.Select(c => c.Steps.Single().RequestId));
        Assert.Equal(2, target.Environments.Count);

        // One of that name in the target becomes the first of them, and the second comes with it.
        var other = State("mine");
        other.Chains.Add(new() { Id = "own", Name = "Smoke", Steps = { new() { RequestId = "id-mine" } } });
        WorkspaceMerge.Into(other, Incoming());
        Assert.Equal(["id-orders", "id-ping"], other.Chains.Select(c => c.Steps.Single().RequestId));
    }

    private (int Code, string Out, string Err) RunFrom(string folder, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        int code = CliApp.Run(args, so, se, services: new CliServices
        {
            WorkingDirectory = folder, UserConfigPath = null, Environment = _ => null, LiveStatePath = In("live.json")
        });
        return (code, so.ToString(), se.ToString());
    }

    [Fact]
    public async Task Files_a_profile_names_are_found_from_every_folder_below_it()
    {
        Directory.CreateDirectory(In("sub", "deeper"));
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        var state = State("orders");
        state.Collections[0].Request!.BaseUrl = server.BaseUrl;
        state.SaveTo(In("ws.json"));
        File.WriteAllText(In("certapi.config.json"),
            """{"defaultProfile":"p","profiles":{"p":{"workspace":"ws.json"},"c":{"certFile":"pem/c.pem","keyFile":"pem/c.key","workspace":"ws.json"}}}""");

        foreach (string folder in new[] { _dir, In("sub", "deeper") })
        {
            var ran = RunFrom(folder, "run", "--all");
            Assert.True(ran.Code == 0, ran.Err);
            Assert.Contains("orders", ran.Out);

            var shown = RunFrom(folder, "config", "show", "--profile", "c").Out;
            Assert.Contains(In("pem", "c.pem"), shown);
            Assert.Contains(In("pem", "c.key"), shown);
        }
    }

    [Fact]
    public void The_path_of_a_configuration_is_told_when_its_default_profile_does_not_work()
    {
        File.WriteAllText(In("certapi.config.json"),
            """{"defaultProfile":"p","profiles":{"p":{"proxy":"${env:CERTAPI_NOT_SET_ANYWHERE}"},"q":{}}}""");
        var path = RunFrom(_dir, "config", "path");
        Assert.Equal((0, ""), (path.Code, path.Err));
        Assert.Contains(In("certapi.config.json"), path.Out);
        Assert.Contains("q", RunFrom(_dir, "config", "profiles").Out);
        Assert.Equal(ExitCodes.Data, RunFrom(_dir, "config", "show").Code);
        Assert.Equal(ExitCodes.Data, RunFrom(_dir, "config", "path", "--profile", "nope").Code);
    }
}
