using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A wordlist cannot have `certapi fuzz` save a request that sends an environment variable.</summary>
public class FuzzSavedEnvironmentTests
{
    [Fact]
    public async Task A_path_with_an_environment_variable_is_not_saved_and_is_named()
    {
        const string Name = "CERTAPI_TEST_FUZZ_KEY", Value = "sk-live-0123";
        Environment.SetEnvironmentVariable(Name, Value);
        try
        {
            await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
            using var dir = new Folder();
            string workspace = dir.File("ws.json", "{}");
            string list = dir.File("list.txt",
                $"/health\n{site.BaseUrl}/c?k={{{{env:{Name}}}}}\nPOST /d/{{{{ ENV:{Name} }}}}\n/e/{{{{id}}}}\n");

            var (_, _, said) = StreamsKit.Run(10, "fuzz", site.BaseUrl, "-w", list, "-q", "--no-auto-token", "--save-collection", "found", "--workspace", workspace, "--no-proxy");
            var saved = WorkspaceStore.LoadFrom(workspace).Collections.Single(c => c.Name == "found").Children.Select(c => c.Request!.Path);

            Assert.Equal(["/health", "/e/{{id}}"], saved.Order(StringComparer.Ordinal).Reverse());
            string warning = Assert.Single(said.Split('\n'), l => l.Contains("not saved in 'found'"));
            Assert.Contains($"GET {site.BaseUrl}/c?k={{{{env:{Name}}}}}", warning);
            Assert.Contains($"POST /d/{{{{ ENV:{Name} }}}}", warning);

            StreamsKit.Run(10, "run", "found", "--workspace", workspace, "--no-auto-token", "--no-proxy");
            Assert.All(site.Requests, r => Assert.DoesNotContain(Value, r.RequestLine));
        }
        finally { Environment.SetEnvironmentVariable(Name, null); }
    }
}
