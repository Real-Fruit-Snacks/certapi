using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Two folders of one name: no command picks one of them by itself.</summary>
public class SameNamedFolderTests
{
    private static string Collection(string path) => $$"""
        {"info":{"name":"API","schema":"x"},"item":[{"name":"get","request":{"method":"GET","url":"http://127.0.0.1{{path}}"} }]}
        """;

    [Theory]
    [InlineData(null)]
    [InlineData("team")]
    public void Importing_a_collection_again_says_that_there_are_two(string? into)
    {
        using var folder = new CliFolder();
        string[] target = into is null ? [] : ["--into", into];
        Assert.DoesNotContain("warning", folder.Run(["import", "postman", folder.Write("a.json", Collection("/old")), .. target]).Err);
        var again = folder.Run(["import", "postman", folder.Write("a.json", Collection("/new")), .. target]);
        Assert.Equal(0, again.Code);
        Assert.Contains("warning: there is a folder named 'API' already", again.Err);
        Assert.DoesNotContain("warning", folder.Run("import", "postman", folder.File("a.json"), "--into", "elsewhere").Err);
    }

    [Fact]
    public void An_openapi_export_does_not_take_the_first_of_two()
    {
        using var folder = new CliFolder();
        var state = new AppState();
        foreach (string path in new[] { "/old", "/new" })
        {
            var api = new CollectionNode { Name = "API", IsFolder = true };
            api.Children.Add(new CollectionNode { Name = "get", Request = new RequestModel { Method = "GET", Path = "http://127.0.0.1" + path } });
            state.Collections.Add(api);
        }
        state.SaveTo(folder.Workspace);
        var r = folder.Run("export", "openapi", "API", "-o", folder.File("o.json"));
        Assert.Equal(3, r.Code);
        Assert.Contains("'API' is ambiguous", r.Err);
        Assert.False(File.Exists(folder.File("o.json")));
    }
}
