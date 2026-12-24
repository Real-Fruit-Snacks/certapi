using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A file that is not JSON can still hold keys and passwords, and its error goes to terminals and
/// logs: the message says what is wrong without repeating the file.</summary>
public class UnreadableDocumentTests
{
    private const string Yaml = "type: collection.insomnia.rest/5.0\nname: My Collection\nenvironments:\n  data:\n    apiKey: SUPERSECRET-9\n";

    [Theory]
    [InlineData("insomnia", Yaml, "Insomnia v5 export")]
    [InlineData("postman", Yaml, "Insomnia v5 export")]
    [InlineData("bruno", "true-ish: SUPERSECRET-9", "looks like YAML")]
    [InlineData("postman", "name: x\ntoken: SUPERSECRET-9", "looks like YAML")]
    [InlineData("openapi", "openapi: 3.0.0\nkey: SUPERSECRET-9", "looks like YAML")]
    [InlineData("har", "type: SUPERSECRET-9", "LineNumber: 0")]
    [InlineData("insomnia", "{\"a\": trust SUPERSECRET-9}", "LineNumber: 0")]
    [InlineData("postman", "{\"a\": nil SUPERSECRET-9}", "LineNumber: 0")]
    [InlineData("bruno", "{\"a\": falsy SUPERSECRET-9}", "LineNumber: 0")]
    [InlineData("openapi", "{\"a\": trust SUPERSECRET-9}", "LineNumber: 0")]
    [InlineData("har", "{\"log\": trust SUPERSECRET-9}", "LineNumber: 0")]
    public void An_import_does_not_repeat_the_file(string kind, string text, string says)
    {
        using var folder = new CliFolder();
        var r = folder.Run("import", kind, folder.Write("in.txt", text));
        Assert.Equal(3, r.Code);
        Assert.Contains(says, r.Err);
        Assert.DoesNotContain("SUPERSECRET", r.Err + r.Out);
    }

    [Fact]
    public void Neither_does_a_configuration()
    {
        using var folder = new CliFolder();
        var r = folder.Run("config", "show", "--config", folder.Write("c.json", "{\"profiles\": trust SUPERSECRET-9}"));
        Assert.Equal(3, r.Code);
        Assert.Contains("is not valid JSON: There is an invalid JSON literal. Expected the literal 'true'.", r.Err);
        Assert.DoesNotContain("SUPERSECRET", r.Err);
    }

    [Fact]
    public void Neither_does_the_secrets_file_of_a_folder_workspace()
    {
        using var folder = new CliFolder();
        folder.Save(("get", new RequestModel { Method = "GET", Path = "http://127.0.0.1:1/" }));
        Assert.Equal(0, folder.Run("workspace", "export-dir", folder.File("shared"), "--workspace", folder.Workspace).Code);
        File.WriteAllText(folder.File("shared/.env.local"), "{\"secrets\": {\"a\": trust SUPERSECRET-9}}");
        var read = folder.Run("run", "--all", "--workspace", folder.File("shared"), "--no-proxy");
        Assert.Contains("Could not read .env.local: There is an invalid JSON literal.", read.Err);
        var saved = folder.Run("import", "curl", "curl http://127.0.0.1:1/", "--workspace", folder.File("shared"));
        Assert.Contains("saving would replace the secrets in it: There is an invalid JSON literal.", saved.Err);
        Assert.DoesNotContain("SUPERSECRET", read.Err + saved.Err);
    }

    [Fact]
    public void Any_other_mistake_is_described_as_before()
    {
        using var folder = new CliFolder();
        var r = folder.Run("import", "postman", folder.Write("in.txt", "{\"a\": 1,}"));
        Assert.Contains("trailing comma", r.Err);
    }
}
