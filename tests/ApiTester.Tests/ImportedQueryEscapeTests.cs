using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An escape in a query that is not UTF-8 stands for a byte and not for text. An imported
/// request sends it as its source does.</summary>
public class ImportedQueryEscapeTests
{
    private const string Query = "v=%E9&w=%FF%00x&flag";

    /// <summary>The address that the only request of a workspace sends to.</summary>
    private static string Sent(CliFolder folder) => Only(AppState.LoadFrom(folder.Workspace).Collections).EffectiveUrl();

    private static RequestModel Only(List<CollectionNode> nodes)
    {
        var node = Assert.Single(nodes);
        return node.Request ?? Only(node.Children);
    }

    private static RequestModel Import(CliFolder folder, params string[] args)
    {
        var (code, _, err) = folder.Run(["import", .. args]);
        Assert.True(code == ExitCodes.Ok, err);
        return Only(AppState.LoadFrom(folder.Workspace).Collections);
    }

    [Fact]
    public async Task What_curl_sends_is_what_the_imported_request_sends()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        Import(folder, "curl", $"curl '{server.BaseUrl}/plus?{Query}'");
        Assert.EndsWith("/plus", AppState.LoadFrom(folder.Workspace).Collections[0].Name);
        Assert.Equal(ExitCodes.Ok, (await Task.Run(() => folder.Run("run", "--all"))).Code);
        Assert.Equal("/plus?" + Query, Assert.Single(server.Requests).Path);
    }

    [Fact]
    public void Har_and_http_files_keep_the_query_too()
    {
        using var folder = new CliFolder();
        Import(folder, "har", folder.Write("a.har", $$"""
            { "log": { "version": "1.2", "entries": [ { "request": { "method": "GET", "url": "http://h/plus?{{Query}}", "headers": [] }, "response": { "status": 200 } } ] } }
            """));
        Assert.Equal("http://h/plus?" + Query, Sent(folder));

        using var second = new CliFolder();
        Import(second, "http", second.Write("a.http", $"### r\nGET http://h/plus?{Query}\n"));
        Assert.Equal("http://h/plus?" + Query, Sent(second));
    }

    [Fact]
    public void Postman_rows_go_into_the_address_together_and_a_disabled_one_stays_a_row()
    {
        using var folder = new CliFolder();
        var model = Import(folder, "postman", folder.Write("p.json", """
            { "info": { "name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" }, "item": [ { "name": "r", "request": { "method": "GET",
              "url": { "raw": "http://h/p?a=x+y&v=%E9&t={{token}}", "query": [ { "key": "a", "value": "x+y" }, { "key": "v", "value": "%E9" },
                       { "key": "t", "value": "{{token}}" }, { "key": "off", "value": "%41", "disabled": true } ] } } } ] }
            """));
        Assert.Equal("http://h/p?a=x%20y&v=%E9&t={{urlencode:token}}", model.Path);
        var row = Assert.Single(model.QueryParams);
        Assert.Equal(("off", "A", false), (row.Key, row.Value, row.Enabled));
    }

    [Theory]
    [InlineData("params:query {\n  v: %E9\n  ~off: 1\n}\n")]
    [InlineData("")]
    public void Bruno_keeps_it_with_and_without_a_list_of_parameters(string list)
    {
        using var folder = new CliFolder();
        Import(folder, "bruno", folder.Write("r.bru", "meta {\n  name: r\n  type: http\n}\n\nget {\n  url: http://h/p?v=%E9\n}\n\n" + list));
        Assert.Equal("http://h/p?v=%E9", Sent(folder));
    }

    [Fact]
    public void Insomnia_keeps_it_in_the_address_and_in_the_parameters()
    {
        using var folder = new CliFolder();
        Import(folder, "insomnia", folder.Write("i.json", """
            { "_type": "export", "__export_format": 4, "resources": [ { "_id": "wrk_1", "_type": "workspace", "name": "w" },
              { "_id": "req_1", "_type": "request", "parentId": "wrk_1", "name": "r", "method": "GET", "url": "http://h/p?u=%E8",
                "parameters": [ { "name": "v", "value": "%E9" }, { "name": "plus", "value": "a+b" } ] } ] }
            """));
        Assert.Equal("http://h/p?u=%E8&v=%E9&plus=a%2Bb", Sent(folder));
    }

    [Theory]
    [InlineData("a=1&b=x%20y&c=%C3%A9&d=100%&e=%zz&f=%2541&g=")]
    [InlineData("to=/x&s=a+b")]
    public void A_query_of_text_still_becomes_rows(string query)
    {
        using var folder = new CliFolder();
        var model = Import(folder, "curl", $"curl 'http://h/p?{query}'");
        Assert.DoesNotContain("?", model.Path);
        Assert.Equal(query.Split('&').Length, model.QueryParams.Count);
    }

    [Fact]
    public void A_folder_workspace_gives_the_query_back_as_it_was()
    {
        using var folder = new CliFolder();
        Import(folder, "curl", $"curl 'http://h/plus?{Query}'");
        Assert.Equal(ExitCodes.Ok, folder.Run("workspace", "export-dir", folder.File("tree")).Code);
        string file = Directory.EnumerateFiles(folder.File("tree"), "*.http", SearchOption.AllDirectories).Single();
        Assert.Contains("GET http://h/plus?" + Query, File.ReadAllText(file));
        // Somebody who edits the request line leaves the lines that repeat its parts behind.
        File.WriteAllText(file, File.ReadAllText(file).Replace("GET http://h/plus?v=%E9", "GET http://h/plus?v=%EA"));
        Assert.Equal("http://h/plus?" + Query.Replace("E9", "EA"), Only(WorkspaceStore.LoadFrom(folder.File("tree")).Collections).EffectiveUrl());
    }
}
