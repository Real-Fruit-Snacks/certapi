using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An imported request goes to the address, and with the query and the form, that the tool it
/// comes from would use.</summary>
public class ImportedAddressTests
{
    private static RequestModel Imported(CliFolder folder, string kind, string source, out string err)
    {
        var r = folder.Run("import", kind, source);
        Assert.True(r.Code == 0, r.Err);
        err = r.Err;
        static IEnumerable<CollectionNode> All(CollectionNode n) => n.IsFolder ? n.Children.SelectMany(All) : [n];
        return Assert.Single(AppState.LoadFrom(folder.Workspace).Collections.SelectMany(All)).Request!;
    }

    private static string Postman(string url) => $$"""
        {"info":{"name":"API","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
         "item":[{"name":"get","request":{"method":"GET","header":[],"url":{{url}} } }]}
        """;

    private static string Insomnia(string url) => $$"""
        {"_type":"export","__export_format":4,"resources":[{"_id":"w","_type":"workspace","name":"API"},
         {"_id":"r","_type":"request","parentId":"w","name":"get","method":"GET","url":{{JsonSerializer.Serialize(url)}} }]}
        """;

    private static string BrunoJson(string url) => $$"""
        {"name":"API","version":"1","items":[{"type":"http-request","name":"get","request":{"method":"GET","url":{{JsonSerializer.Serialize(url)}} } }]}
        """;

    private static string Write(CliFolder folder, string kind, string url) => kind switch
    {
        "postman" => folder.Write("in.json", Postman(JsonSerializer.Serialize(new { raw = url }))),
        "postman-text" => folder.Write("in.json", Postman(JsonSerializer.Serialize(url))),
        "insomnia" => folder.Write("in.json", Insomnia(url)),
        "bruno" => folder.Write("in.bru", "meta {\n  name: get\n}\n\nget {\n  url: " + url + "\n}\n"),
        "bruno-json" => folder.Write("in.json", BrunoJson(url)),
        "http" => folder.Write("in.http", "GET " + url + "\n"),
        _ => throw new ArgumentException(kind)
    };

    [Theory]
    [InlineData("postman")]
    [InlineData("postman-text")]
    [InlineData("insomnia")]
    [InlineData("bruno")]
    [InlineData("bruno-json")]
    [InlineData("http")]
    public void An_address_without_a_scheme_goes_over_http(string kind)
    {
        foreach (var (written, sent) in new[]
        {
            ("localhost:22300/noproto", "http://localhost:22300/noproto"),
            ("api.example.com/login?to=https://app.example.com/", "http://api.example.com/login?to=https://app.example.com/"),
            ("https://api.example.com/a", "https://api.example.com/a"),
            ("{{host}}/a", "{{host}}/a")
        })
        {
            using var folder = new CliFolder();
            var request = Imported(folder, kind.Split('-')[0], Write(folder, kind, written), out _);
            Assert.Equal(sent, Uri.UnescapeDataString(request.EffectiveUrl()));
        }
    }

    [Theory]
    [InlineData("localhost:22300", "http://localhost:22300/x")]
    [InlineData("api.example.com:443", "https://api.example.com:443/x")]
    [InlineData("{{host}}", "http://{{host}}/x")]
    public void A_path_in_an_http_file_goes_to_the_server_of_its_Host_header(string host, string sent)
    {
        using var folder = new CliFolder();
        var request = Imported(folder, "http", folder.Write("in.http", $"GET /x\nHost: {host}\n"), out string err);
        Assert.Equal(sent, request.EffectiveUrl());
        Assert.DoesNotContain("warning", err);
    }

    [Fact]
    public void A_path_in_an_http_file_without_a_server_is_named_in_a_warning()
    {
        using var folder = new CliFolder();
        Assert.Equal("/x", Imported(folder, "http", folder.Write("in.http", "GET /x\n"), out string err).EffectiveUrl());
        Assert.Contains("warning: 'GET /x': it names no server", err);
    }

    [Theory]
    [InlineData("pw={{x}}", "pw={{urlencode:x}}")]
    [InlineData("pw=a b{{x}}&", "pw=a%20b{{urlencode:x}}%26")]
    [InlineData("={{x}}", "{{urlencode:x}}")]
    [InlineData("{{x}}", "{{urlencode:x}}")]
    public void A_variable_in_data_urlencode_stays_one(string data, string body)
    {
        using var folder = new CliFolder();
        Assert.Equal(body, Imported(folder, "curl", $"curl --data-urlencode '{data}' http://127.0.0.1/a", out _).Body);
    }

    [Theory]
    [InlineData("curl")]
    [InlineData("http")]
    [InlineData("har")]
    [InlineData("postman")]
    [InlineData("postman-text")]
    [InlineData("insomnia")]
    [InlineData("bruno")]
    [InlineData("bruno-json")]
    public void A_name_without_an_equals_sign_in_the_query_stays_without_one(string kind)
    {
        Same(kind, "http://127.0.0.1/Service.asmx?wsdl&v=1%202", "http://127.0.0.1/Service.asmx?wsdl&v=1%202");
        // The value of a variable is still encoded as it is filled in.
        Same(kind, "http://127.0.0.1/Service.asmx?wsdl&v={{term}}", "http://127.0.0.1/Service.asmx?wsdl&v={{urlencode:term}}");
    }

    [Theory]
    [InlineData("curl -G --data-urlencode 'q={{term}}' http://127.0.0.1/s")]
    [InlineData("curl --url-query 'q={{term}}' http://127.0.0.1/s")]
    [InlineData("curl 'http://127.0.0.1/s?q={{term}}'")]
    [InlineData("curl 'http://127.0.0.1/s?q={{urlencode:term}}'")]
    [InlineData("curl -G --data-urlencode '{{term}}' 'http://127.0.0.1/s?q='", "http://127.0.0.1/s?q=&a%20b%26c")]
    public void A_variable_in_the_query_of_a_curl_command_is_encoded_once(string command, string sent = "http://127.0.0.1/s?q=a%20b%26c")
    {
        using var folder = new CliFolder();
        var request = Imported(folder, "curl", command, out _);
        Assert.Equal(sent, request.EffectiveUrl(text => VariableResolver.Resolve(text, new Dictionary<string, string> { ["term"] = "a b&c" }).Result));
    }

    [Theory]
    [InlineData("ts=2026-01-01T10:00:00+01:00")]
    [InlineData("sig=a+b/c==&x=(1,2)")]
    [InlineData("sig=a%2bb%2F")]
    [InlineData("a=1&b=c%20d")]
    public void A_query_in_a_Postman_address_goes_out_as_it_is_written(string query)
    {
        Same("postman-text", "http://127.0.0.1/s?" + query, "http://127.0.0.1/s?" + query);
        using var folder = new CliFolder();
        Assert.Equal("http://127.0.0.1/s?" + query, Imported(folder, "postman", Write(folder, "postman", "http://127.0.0.1/s?" + query), out _).EffectiveUrl());
    }

    private static void Same(string kind, string url, string expected)
    {
        using var folder = new CliFolder();
        string value = url[(url.LastIndexOf('=') + 1)..];
        string source = kind switch
        {
            "curl" => $"curl '{url}'",
            "har" => folder.Write("in.har", $$$"""{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"{{{url}}}","headers":[]},"response":{"status":200}}]}}"""),
            "postman" => folder.Write("in.json", Postman($$"""{"raw":"{{url}}","query":[{"key":"wsdl","value":null},{"key":"v","value":"{{value}}"},{"key":"off","value":"1","disabled":true}]}""")),
            "bruno" => folder.Write("in.bru", "meta {\n  name: get\n}\n\nget {\n  url: " + url + "\n}\n\nparams:query {\n  wsdl: \n  v: " + value + "\n  ~off: 1\n}\n"),
            _ => Write(folder, kind, url)
        };
        var request = Imported(folder, kind.Split('-')[0], source, out _);
        Assert.Equal(expected, request.ExportUrl());
    }

    [Theory]
    [InlineData("a=1&b=", 2)]
    [InlineData("a=1&q={{term}}", 2)]
    [InlineData("flag&q={{term}}", 0)]
    [InlineData("{{query}}", 0)]   // which can hold several
    [InlineData("flag&q=term", 0)]
    [InlineData("", 0)]
    public void Any_other_query_becomes_rows(string query, int rows) =>
        Assert.Equal(rows, RequestUrl.SplitForEditing("http://h/a?" + query).Params.Count);

    [Fact]
    public async Task A_folder_workspace_sends_the_query_as_its_file_has_it()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("workspace", "init", folder.File("ws")).Code);
        Directory.CreateDirectory(folder.File("ws/collections"));
        folder.Write("ws/collections/x.http", $"### x\nGET {site.BaseUrl}/Service.asmx?wsdl\n");
        var r = folder.Run("run", "--all", "--workspace", folder.File("ws"), "--no-proxy");
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal("/Service.asmx?wsdl", Assert.Single(site.Requests).Path);
    }
}
