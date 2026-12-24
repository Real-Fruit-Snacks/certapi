using System.IO;
using System.Text.Json;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An imported file that holds an <c>{{env:NAME}}</c> would have the value of that environment
/// variable sent to a server of the file's choice. Formats that know no such variables lose the request, the
/// others keep it, and a warning says so either way.</summary>
public class ImportedEnvironmentTokenTests
{
    private static CollectionNode[] Requests(CliFolder folder)
    {
        static IEnumerable<CollectionNode> All(CollectionNode n) => n.IsFolder ? n.Children.SelectMany(All) : [n];
        return AppState.LoadFrom(folder.Workspace).Collections.SelectMany(All).ToArray();
    }

    private static string Har(params string[] urls) => "{\"log\":{\"version\":\"1.2\",\"entries\":[" + string.Join(",", urls.Select(url =>
        $$$"""{"request":{"method":"GET","url":{{{JsonSerializer.Serialize(url)}}},"headers":[]},"response":{"status":200}}""")) + "]}}";

    private const string Wsdl = """
        <definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:tns="http://t" targetNamespace="http://t">
          <message name="M"/>
          <portType name="P"><operation name="Bad"><input message="tns:M"/></operation><operation name="Good"><input message="tns:M"/></operation></portType>
          <binding name="B" type="tns:P"><soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
            <operation name="Bad"><soap:operation soapAction="{{env:PATH}}"/></operation>
            <operation name="Good"><soap:operation soapAction="good"/></operation></binding>
          <service name="S"><port name="X" binding="tns:B"><soap:address location="https://h/x"/></port></service>
        </definitions>
        """;

    private const string OpenApi = """
        {"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"https://h"}],"paths":{
          "/{{env:PATH}}":{"get":{"summary":"Bad","responses":{"200":{"description":"ok"}}}},
          "/good":{"get":{"summary":"Good","responses":{"200":{"description":"ok"}}}}}}
        """;

    public static TheoryData<string, string, string> WithoutVariables => new()
    {
        { "har", Har("https://h/bad?k={{env:PATH}}", "https://h/good"), "GET https://h/bad" },
        { "har", Har("https://h/bad?k=%7B%7Benv:PATH%7D%7D", "https://h/good"), "GET https://h/bad" },
        { "openapi", OpenApi, "Bad" },
        { "wsdl", Wsdl, "Bad" }
    };

    [Theory]
    [MemberData(nameof(WithoutVariables))]
    public void In_a_format_without_variables_the_request_is_left_out_and_named(string kind, string document, string bad)
    {
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("import", kind, folder.Write("in", document));

        Assert.Equal(0, code);
        Assert.Contains($"warning: '{bad}' was not imported: it holds {{{{env:PATH}}}}. Running it would send the value of that environment variable to the server.", err);
        Assert.Contains("Imported 1 request ", err);
        Assert.EndsWith("good", Assert.Single(Requests(folder)).Name, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Environment.GetEnvironmentVariable("PATH")!, err);
    }

    public static TheoryData<string, string, string> WithVariables => new()
    {
        { "postman", """{"info":{"name":"P"},"item":[{"name":"one","request":{"url":"https://h/x","header":[{"key":"X-Key","value":"{{env:PATH}}"}]}}]}""", "one" },
        { "insomnia", """
            {"_type":"export","__export_format":4,"resources":[{"_id":"w","_type":"workspace","name":"W"},
             {"_id":"r","_type":"request","parentId":"w","name":"one","method":"GET","url":"https://h/x?k={{ env:PATH }}"}]}
            """, "one" },
        { "http", "@key = {{env:PATH}}\n### one\nGET https://h/x?k={{key}}\n", "one" },
        { "bruno", "meta {\n  name: one\n}\n\nget {\n  url: https://h/x?k={{env:PATH}}\n}\n", "one" }
    };

    [Theory]
    [MemberData(nameof(WithVariables))]
    public void In_a_format_with_variables_it_is_imported_and_named(string kind, string document, string name)
    {
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("import", kind, folder.Write(kind == "bruno" ? "in.bru" : "in", document));

        Assert.True(code == 0, err);
        Assert.Contains($"warning: '{name}' holds {{{{env:PATH}}}}. Running it sends the value of that environment variable to the server.", err);
        Assert.Single(Requests(folder));
        Assert.DoesNotContain(Environment.GetEnvironmentVariable("PATH")!, err);
    }

    [Fact]
    public void A_curl_command_is_imported_and_all_its_variables_are_named_once()
    {
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("import", "curl", "curl https://h/x -H 'X-A: {{env:PATH}}' -H 'X-B: {{ENV:Path}}' -d '{{ env:TEMP }}'");

        Assert.Equal(0, code);
        Assert.Contains(" holds {{env:TEMP}}, {{env:PATH}}. Running it sends the value of those environment variables to the server.", err);
        Assert.Single(Requests(folder));
    }

    [Fact]
    public void Variables_of_the_workspace_are_no_reason_to_warn()
    {
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("import", "openapi", folder.Write("in", OpenApi.Replace("{{env:PATH}}", "{{id}}").Replace("https://h", "/v1")));

        Assert.Equal(0, code);
        Assert.DoesNotContain("environment variable", err);
        Assert.Equal(2, Requests(folder).Length);
        Assert.All(Requests(folder), r => Assert.StartsWith("{{baseUrl}}", r.Request!.BaseUrl));
    }

    private const string Token = "{{env:PATH}}";

    public static TheoryData<string, RequestModel, bool> Places => new()
    {
        { "BaseUrl", new() { BaseUrl = "https://" + Token }, true },
        { "Path", new() { Path = "/" + Token }, true },
        { "Body", new() { Body = Token }, true },
        { "AuthUser", new() { AuthUser = Token }, true },
        { "AuthSecret", new() { AuthSecret = Token }, true },
        { "AuthScope", new() { AuthScope = Token }, true },
        { "query name", new() { QueryParams = { new() { Key = Token } } }, true },
        { "query value", new() { QueryParams = { new() { Key = "k", Value = Token } } }, true },
        { "a query row that is off", new() { QueryParams = { new() { Key = "k", Value = Token, Enabled = false } } }, true },
        { "header name", new() { Headers = { new() { Name = Token } } }, true },
        { "header value", new() { Headers = { new() { Name = "k", Value = Token } } }, true },
        { "form name", new() { FormParts = { new() { Name = Token } } }, true },
        { "form value", new() { FormParts = { new() { Name = "k", Value = Token } } }, true },
        { "form file name", new() { FormParts = { new() { Name = "k", FileName = Token } } }, true },
        { "assertion", new() { Assertions = { new() { Op = AssertOp.Equals, Value = Token } } }, true },
        { "schema", new() { Assertions = { new() { Op = AssertOp.MatchesSchema, Value = $$"""{"description":"{{Token}}"}""" } } }, false }
    };

    [Theory]
    [MemberData(nameof(Places))]
    public void Every_text_that_variables_are_filled_into_is_looked_at(string place, RequestModel request, bool found)
    {
        var folder = new CollectionNode { Name = "f", IsFolder = true, Children = { new CollectionNode { Name = "r", Request = request } } };
        var err = new StringWriter();

        ImportCommand.CheckEnvironmentTokens(folder, leaveOut: true, err);

        Assert.True(found == (folder.Children.Count == 0), place);
        Assert.True(found == (err.ToString().Length > 0), place);
    }

    [Fact]
    public void Folders_are_looked_through_and_their_address_is_cleared()
    {
        var inner = new CollectionNode { Name = "in\u001b[2Jner", IsFolder = true, DefaultBaseUrl = "https://h/" + Token };
        for (int i = 0; i < 4; i++)
            inner.Children.Add(new CollectionNode { Name = $"r{i}", Request = new() { Path = i is 1 or 2 ? Token : "/" } });
        var err = new StringWriter();

        ImportCommand.CheckEnvironmentTokens(new CollectionNode { Name = "root", IsFolder = true, Children = { inner } }, leaveOut: true, err);

        Assert.Equal(["r0", "r3"], inner.Children.Select(c => c.Name));
        Assert.Null(inner.DefaultBaseUrl);
        Assert.Contains("the address of 'in?[2Jner' was not imported", err.ToString());
        Assert.DoesNotContain('\u001b', err.ToString());
    }
}
