using System.Diagnostics;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What an export says about lists whose items differ, schemas made of others, files, cookies and
/// places in a report.</summary>
public sealed class ExportedShapesTests
{
    private static CassetteDocument Recorded(params string[] bodies)
    {
        var cassette = new CassetteDocument();
        foreach (string body in bodies)
            cassette.Entries.Add(new CassetteEntry { Method = "GET", Url = "http://h.test/items", StatusCode = 200, ResponseContentType = "application/json", ResponseBody = body });
        return cassette;
    }

    private static string Field(SdkSchema schema, string type, string field)
    {
        var f = schema.Types.Single(t => t.Name == type).Fields.Single(x => x.WireName == field);
        return f.TypeName + (f.IsArray ? "[]" : "") + (f.IsRequired ? "" : "?");
    }

    [Fact]
    public void A_recorded_list_has_the_type_that_fits_every_item()
    {
        var schema = SdkSchemaModel.FromCassette(Recorded("""
            {"items":[{"id":1,"price":10,"note":null,"tags":[],"mixed":1,"grid":[[1],[2.5]],"big":1},
                      {"id":2,"price":9.99,"note":"x","discount":{"pct":5},"tags":["a"],"mixed":"b","grid":[],"big":5000000000}],
             "none":null,"empty":[],"total":19.99}
            """));

        const string item = "get_itemsResponse_itemsItem";
        Assert.Equal((item + "[]", "number"), (Field(schema, "get_itemsResponse", "items"), Field(schema, "get_itemsResponse", "total")));
        Assert.Equal(("any?", "any[]"), (Field(schema, "get_itemsResponse", "none"), Field(schema, "get_itemsResponse", "empty")));
        Assert.Equal(["int32", "number", "string?", "string[]", "any", "list:number[]", "int64", item + "_discount?"],
            new[] { "id", "price", "note", "tags", "mixed", "grid", "big", "discount" }.Select(name => Field(schema, item, name)));
    }

    [Fact]
    public void Every_recorded_answer_and_body_counts()
    {
        var cassette = Recorded("""{"n":1}""", """{"n":2.5,"next":"b"}""");
        foreach (string body in new[] { """{"a":1}""", """{"a":2,"b":true}""" })
            cassette.Entries.Add(new CassetteEntry { Method = "POST", Url = "http://h.test/items", StatusCode = 201, RequestContentType = "application/json", RequestBody = body, ResponseBody = "[]" });
        var schema = SdkSchemaModel.FromCassette(cassette);

        Assert.Equal(("number", "string?"), (Field(schema, "get_itemsResponse", "n"), Field(schema, "get_itemsResponse", "next")));
        Assert.Equal(("int32", "bool?"), (Field(schema, "post_itemsRequest", "a"), Field(schema, "post_itemsRequest", "b")));
        Assert.Equal(("any", true), (schema.Operations[1].ResponseType, schema.Operations[1].ResponseIsArray));
    }

    private static SdkSchema Document(string schemas, string response = "{\"description\":\"ok\"}") => SdkSchemaModel.FromOpenApi(
        "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"},\"servers\":[{\"url\":\"http://h.test\"}],\"paths\":{\"/o\":{\"get\":{\"operationId\":\"get\",\"responses\":{\"200\":" + response + "}}}},\"components\":{\"schemas\":{" + schemas + "}}}");

    [Fact]
    public void A_schema_put_together_with_allOf_has_all_the_fields()
    {
        var schema = Document("""
            "Base":{"type":"object","required":["id"],"properties":{"id":{"type":"integer"},"kind":{"type":"string"}}},
            "Order":{"allOf":[{"$ref":"#/components/schemas/Base"},{"type":"object","required":["total"],"properties":{"total":{"type":"number"},"kind":{"$ref":"#/components/schemas/Kind"}}}]},
            "Kind":{"type":"string","enum":["a","b"]},
            "Strict":{"allOf":[{"$ref":"#/components/schemas/Base"},{"required":["kind"]}]},
            "Alias":{"allOf":[{"$ref":"#/components/schemas/Kind"}]},
            "Holder":{"type":"object","properties":{
              "order":{"description":"The order","allOf":[{"$ref":"#/components/schemas/Order"},{"description":"see above"}]},
              "kind":{"$ref":"#/components/schemas/Alias"},
              "short":{"allOf":[{"type":"string"},{"maxLength":3}]},
              "maybe":{"anyOf":[{"$ref":"#/components/schemas/Base"},{"type":"null"}]},
              "self":{"allOf":[{"$ref":"#/components/schemas/Holder"}]}}},
            "Loop":{"allOf":[{"$ref":"#/components/schemas/Loop"}]},
            "Either":{"oneOf":[{"$ref":"#/components/schemas/Base"},{"$ref":"#/components/schemas/Kind"}]}
            """, "{\"description\":\"ok\",\"content\":{\"application/json\":{\"schema\":{\"$ref\":\"#/components/schemas/Order\"}}}}");

        Assert.Equal("Order", schema.Operations.Single().ResponseType);
        Assert.Equal(["int32", "number", "Kind?"], new[] { "id", "total", "kind" }.Select(name => Field(schema, "Order", name)));
        Assert.Equal(("int32", "string"), (Field(schema, "Strict", "id"), Field(schema, "Strict", "kind")));
        Assert.Equal(["Order?", "Kind?", "string?", "Base?", "Holder?"], new[] { "order", "kind", "short", "maybe", "self" }.Select(name => Field(schema, "Holder", name)));
        Assert.Equal("the schema Either is a choice of several (oneOf, anyOf): what uses it has no type in the client", Assert.Single(schema.Warnings));
    }

    [Theory]
    [InlineData("{\"application/pdf\":{\"schema\":{\"type\":\"string\",\"format\":\"binary\"}}}", true)]
    [InlineData("{\"image/png\":{}}", true)]
    [InlineData("{\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\":{}}", true)]
    [InlineData("{\"application/octet-stream\":{\"schema\":{\"type\":\"string\"}}}", true)]
    [InlineData("{\"text/csv\":{\"schema\":{\"type\":\"string\"}}}", false)]
    [InlineData("{\"application/xml\":{}}", false)]
    [InlineData("{\"*/*\":{\"schema\":{\"type\":\"string\"}}}", false)]
    [InlineData("{\"application/json\":{\"schema\":{\"type\":\"object\"}},\"application/pdf\":{}}", false)]
    public void A_file_comes_back_as_bytes(string content, bool isFile)
    {
        var schema = Document("", "{\"description\":\"ok\",\"content\":" + content + "}");
        Assert.Equal(isFile, schema.Operations.Single().ResponseIsBinary);
        Assert.Equal(isFile, SdkGenerator.Generate("csharp", schema).Contains("Task<byte[]> GetAsync"));
        Assert.Equal(isFile, SdkGenerator.Generate("typescript", schema).Contains("Promise<ArrayBuffer>"));
        Assert.Equal(isFile, SdkGenerator.Generate("python", schema).Contains("return resp.read()"));
    }

    [Fact]
    public void A_recorded_file_comes_back_as_bytes()
    {
        var cassette = new CassetteDocument();
        cassette.Entries.Add(new CassetteEntry { Method = "GET", Url = "http://h.test/a.pdf", StatusCode = 200, ResponseBody = "/9j/4A==", ResponseBodyEncoding = "base64" });
        Assert.True(SdkSchemaModel.FromCassette(cassette).Operations.Single().ResponseIsBinary);
        Assert.True(SdkSchemaModel.FromOpenApi("""
            {"swagger":"2.0","info":{"title":"T","version":"1"},"host":"h.test","paths":{"/f":{"get":{"operationId":"f","produces":["application/pdf"],"responses":{"200":{"description":"ok","schema":{"type":"file"}}}}}}}
            """).Operations.Single().ResponseIsBinary);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_powershell_snippet_sends_its_cookies_and_headers_with_windows_powershell()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        var request = new CodeRequest("GET", server.BaseUrl + "/ps", [new("Cookie", "sid=a=1; it's=$x"), new("X-A", "1"), new("Connection", "close")], null);
        string snippet = CodeGenerator.Generate("powershell", request);
        Assert.DoesNotContain("PowerShell 7", snippet);

        string file = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".ps1");
        File.WriteAllText(file, snippet);
        try
        {
            using var shell = Process.Start(new ProcessStartInfo("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", file]) { RedirectStandardError = true, RedirectStandardOutput = true })!;
            string error = await shell.StandardError.ReadToEndAsync();
            await shell.WaitForExitAsync();
            Assert.True(shell.ExitCode == 0 && error.Length == 0, error);
        }
        finally { File.Delete(file); }

        var sent = Assert.Single(server.Requests);
        Assert.Equal(("sid=a=1; it's=$x", "1"), (sent.Header("Cookie"), sent.Header("X-A")));
    }

    [Theory]
    [InlineData("Range", "bytes=0-5")]
    [InlineData("Expect", "100-continue")]
    [InlineData("Cookie", "a=1,2")]
    public void A_header_that_windows_powershell_refuses_has_a_note(string name, string value) =>
        Assert.Contains($"needs PowerShell 7 or later: Windows PowerShell 5.1 has no way to send this {name} header",
            CodeGenerator.Generate("powershell", new CodeRequest("GET", "http://h.test/", [new(name, value)], null)));

    [Fact]
    public void The_place_of_a_finding_is_a_path_and_the_address_stands_beside_it()
    {
        var report = new SecurityAuditReport("https://api.corp:8443/", DateTime.UtcNow, 200, null, null, [new AuditFinding("R1", "title", AuditSeverity.High, "detail", "fix", "https://u:pw@api.corp:8443/v1/orders?key=1")]);
        using var sarif = JsonDocument.Parse(SarifWriter.Write(report, "4"));
        var result = sarif.RootElement.GetProperty("runs")[0].GetProperty("results")[0];
        var location = result.GetProperty("locations")[0];
        Assert.Equal("api.corp_8443/v1/orders", location.GetProperty("physicalLocation").GetProperty("artifactLocation").GetProperty("uri").GetString());
        Assert.Equal(1, location.GetProperty("physicalLocation").GetProperty("region").GetProperty("startLine").GetInt32());
        Assert.Equal("https://api.corp:8443/v1/orders", location.GetProperty("logicalLocations")[0].GetProperty("fullyQualifiedName").GetString());
        Assert.EndsWith("Address: https://api.corp:8443/v1/orders", result.GetProperty("message").GetProperty("text").GetString());
    }

    [Fact]
    public void A_srcset_is_read_as_a_browser_reads_it()
    {
        var links = LinkExtractor.Extract("""
            <img srcset="data:image/gif;base64,R0lGOD/lhAQA==" src="ok.png">
            <img srcset="a.png 1x, b,c.png 2x,d.png, e.png">
            """, new Uri("http://h.test/p/"), css: false);
        Assert.Equal(["a.png", "b,c.png", "d.png", "e.png", "ok.png"], links.Select(l => l.AbsolutePath["/p/".Length..]).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Map_follows_a_link_with_an_entity_in_it()
    {
        await using var server = new RawHttpServer(r => RawHttpServer.Response(200, "OK",
            r.Path == "/" ? "<a href=\"reports.html?year=2026&amp;month=12\">r</a>" : "<p>x</p>", "Content-Type: text/html"));
        string dir = Directory.CreateTempSubdirectory("certapi-map-").FullName;
        try { _ = StreamsKit.Run(5, "map", server.BaseUrl + "/", "--openapi", Path.Combine(dir, "o.json")); }
        finally { Directory.Delete(dir, true); }
        Assert.Contains("/reports.html?year=2026&month=12", server.Requests.Select(r => r.Path));
    }
}
