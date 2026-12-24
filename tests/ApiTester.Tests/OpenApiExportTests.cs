using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi export openapi</c>: the document says where the operations are, holds no
/// secrets, and what it has no place for is named.</summary>
public class OpenApiExportTests
{
    private static RequestModel At(string method, string url) => new() { Method = method, BaseUrl = url };

    private static JsonElement Export(CliFolder folder, out string messages, params string[] more)
    {
        var (code, _, err) = folder.Run(["export", "openapi", "-o", folder.File("api.json"), .. more]);
        Assert.True(code == 0, err);
        messages = err;
        using var doc = JsonDocument.Parse(folder.Read("api.json"));
        return doc.RootElement.Clone();
    }

    /// <summary>The server an operation is reached at: its own, its path's or the document's.</summary>
    private static string? ServerOf(JsonElement document, string path, string method)
    {
        var item = document.GetProperty("paths").GetProperty(path);
        foreach (var level in new[] { item.GetProperty(method), item, document })
            if (level.TryGetProperty("servers", out var servers)) return servers[0].GetProperty("url").GetString();
        return null;
    }

    [Fact]
    public void Requests_saved_with_full_urls_keep_their_server()
    {
        using var folder = new CliFolder();
        folder.Save(("a", At("GET", "https://a.example.com/v1/me")), ("b", At("POST", "https://b.example.com/v1/me")));

        var document = Export(folder, out _);

        Assert.Equal("https://a.example.com", ServerOf(document, "/v1/me", "get"));
        Assert.Equal("https://b.example.com", ServerOf(document, "/v1/me", "post"));
    }

    [Fact]
    public void A_request_with_the_method_and_path_of_another_host_is_named_as_left_out()
    {
        using var folder = new CliFolder();
        folder.Save(("a", At("GET", "https://a.example.com/v1/me")), ("b", At("GET", "https://b.example.com/v1/me")));

        Export(folder, out string messages);

        Assert.Contains("warning: left out GET https://b.example.com/v1/me", messages);
    }

    [Fact]
    public void A_host_held_in_a_variable_is_a_server_and_not_part_of_the_path()
    {
        using var folder = new CliFolder();
        folder.Save(("a", At("GET", "http://{{host}}/json")));

        var paths = Export(folder, out _).GetProperty("paths").EnumerateObject().Select(p => p.Name);

        Assert.Equal(["/json"], paths);
    }

    [Fact]
    public void A_base_with_a_path_stays_the_server_beside_a_request_saved_with_a_full_url()
    {
        using var folder = new CliFolder();
        folder.Save(("full", At("GET", "https://api.example.com/v1/me?lang=en")),
                    ("based", new RequestModel { BaseUrl = "https://api.example.com/v1", Path = "/items" }));

        var document = Export(folder, out _);

        Assert.Equal("https://api.example.com/v1", document.GetProperty("servers")[0].GetProperty("url").GetString());
        Assert.Equal(["/me", "/items"], document.GetProperty("paths").EnumerateObject().Select(p => p.Name));
        Assert.Equal("lang", document.GetProperty("paths").GetProperty("/me").GetProperty("get").GetProperty("parameters")[0].GetProperty("name").GetString());
    }

    [Fact]
    public void A_password_and_a_key_in_the_base_url_stay_out_of_the_document()
    {
        using var folder = new CliFolder();
        folder.Save(("a", new RequestModel { BaseUrl = "https://svc:UPSECRET@api.example.com", Path = "/x" }),
                    ("b", At("GET", "https://api2.example.com/y?api_key=QSECRET")));

        var document = Export(folder, out _);

        Assert.DoesNotContain("SECRET", folder.Read("api.json"));
        Assert.Equal("https://api.example.com", ServerOf(document, "/x", "get"));
    }

    [Fact]
    public void A_path_variable_is_a_declared_path_parameter()
    {
        using var folder = new CliFolder();
        folder.Save(("a", new RequestModel { BaseUrl = "https://api.example.com", Path = "/items/{{id}}/sub" }));

        var parameter = Export(folder, out _).GetProperty("paths").GetProperty("/items/{id}/sub").GetProperty("get").GetProperty("parameters")[0];

        Assert.Equal("id", parameter.GetProperty("name").GetString());
        Assert.Equal("path", parameter.GetProperty("in").GetString());
        Assert.True(parameter.GetProperty("required").GetBoolean());
    }

    private static string Entry(string method, string url) => $$$"""
        {"startedDateTime":"2026-01-01T00:00:00Z","time":1,"cache":{},"timings":{"send":0,"wait":1,"receive":0},
         "request":{"method":"{{{method}}}","url":"{{{url}}}","httpVersion":"HTTP/1.1","headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":-1},
         "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"cookies":[],"content":{"size":2,"mimeType":"application/json","text":"{}"},"redirectURL":"","headersSize":-1,"bodySize":-1}}
        """;

    private static string Har(params string[] entries) =>
        $$$"""{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{{{string.Join(",", entries)}}}]}}""";

    [Fact]
    public void The_count_for_a_har_of_two_hosts_is_what_is_in_the_file_and_the_rest_is_named()
    {
        using var folder = new CliFolder();
        folder.Write("s.har", Har(
            Entry("GET", "https://app.example/config"), Entry("GET", "https://auth.example/config"), Entry("DELETE", "https://auth.example/session")));

        var document = Export(folder, out string messages, "--from-har", folder.File("s.har"));

        int operations = document.GetProperty("paths").EnumerateObject()
            .Sum(p => p.Value.EnumerateObject().Count(m => m.Name is "get" or "delete"));
        Assert.Contains($"Exported {operations} operation(s)", messages);
        Assert.Contains("warning: left out GET https://auth.example/config", messages);
        Assert.Contains("--host", messages);
        Assert.Equal("https://auth.example", ServerOf(document, "/session", "delete"));
    }

    [Fact]
    public void An_id_templated_in_a_har_path_is_a_declared_parameter()
    {
        using var folder = new CliFolder();
        folder.Write("s.har", Har(Entry("GET", "https://app.example/orders/4711"), Entry("GET", "https://app.example/orders/4712")));

        var get = Export(folder, out _, "--from-har", folder.File("s.har")).GetProperty("paths").GetProperty("/orders/{id}").GetProperty("get");

        Assert.Equal("id", get.GetProperty("parameters")[0].GetProperty("name").GetString());
    }

    [Fact]
    public void A_multipart_request_lists_its_fields_without_the_local_file_name()
    {
        using var folder = new CliFolder();
        folder.Save(("up", new RequestModel
        {
            Method = "POST", BaseUrl = "https://api.example.com", Path = "/up", IsMultipart = true,
            FormParts = { new FormPart { Name = "note", Value = "hi" }, new FormPart { Name = "pic", IsFile = true, Value = @"C:\Users\someone\p.png" } }
        }));

        var schema = Export(folder, out _).GetProperty("paths").GetProperty("/up").GetProperty("post")
            .GetProperty("requestBody").GetProperty("content").GetProperty("multipart/form-data").GetProperty("schema");

        Assert.Equal("binary", schema.GetProperty("properties").GetProperty("pic").GetProperty("format").GetString());
        Assert.DoesNotContain("someone", folder.Read("api.json"));
    }
}
