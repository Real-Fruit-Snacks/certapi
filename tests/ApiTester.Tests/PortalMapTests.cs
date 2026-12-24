using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi map</c>: the collection it writes can be run, and nothing is written when there
/// was nothing to map.</summary>
public class PortalMapTests
{
    private static RawHttpServer Portal(string page, string script) => new(request => request.Path switch
    {
        "/" => RawHttpServer.Response(200, "OK", page, "Content-Type: text/html"),
        "/app.js" => RawHttpServer.Response(200, "OK", script, "Content-Type: application/javascript"),
        "/missing" => RawHttpServer.Response(404, "Not Found"),
        "/moved" => RawHttpServer.Response(302, "Found", "", "Location: https://sso.example/login?token=SEKRIT"),
        _ => RawHttpServer.Response(200, "OK", "{\"ok\":true}", "Content-Type: application/json")
    });

    private static List<string> Paths(CliFolder folder, string file)
    {
        var folderNode = AppState.LoadFrom(folder.File(file)).Collections.Single();
        return folderNode.Children.Select(c => c.Request!.Path!).ToList();
    }

    [Fact]
    public async Task What_a_script_fills_in_is_a_variable_in_the_collection_and_is_named()
    {
        await using var portal = Portal("<script src=\"/app.js\"></script>",
            "fetch(`/api/v1/items/${id}/sub`); fetch('/api/users/:uid'); fetch(`/files/r-${n}.pdf`); fetch('/api/orders/7'); fetch(`/o/${a ? 1 : 2}/l/${b.c}`)");
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("map", portal.BaseUrl + "/", "--collection", folder.File("c.json"), "--openapi", folder.File("o.json"));

        Assert.True(code == 0, err);
        Assert.Equal(["/api/orders/7", "/api/users/{{id}}", "/api/v1/items/{{id}}/sub", "/files/r-{{id}}.pdf", "/o/{{id}}/l/{{id2}}"],
            Paths(folder, "c.json").Order(StringComparer.Ordinal));
        Assert.Contains("variables in the collection: id, id2.", err);
        Assert.DoesNotContain(portal.Requests, r => r.Path.Contains(':') || r.Path.Contains('$'));   // nor are they probed as written

        using var openApi = JsonDocument.Parse(folder.Read("o.json"));
        Assert.Equal("id", openApi.RootElement.GetProperty("paths").GetProperty("/files/r-{id}.pdf").GetProperty("get")
            .GetProperty("parameters")[0].GetProperty("name").GetString());

        Assert.Equal(0, folder.Run("run", "--all", "--workspace", folder.File("c.json"), "--var", "id=5", "--var", "id2=6").Code);
        Assert.Contains(portal.Requests, r => r.Path == "/api/v1/items/5/sub");
        Assert.Contains(portal.Requests, r => r.Path == "/o/5/l/6");
    }

    [Theory]
    [InlineData("<a href=/dash>x</a><script src=/app.js></script>")]
    [InlineData("<a class=b href='/dash'>x</a><script defer src='/app.js'></script>")]
    [InlineData("<a data-href=\"/no\" href=\"/dash\">x</a><script data-src=\"/no.js\" src=/app.js></script>")]
    public async Task A_script_and_a_link_are_found_with_and_without_quotes(string page)
    {
        await using var portal = Portal(page, "fetch('/api/seen')");
        using var folder = new CliFolder();

        var (code, text, err) = folder.Run("map", portal.BaseUrl + "/");

        Assert.True(code == 0, err);
        Assert.Contains("/api/seen", text);
        Assert.Contains(portal.Requests, r => r.Path == "/dash");
        Assert.DoesNotContain(portal.Requests, r => r.Path.StartsWith("/no", StringComparison.Ordinal));
    }

    [Fact]
    public void A_site_that_cannot_be_reached_is_an_error_and_the_files_are_left_alone()
    {
        using var folder = new CliFolder();
        folder.Write("keep.json", "{\"mine\":1}");

        var (code, text, err) = folder.Run("map", "http://127.0.0.1:1/?api_key=SEKRIT",
            "--openapi", folder.File("keep.json"), "--collection", folder.File("c.json"), "--docs", folder.File("d.md"));

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("error [ConnectionRefused]", err);
        Assert.DoesNotContain("SEKRIT", err + text);
        Assert.Equal("{\"mine\":1}", folder.Read("keep.json"));
        Assert.False(File.Exists(folder.File("c.json")) || File.Exists(folder.File("d.md")));
    }

    [Fact]
    public async Task A_site_whose_certificate_is_refused_is_an_error_with_the_reason()
    {
        using var folder = new CliFolder();
        var made = MockCertificates.Generate(MockTlsMode.Https, folder.File("certs"), MockTlsDefect.Expired);
        await using var server = MockServer.Start(0, MockTlsMode.Https, made.ServerCertificate);

        var (code, _, err) = folder.Run("map", $"https://localhost:{server.Port}/", "--openapi", folder.File("o.json"));

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("it expired on", err);
        Assert.False(File.Exists(folder.File("o.json")));
    }

    [Theory]
    [InlineData("/missing", "404 Not Found")]
    [InlineData("/moved", "it redirects to https://sso.example/login?token=REDACTED")]
    public async Task A_start_page_with_nothing_behind_it_is_an_error_too(string path, string reason)
    {
        await using var portal = Portal("", "");
        using var folder = new CliFolder();

        var (code, _, err) = folder.Run("map", portal.BaseUrl + path, "--openapi", folder.File("o.json"));

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains(reason, err);
        Assert.False(File.Exists(folder.File("o.json")));
    }
}
