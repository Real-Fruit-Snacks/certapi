namespace ApiTester.Tests;

/// <summary>`certapi map` resolves the links, forms and scripts of a page as a browser does, against its
/// <c>&lt;base href&gt;</c>.</summary>
public class MapBaseAddressTests
{
    [Fact]
    public async Task Relative_addresses_start_from_the_base_of_the_page()
    {
        await using var portal = new RawHttpServer(r => r.Path switch
        {
            "/app/orders/5" => RawHttpServer.Response(200, "OK",
                """
                <html><!-- <base href="/old/"> --><base href="/app/"><script src="main.js"></script>
                <a href="page2.html">x</a><form action="save" method="post"></form><form method="post"></form></html>
                """, "Content-Type: text/html"),
            "/app/main.js" => RawHttpServer.Response(200, "OK", "fetch('/api/seen')", "Content-Type: application/javascript"),
            "/app/page2.html" => RawHttpServer.Response(200, "OK", "<html></html>", "Content-Type: text/html"),
            "/api/seen" => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"),
            _ => RawHttpServer.Response(404, "Not Found")
        });
        using var folder = new CliFolder();

        var (code, text, err) = folder.Run("map", portal.BaseUrl + "/app/orders/5");

        Assert.True(code == 0, err);
        Assert.Contains("/api/seen", text);
        Assert.Contains("/app/save", text);
        Assert.Contains("/app/orders/", text);   // a form without an action goes to its own page
        var asked = portal.Requests.Select(r => r.Path).ToList();
        Assert.Contains("/app/main.js", asked);
        Assert.Contains("/app/page2.html", asked);
        Assert.DoesNotContain("/app/orders/main.js", asked);
        Assert.DoesNotContain("/app/orders/page2.html", asked);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" action=''")]
    public async Task A_form_without_an_action_goes_to_its_page_when_the_base_is_another_site(string action)
    {
        await using var portal = new RawHttpServer(_ => RawHttpServer.Response(200, "OK",
            $"<base href='https://cdn.example/v1/'><form{action} method='post'></form><form action='save' method='post'></form>", "Content-Type: text/html"));
        using var folder = new CliFolder();

        var (code, text, err) = folder.Run("map", portal.BaseUrl + "/login", "--json", "--no-probe");

        Assert.True(code == 0, err);
        Assert.Contains("\"/login\"", text);
        Assert.DoesNotContain("save", text);
    }

    [Fact]
    public async Task A_base_on_another_site_leads_nowhere()
    {
        await using var portal = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(200, "OK", "<base href='https://cdn.example/'><script src='main.js'></script><a href='/kept'>x</a>", "Content-Type: text/html")
            : RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var folder = new CliFolder();

        folder.Run("map", portal.BaseUrl + "/");

        Assert.All(portal.Requests, r => Assert.Equal("/", r.Path));
    }
}
