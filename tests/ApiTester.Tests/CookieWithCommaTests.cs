using System.Net;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A cookie's value may hold commas, as session cookies of some servers do. Browsers and curl send
/// it back whole.</summary>
public class CookieWithCommaTests
{
    private const string Set = "s=1,2,3; Expires=Fri, 01 Jan 2100 00:00:00 GMT; Path=/";

    [Fact]
    public async Task It_comes_back_whole_after_a_redirect_and_from_the_jar_file()
    {
        await using var server = new RawHttpServer(r => r.Path == "/login"
            ? RawHttpServer.Response(302, "Found", "", "Location: /home", "Set-Cookie: " + Set, "Set-Cookie: t=a, b")
            : RawHttpServer.Response(200, "OK", "x"));
        using var folder = new CliFolder();

        Assert.Equal(0, folder.Run(["send", server.BaseUrl + "/login", "--cookie-jar", folder.File("jar")]).Code);
        Assert.Equal(0, folder.Run(["send", server.BaseUrl + "/next", "--cookie-jar", folder.File("jar")]).Code);
        Assert.Equal(0, folder.Run(["send", server.BaseUrl + "/read", "-b", folder.File("jar")]).Code);

        Assert.Equal(["/login", "/home", "/next", "/read"], server.Requests.Select(r => r.Path));
        Assert.All(server.Requests.Skip(1), r => Assert.Equal("s=1,2,3; t=a, b", r.Header("Cookie")));
        Assert.Contains("\"1,2,3\"", folder.Read("jar"));
    }

    [Fact]
    public void The_gateway_s_jar_keeps_it_and_its_date()
    {
        var jar = new GatewayCookieJar();
        var site = new Uri("https://site.test/a");
        Assert.Equal(1, jar.Store(site, [Set]));
        Assert.Equal("s=1,2,3", jar.Merge(site, null));
        Assert.Equal(1, jar.Store(site, ["s=1,2,3; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"]));
        Assert.Null(jar.Merge(site, null));
    }
}
