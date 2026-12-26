using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Of a site's upstream in a --routes file the scheme, the host and the port are used. A path in it is
/// dropped, and the site has a note that says so and where the path belongs.</summary>
public class RoutesFileUpstreamTests
{
    private static GatewayRouteSpec Site(string site) => Assert.Single(GatewayRoutesFile.Parse("[" + site + "]", "routes.json"));

    [Theory]
    [InlineData("""{"name":"hr","upstream":"https://hr.example/app"}""", "site 'hr'", "request /hr/app/… to reach /app/….")]
    [InlineData("""{"name":"hr","upstream":"https://hr.example/app/"}""", "site 'hr'", "request /hr/app/… to reach /app/….")]
    [InlineData("""{"prefix":"/people/","upstream":"https://hr.example/app/v1"}""", "site '/people/'", "request /people/app/v1/… to reach /app/v1/….")]
    [InlineData("""{"prefix":"/","url":"https://hr.example/app"}""", "site '/'", "request /app/… to reach /app/….")]
    public void A_path_is_told_about(string site, string which, string where)
    {
        var spec = Site(site);
        Assert.Equal("https://hr.example/", spec.Upstream.AbsoluteUri);
        Assert.StartsWith($"--routes routes.json: {which}: upstream https://hr.example/app", spec.Note);
        Assert.EndsWith("only the scheme, host and port are used; " + where, spec.Note);
    }

    [Fact]
    public void A_key_in_it_is_not_repeated() =>
        Assert.DoesNotContain("SYNTH", Site("""{"name":"hr","upstream":"https://hr.example/a?api_key=SYNTH"}""").Note);

    [Theory]
    [InlineData("https://hr.example")]
    [InlineData("https://hr.example/")]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("HTTPS://HR.example:443/")]
    public void Without_one_there_is_nothing_to_say(string upstream) =>
        Assert.Null(Site($$"""{"name":"hr","upstream":"{{upstream}}"}""").Note);
}
