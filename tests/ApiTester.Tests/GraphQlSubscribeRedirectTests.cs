using System.Text;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Where <c>graphql subscribe</c> takes the query, the headers and the certificate after a
/// redirect: nowhere but to the origin they were given for.</summary>
public class GraphQlSubscribeRedirectTests
{
    private static RawHttpServer Server(string location, int status = 307) => new(r => r.Path == "/from"
        ? RawHttpServer.Response(status, "Moved", "", "Location: " + location)
        : RawHttpServer.Response(200, "OK", "event: next\ndata: {\"data\":{\"a\":1}}\n\nevent: complete\n\n", "Content-Type: text/event-stream"));

    private static (int Code, string Out, string Err) Subscribe(RawHttpServer server, params string[] options) =>
        Run(5, ["graphql", "subscribe", server.BaseUrl + "/from", "subscription { a }", "-H", "X-Api-Key: SECRETKEY", "-H", "Cookie: sid=SECRET", .. options]);

    [Theory]
    [InlineData(307)]
    [InlineData(302)]
    public async Task Another_server_gets_nothing(int status)
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        await using var first = Server(other.BaseUrl + "/to", status);
        var r = Subscribe(first);
        Assert.Empty(other.Requests);
        Assert.Contains($"the redirect ({status}) to another origin ({other.BaseUrl}/to) is not followed", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public async Task The_same_server_gets_the_subscription_again()
    {
        await using var server = Server("/to");
        var r = Subscribe(server, "--show-redirects");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("{\"data\":{\"a\":1}}", r.Out);
        Assert.Contains("/to", r.Err);
        var sent = server.Requests.ToArray();
        Assert.Equal(["POST /from HTTP/1.1", "POST /to HTTP/1.1"], sent.Select(q => q.RequestLine));
        Assert.Equal(sent[0].Body, sent[1].Body);
        Assert.Equal("SECRETKEY", sent[1].Header("X-Api-Key"));
    }

    [Theory]
    [InlineData("query", "{ a }")]
    [InlineData("introspect", null)]
    public async Task A_query_shows_the_redirects_it_followed(string command, string? query)
    {
        await using var server = new RawHttpServer(r => r.Path == "/from"
            ? RawHttpServer.Response(307, "Moved", "", "Location: /to")
            : RawHttpServer.Response(200, "OK", "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Q\"},\"types\":[]}}}", "Content-Type: application/json"));
        var r = Run(5, [.. new[] { "graphql", command, server.BaseUrl + "/from", query, "-L", "--show-redirects" }.OfType<string>()]);
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains($"{server.BaseUrl}/to", r.Err);
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData("--http2")]
    [InlineData("--http3")]
    public async Task A_version_that_a_subscription_cannot_use_is_refused(string version)
    {
        await using var server = Server("/to");
        var r = Subscribe(server, version);
        Assert.Equal(2, r.Code);
        Assert.Contains("read over HTTP/1.1", r.Err);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task No_redirect_is_followed_when_none_is_wanted()
    {
        await using var server = Server("/to");
        var r = Subscribe(server, "--no-redirect");
        Assert.Single(server.Requests);
        Assert.Contains($"the redirect (307) to {server.BaseUrl}/to was not followed (--no-redirect)", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public async Task A_loop_ends_at_the_number_given()
    {
        await using var server = Server("/from");
        var r = Subscribe(server, "--max-redirs", "2");
        Assert.Equal(3, server.Requests.Count);
        Assert.Contains("more than 2 (--max-redirs)", r.Err);
        Assert.Equal(1, r.Code);
    }
}
