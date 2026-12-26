using System.Text.Json;

namespace ApiTester.Tests;

/// <summary>graphql_introspect is announced as read-only, so an MCP host may run it without asking.</summary>
public sealed class McpIntrospectionTests
{
    private static string Introspect(RawHttpServer server, object headers, params string[] options) =>
        StreamsKit.RunWith(null, 5, JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0", id = 1, method = "tools/call",
            @params = new { name = "graphql_introspect", arguments = new { url = server.BaseUrl + "/gql", headers } }
        }) + "\n", ["mcp", "--allow", "127.0.0.1", .. options]).Out;

    [Theory]
    [InlineData("X-HTTP-Method-Override", "DELETE")]
    [InlineData("X-HTTP-Method", "put")]
    public async Task It_does_not_carry_a_header_that_asks_for_a_writing_method(string name, string value)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));

        string answer = Introspect(server, new Dictionary<string, string> { [name] = value });

        Assert.Empty(server.Requests);
        Assert.Contains("graphql_introspect only reads", answer);
    }

    [Fact]
    public async Task It_still_carries_every_other_header()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        Introspect(server, new Dictionary<string, string> { ["X-Tenant"] = "blue" });
        Assert.Equal("blue", Assert.Single(server.Requests).Header("X-Tenant"));
    }
}
