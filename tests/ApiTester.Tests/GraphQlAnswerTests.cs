using System.Text.Json.Nodes;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What graphql says about an answer that is refused or incomplete, and the text it prints.</summary>
public class GraphQlAnswerTests
{
    [Theory]
    [InlineData("200 OK", "{\"errors\":[{\"message\":\"not allowed\"}],\"data\":null}", "[x] graphql query error: [{\"message\":\"not allowed\"}]")]
    [InlineData("400 Bad Request", "{\"errors\":[{\"message\":\"no field a\"}]}", "[x] graphql query returned HTTP 400: [{\"message\":\"no field a\"}]")]
    [InlineData("502 Bad Gateway", "<p>down</p>", "[x] graphql query returned HTTP 502: <p>down</p>")]
    [InlineData("200 OK", "<html>Sign in</html>", "is not a GraphQL response")]
    [InlineData("200 OK", "{\"data\":{\"me\":{}}}", "[x] graphql query --select: Property 'name' not found.")]
    public void A_selection_that_fails_after_the_query_was_sent_says_why_and_exits_1(string status, string body, string said)
    {
        using var server = Peer.Http("application/json", body, status);
        var r = Run(5, "graphql", "query", server.Http(), "{a}", "--select", "data.me.name");
        Assert.Contains(said, r.Err);
        Assert.Equal("", r.Out);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void A_selection_from_a_partial_answer_is_printed_beside_the_errors()
    {
        using var server = Peer.Http("application/json", "{\"errors\":[{\"message\":\"b failed\"}],\"data\":{\"a\":\"1\",\"b\":null}}");
        var r = Run(5, "graphql", "query", server.Http(), "{a b}", "--select", "data.a");
        Assert.Equal("1", r.Out.Trim());
        Assert.Contains("b failed", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Theory]
    [InlineData("200 OK", "<html>Sign in</html>", "Could not parse GraphQL introspection response")]
    [InlineData("200 OK", "{\"ok\":true}", "Could not parse GraphQL introspection response")]
    [InlineData("400 Bad Request", "{\"errors\":[{\"message\":\"introspection is disabled\"}]}", "returned HTTP 400: [{\"message\":\"introspection is disabled\"}]")]
    public void A_refused_introspection_says_why_and_exits_1(string status, string body, string said)
    {
        using var server = Peer.Http("application/json", body, status);
        var r = Run(5, "graphql", "introspect", server.Http());
        Assert.Contains(said, r.Err);
        Assert.Equal(1, r.Code);
    }

    private static JsonObject Named(string kind, string name) => new() { ["kind"] = kind, ["name"] = name };
    private static JsonObject Wrap(string kind, JsonObject inner) => new() { ["kind"] = kind, ["name"] = null, ["ofType"] = inner };

    /// <summary>[[[Float!]!]!]!, described as deep as the query asks for.</summary>
    private static string Schema(int levels)
    {
        var type = Named("SCALAR", "Float");
        foreach (string kind in new[] { "NON_NULL", "LIST", "NON_NULL", "LIST", "NON_NULL", "LIST", "NON_NULL" })
            type = Wrap(kind, type);
        var at = type;
        for (int i = 0; i < levels && at["ofType"] is JsonObject inner; i++) at = inner;
        at.Remove("ofType");
        return new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["__schema"] = new JsonObject
                {
                    ["queryType"] = new JsonObject { ["name"] = "Query" },
                    ["types"] = new JsonArray(
                        new JsonObject
                        {
                            ["kind"] = "OBJECT", ["name"] = "Query",
                            ["fields"] = new JsonArray(new JsonObject
                            {
                                ["name"] = "coords", ["type"] = type,
                                ["args"] = new JsonArray(
                                    new JsonObject { ["name"] = "limit", ["type"] = Wrap("NON_NULL", Named("SCALAR", "Int")), ["defaultValue"] = "10" },
                                    new JsonObject { ["name"] = "unit", ["type"] = Named("SCALAR", "String"), ["defaultValue"] = null })
                            })
                        },
                        new JsonObject
                        {
                            ["kind"] = "INPUT_OBJECT", ["name"] = "Paging",
                            ["inputFields"] = new JsonArray(new JsonObject { ["name"] = "first", ["type"] = Wrap("NON_NULL", Named("SCALAR", "Int")), ["defaultValue"] = "20" })
                        })
                }
            }
        }.ToJsonString();
    }

    /// <summary>How many nested ofType the query's TypeRef fragment asks for.</summary>
    private static int LevelsAsked(string body)
    {
        string fragment = JsonNode.Parse(body)!["query"]!.GetValue<string>().Split("fragment TypeRef")[1];
        return fragment.Split("ofType").Length - 1;
    }

    [Fact]
    public async Task Sdl_has_the_types_of_nested_lists_and_the_default_values()
    {
        await using var server = new RawHttpServer(r => RawHttpServer.Response(200, "OK",
            Schema(LevelsAsked(System.Text.Encoding.UTF8.GetString(r.Body))), "Content-Type: application/json"));
        var r = Run(5, "graphql", "introspect", server.BaseUrl, "--sdl");
        Assert.Contains("coords(limit: Int! = 10, unit: String): [[[Float!]!]!]!", r.Out);
        Assert.Contains("first: Int! = 20", r.Out);
        Assert.DoesNotContain("Any", r.Err);
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public void Sdl_with_a_type_the_server_cut_off_says_so()
    {
        using var server = Peer.Http("application/json", Schema(4));
        var r = Run(5, "graphql", "introspect", server.Http(), "--sdl");
        Assert.Contains("coords(limit: Int! = 10, unit: String): [[Any]!]!", r.Out);
        Assert.Contains("1 type(s) are lists nested deeper than the server described them, and are written as Any.", r.Err);
    }

    [Fact]
    public void A_query_prints_text_as_the_server_wrote_it()
    {
        using var server = Peer.Http("application/json", "{\"data\":{\"b\":{\"t\":\"Zürich <b> it's\"}}}");
        Assert.Equal("{\"t\":\"Zürich <b> it's\"}", Run(5, "graphql", "query", server.Http(), "{b}", "--select", "data.b").Out.Trim());
        Assert.Contains("\"t\": \"Zürich <b> it's\"", Run(5, "graphql", "query", server.Http(), "{b}").Out);
    }

    [Theory]
    [InlineData]
    [InlineData("--json")]
    public void A_websocket_event_prints_text_as_the_server_wrote_it(params string[] more)
    {
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            await ReceiveAsync(socket, ct);
            await SendAsync(socket, "{\"type\":\"connection_ack\"}", ct);
            await ReceiveAsync(socket, ct);
            await SendAsync(socket, "{\"id\":\"1\",\"type\":\"next\",\"payload\":{\"data\":\"café <b>\"}}", ct);
            await ReceiveAsync(socket, ct);
        });
        var r = Run(5, ["graphql", "subscribe", server.Ws, "subscription{t}", "--max-events", "1", .. more]);
        Assert.EndsWith("{\"data\":\"café <b>\"}", r.Out.Trim());
    }

    [Fact]
    public async Task A_subscription_stopped_before_it_is_acknowledged_says_cancelled()
    {
        using var stop = new CancellationTokenSource();
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            await ReceiveAsync(socket, ct);   // connection_init
            stop.Cancel();
            await ReceiveAsync(socket, ct);
        });
        var r = await StoppableRun.Async(stop.Token, "graphql", "subscribe", server.Ws, "subscription{t}");
        Assert.Contains("cancelled before connection_ack", r.Err);
        Assert.Equal(1, r.Code);
    }
}
