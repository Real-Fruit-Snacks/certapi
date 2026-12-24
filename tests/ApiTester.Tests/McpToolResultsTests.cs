using System.Text.Json;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What `certapi mcp` says about its tools, and what they hand over.</summary>
public class McpToolResultsTests
{
    private const string Spec = """
        {"openapi":"3.0.0","info":{"title":"Orders","version":"1"},"paths":{"/orders/{id}":{"get":{"operationId":"getOrder",
         "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}},{"name":"api_key","in":"query","schema":{"type":"string"}},{"name":"X-Api-Key","in":"header","schema":{"type":"string"}}],
         "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"}}}}}}},
         "/login":{"post":{"operationId":"login","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Login"}}}},"responses":{"200":{"description":"ok"}}}}},
         "components":{"schemas":{"Order":{"type":"object","properties":{"id":{"type":"string"},"total":{"type":"number"},"code":{"type":"string"}}},
           "Login":{"type":"object","required":["password"],"properties":{"password":{"type":"string"},"token":{"type":"string"},"email":{"type":"string"},"client_secret":{"type":"string"}}}}}}
        """;

    private static string Call(int id, string tool, object arguments) => JsonSerializer.Serialize(new
    { jsonrpc = "2.0", id, method = "tools/call", @params = new { name = tool, arguments } });

    private static List<JsonElement> Session(string[] options, params string[] lines)
    {
        string start = """{"jsonrpc":"2.0","id":100,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""";
        var r = StreamsKit.RunWith(null, 5, start + "\n" + string.Join("\n", lines) + "\n", ["mcp", "--allow", "127.0.0.1", .. options]);
        return r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(l => JsonDocument.Parse(l).RootElement).Where(e => e.TryGetProperty("result", out _)).ToList();
    }

    private static JsonElement Result(List<JsonElement> answers, int id) =>
        answers.Single(a => a.GetProperty("id").GetInt32() == id).GetProperty("result");

    private static JsonElement Content(List<JsonElement> answers, int id) =>
        JsonDocument.Parse(Result(answers, id).GetProperty("content")[0].GetProperty("text").GetString()!).RootElement;

    [Theory]
    [InlineData("csharp")]
    [InlineData("typescript")]
    [InlineData("python")]
    public void The_generated_client_is_the_same_with_redaction_on(string language)
    {
        string ask = Call(1, "export_sdk", new { language, source = "inline_openapi", content = Spec });

        string? plain = Content(Session([], ask), 1).GetProperty("code").GetString();
        string? redacted = Content(Session(["--preset", "safe"], ask), 1).GetProperty("code").GetString();

        Assert.Contains("orders", plain);
        Assert.Equal(plain, redacted);
    }

    [Fact]
    public void A_card_number_in_the_generated_client_is_replaced()
    {
        string spec = Spec.Replace("\"/orders/{id}\"", "\"/cards/4111111111111111/{id}\"");

        string? code = Content(Session(["--redact-pii"], Call(1, "export_sdk", new { language = "python", source = "inline_openapi", content = spec })), 1)
            .GetProperty("code").GetString();

        Assert.Contains("def ", code);
        Assert.DoesNotContain("4111111111111111", code);
    }

    [Theory]
    [InlineData("diff_known_good")]
    [InlineData("security_audit")]
    public void A_tool_that_can_send_any_method_is_not_announced_as_read_only(string tool)
    {
        var tools = Result(Session([], """{"jsonrpc":"2.0","id":2,"method":"tools/list"}"""), 2).GetProperty("tools");

        var hints = tools.EnumerateArray().Single(t => t.GetProperty("name").GetString() == tool).GetProperty("annotations");

        Assert.False(hints.GetProperty("readOnlyHint").GetBoolean());
        Assert.True(hints.GetProperty("destructiveHint").GetBoolean());
    }

    [Fact]
    public void The_calls_of_the_last_minute_are_counted_without_a_limit_on_them()
    {
        string list = Call(1, "list_environments", new { });

        var answers = Session([], list, list.Replace("\"id\":1", "\"id\":2"), Call(3, "session_summary", new { }));

        Assert.Equal(2, Find(Content(answers, 3), "callsInLastMinute")!.Value.GetInt32());   // asking is not a call
    }

    [Theory]
    [InlineData(null)]
    [InlineData(5)]
    public void Calls_older_than_a_minute_are_not_counted(int? limit)
    {
        var now = DateTimeOffset.UnixEpoch;
        var tracker = new McpSessionTracker(new McpBudgetOptions { RateLimitPerMinute = limit }, () => now);
        int Counted()
        {
            using var stats = JsonDocument.Parse(tracker.BuildStatsJson(new AppState(), new McpResponseCache()).ToJsonString());
            return Find(stats.RootElement, "callsInLastMinute")!.Value.GetInt32();
        }

        Assert.Null(tracker.CheckBeforeCall("a"));
        now = now.AddSeconds(40);
        Assert.Null(tracker.CheckBeforeCall("b"));
        Assert.Equal(2, Counted());
        now = now.AddSeconds(30);
        Assert.Equal(1, Counted());
        now = now.AddMinutes(5);
        Assert.Equal(0, Counted());
    }

    private static JsonElement? Find(JsonElement at, string name)
    {
        if (at.ValueKind != JsonValueKind.Object) return null;
        foreach (var p in at.EnumerateObject())
            if (p.Name == name) return p.Value;
            else if (Find(p.Value, name) is { } inside) return inside;
        return null;
    }
}
