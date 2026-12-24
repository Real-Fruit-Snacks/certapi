using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What `certapi twin` answers: only the programs of this machine, with the recorded answer to
/// the request that was made, and with ids of the type the specification gives them.</summary>
public class TwinAnswersTests
{
    private const string Orders = """
        {"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{
          "/orders":{"get":{"responses":{"200":{"description":"ok"}}},"post":{"responses":{"201":{"description":"ok"}}}},
          "/orders/{id}":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"}}}}}}}},
         "components":{"schemas":{"Order":{"type":"object","properties":{"id":{"type":"ID_TYPE"},"total":{"type":"number"}}}}}}
        """;

    /// <summary>One request as it is written, and the whole answer to it.</summary>
    private static async Task<string> SendAsync(int port, string head, string body = "")
    {
        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.UTF8.GetBytes(
            head.ReplaceLineEndings("\r\n") + $"\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n" + body));
        using var reader = new StreamReader(stream);
        return await reader.ReadToEndAsync().WaitAsync(Wire.Limit);
    }

    private static string Body(string answer) => answer[(answer.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];

    private static Task<string> CallAsync(int port, string method, string path, string body = "") =>
        SendAsync(port, $"{method} {path} HTTP/1.1\nHost: localhost:{port}\nContent-Type: application/json", body);

    [Fact]
    public async Task Another_site_s_page_and_a_foreign_host_name_reach_neither_the_twin_nor_the_site_behind_diff()
    {
        using var dir = new Folder();
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "[]", "Content-Type: application/json"));
        await using var twin = await RunningCommand.StartAsync(port =>
            ["twin", "--openapi", dir.File("api.json", Orders.Replace("ID_TYPE", "integer")), "--port", $"{port}", "--diff", site.BaseUrl]);

        string form = await SendAsync(twin.Port,
            $"POST /orders HTTP/1.1\nHost: 127.0.0.1:{twin.Port}\nOrigin: https://evil.example\nSec-Fetch-Site: cross-site\nSec-Fetch-Mode: no-cors\nContent-Type: text/plain",
            """{"total":999}""");
        string rebound = await SendAsync(twin.Port, $"DELETE /orders/1 HTTP/1.1\nHost: evil.example:{twin.Port}");
        string own = await CallAsync(twin.Port, "GET", "/orders");
        await ServersTests.WaitUntil(() => !site.Requests.IsEmpty);

        Assert.StartsWith("HTTP/1.1 403 ", form);
        Assert.StartsWith("HTTP/1.1 421 ", rebound);
        Assert.StartsWith("HTTP/1.1 200 ", own);
        Assert.Equal("[]", Body(own));   // the refused POST stored nothing
        // Copies go out in the order the requests came in, so a copy of a refused one would be here.
        Assert.Equal("GET /orders HTTP/1.1", site.Requests.First().RequestLine);
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("127.0.0.1")]
    [InlineData("[::1]")]
    [InlineData("api.localhost")]
    public async Task Every_name_of_this_machine_is_answered(string host)
    {
        using var dir = new Folder();
        await using var twin = await RunningCommand.StartAsync(port =>
            ["twin", "--openapi", dir.File("api.json", Orders.Replace("ID_TYPE", "integer")), "--port", $"{port}"]);

        Assert.StartsWith("HTTP/1.1 200 ", await SendAsync(twin.Port, $"GET /orders HTTP/1.1\nHost: {host}:{twin.Port}"));
    }

    [Fact]
    public async Task A_recorded_session_answers_by_query_in_order_and_with_its_headers()
    {
        static string Entry(string method, string pathAndQuery, int status, string body, string headers = "") =>
            $"{{\"time\":1,\"request\":{{\"method\":\"{method}\",\"url\":\"https://api.x{pathAndQuery}\"}},\"response\":{{\"status\":{status}," +
            "\"headers\":[{\"name\":\"Content-Encoding\",\"value\":\"gzip\"},{\"name\":\"Content-Length\",\"value\":\"999\"}" + headers + "]," +
            "\"content\":{\"mimeType\":\"application/json\",\"text\":" + JsonSerializer.Serialize(body) + "}}}";
        using var dir = new Folder();
        string har = dir.File("session.har", "{\"log\":{\"version\":\"1.2\",\"entries\":[" + string.Join(",",
            Entry("GET", "/items?page=1", 200, """{"page":1}"""),
            Entry("GET", "/items?page=2", 203, """{"page":2}"""),
            Entry("GET", "/old", 302, "", """,{"name":"Location","value":"/new"},{"name":"X-Rate","value":"7"}"""),
            Entry("POST", "/poll", 200, """{"state":"pending"}"""),
            Entry("POST", "/poll", 200, """{"state":"done"}""")) + "]}}");
        await using var twin = await RunningCommand.StartAsync(port => ["twin", "--har", har, "--port", $"{port}"]);

        string second = await CallAsync(twin.Port, "GET", "/items?page=2");
        Assert.StartsWith("HTTP/1.1 203 ", second);
        Assert.Equal("""{"page":2}""", Body(second));
        Assert.DoesNotContain("Content-Encoding", second);
        Assert.Contains("Content-Length: 10\r\n", second);
        Assert.Equal("""{"page":1}""", Body(await CallAsync(twin.Port, "GET", "/items?page=1")));

        string moved = await CallAsync(twin.Port, "GET", "/old");
        Assert.StartsWith("HTTP/1.1 302 ", moved);
        Assert.Contains("Location: /new\r\n", moved);
        Assert.Contains("X-Rate: 7\r\n", moved);

        var states = new List<string>();
        for (int i = 0; i < 3; i++) states.Add(Body(await CallAsync(twin.Port, "POST", "/poll")));
        Assert.Equal(["""{"state":"pending"}""", """{"state":"done"}""", """{"state":"done"}"""], states);
    }

    [Fact]
    public async Task Ids_keep_the_type_they_were_sent_with_and_new_ones_have_the_type_of_the_specification()
    {
        using var dir = new Folder();
        await using var twin = await RunningCommand.StartAsync(port =>
            ["twin", "--openapi", dir.File("api.json", Orders.Replace("ID_TYPE", "integer")), "--port", $"{port}"]);
        async Task<string> IdAsync(string method, string path, string body = "")
        {
            using var answer = JsonDocument.Parse(Body(await CallAsync(twin.Port, method, path, body)));
            return answer.RootElement.GetProperty("id").GetRawText();
        }

        Assert.Equal("7", await IdAsync("POST", "/orders", """{"id":7,"total":1}"""));
        Assert.Equal(JsonValueKind.Number, JsonDocument.Parse(await IdAsync("POST", "/orders", """{"total":1}""")).RootElement.ValueKind);
        Assert.Equal("7", await IdAsync("GET", "/orders/7"));
        Assert.Equal("7", await IdAsync("PATCH", "/orders/7", """{"total":2}"""));
        Assert.Equal("7", await IdAsync("PUT", "/orders/7", """{"id":7,"total":3}"""));
        Assert.Equal("8", await IdAsync("PUT", "/orders/8", """{"total":4}"""));
        Assert.Equal("7", await IdAsync("GET", "/orders/7"));
    }

    [Fact]
    public async Task A_new_item_does_not_take_the_place_of_one_that_was_posted_with_an_id()
    {
        using var dir = new Folder();
        await using var twin = await RunningCommand.StartAsync(port =>
            ["twin", "--openapi", dir.File("api.json", Orders.Replace("ID_TYPE", "integer")), "--port", $"{port}"]);
        for (int id = 1; id <= 6; id++) await CallAsync(twin.Port, "POST", "/orders", $$"""{"id":{{id}},"total":{{id}}}""");
        for (int i = 0; i < 4; i++) await CallAsync(twin.Port, "POST", "/orders", """{"total":100}""");
        using var all = JsonDocument.Parse(Body(await CallAsync(twin.Port, "GET", "/orders")));
        Assert.Equal(10, all.RootElement.GetArrayLength());
        Assert.Equal(6, all.RootElement.EnumerateArray().Count(o => o.GetProperty("total").GetInt32() < 100));
    }

    [Fact]
    public async Task An_id_the_specification_calls_a_string_is_made_as_one()
    {
        using var dir = new Folder();
        await using var twin = await RunningCommand.StartAsync(port =>
            ["twin", "--openapi", dir.File("api.json", Orders.Replace("ID_TYPE", "string")), "--port", $"{port}"]);

        using var made = JsonDocument.Parse(Body(await CallAsync(twin.Port, "POST", "/orders", """{"total":1}""")));
        Assert.Equal(JsonValueKind.String, made.RootElement.GetProperty("id").ValueKind);
        using var put = JsonDocument.Parse(Body(await CallAsync(twin.Port, "PUT", "/orders/9", """{"total":1}""")));
        Assert.Equal(JsonValueKind.String, put.RootElement.GetProperty("id").ValueKind);
    }
}
