using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What a server is configured or recorded with reaches the client as it is: text in its own
/// charset, header characters outside ASCII, a header with several values, and each client's own session.</summary>
public class ServedAsRecordedTests
{
    [Theory]
    [InlineData("text/html; charset=iso-8859-1", "Zo\u00eb \u20ac", new byte[] { 0x5A, 0x6F, 0xEB, 0x20, 0x80 })]
    [InlineData("text/html; charset=\"windows-1252\"", "\u007f\u2019", new byte[] { 0x7F, 0x92 })]
    [InlineData("text/html; charset=utf-16le", "\u00eb", new byte[] { 0xEB, 0x00 })]
    [InlineData("text/html; charset=utf-8", "\u00eb", new byte[] { 0xC3, 0xAB })]
    [InlineData("text/html", "\u00eb", new byte[] { 0xC3, 0xAB })]
    // No byte for it there, so the text is kept and not the charset.
    [InlineData("text/html; charset=iso-8859-1", "\u4e2d", new byte[] { 0xE4, 0xB8, 0xAD })]
    public async Task Recorded_text_is_sent_in_the_charset_its_header_names(string type, string text, byte[] expected)
    {
        using var folder = new Folder();
        string har = folder.File("r.har", """
            {"log":{"version":"1.2","entries":[{"time":1,"request":{"method":"GET","url":"https://api.example/a","headers":[],"queryString":[]},
             "response":{"status":200,"headers":[{"name":"Content-Type","value":"TYPE"}],"content":{"size":1,"mimeType":"TYPE","text":"CONTENT"}}}]}}
            """.Replace("TYPE", type.Replace("\"", "\\\"")).Replace("CONTENT", text));
        foreach (string command in new[] { "mock", "twin" })
        {
            await using var server = await RunningCommand.StartAsync(port => [command, "--har", har, "--port", $"{port}"]);
            Assert.Equal(Encoding.Latin1.GetString(expected), (await Wire.SendAsync(server.Port, "GET /a HTTP/1.1", "Connection: close")).Body);
        }
    }

    [Fact]
    public async Task A_mock_route_sends_each_value_of_a_header_and_every_character_of_it()
    {
        using var folder = new Folder();
        string routes = folder.File("routes.json", """
            {"routes":[{"path":"/a","respond":{"status":200,"headers":{"Set-Cookie":["a=1","b=2"],"X-Name":"Zoë","X-Odd":{"a":1}},"body":"ok"}}]}
            """);
        await using var mock = await RunningCommand.StartAsync(port => ["mock", "--routes", routes, "--port", $"{port}"]);

        string text = Encoding.UTF8.GetString(Encoding.Latin1.GetBytes((await Wire.SendAsync(mock.Port, "GET /a HTTP/1.1", "Connection: close")).Text));
        Assert.Contains("Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n", text);
        Assert.Contains("X-Name: Zoë\r\n", text);
        Assert.DoesNotContain("X-Odd", text);
        Assert.Contains("X-Odd", mock.Error);

        // The built-in echo reads them as well.
        await using var echo = await RunningCommand.StartAsync(port => ["mock", "--port", $"{port}"]);
        Assert.Contains("café", System.Text.RegularExpressions.Regex.Unescape(Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(
            (await Wire.SendAsync(echo.Port, "GET /echo HTTP/1.1", "X-U: café", "Connection: close")).Body))));
    }

    [Fact]
    public void Mock_names_its_own_option_in_a_wrong_origin()
    {
        var r = StreamsKit.Run(5, "mock", "--cors", "app.test", "--port", "0");
        Assert.Equal(ExitCodes.Usage, r.Code);
        Assert.Contains("--cors expects", r.Err);
    }

    [Fact]
    public async Task One_MCP_client_that_ends_its_session_ends_no_other()
    {
        await using var server = new McpHttpServer(new McpServer([], "test"), 0, "token");
        server.Start();
        using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}"), Timeout = Wire.Limit };

        string a = await StartAsync(), b = await StartAsync(), c = await StartAsync();
        Assert.Equal(3, new[] { a, b, c }.Distinct().Count());

        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, a, null)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, c, null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Post, a, List)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(HttpMethod.Delete, c, null)).StatusCode);
        var still = await SendAsync(HttpMethod.Post, b, List);
        Assert.Equal(HttpStatusCode.OK, still.StatusCode);
        Assert.Equal(b, still.Headers.GetValues("Mcp-Session-Id").Single());

        async Task<string> StartAsync()
        {
            var answer = await SendAsync(HttpMethod.Post, null,
                """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""");
            Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
            return answer.Headers.GetValues("Mcp-Session-Id").Single();
        }

        Task<HttpResponseMessage> SendAsync(HttpMethod method, string? session, string? body)
        {
            var request = new HttpRequestMessage(method, "/mcp");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "token");
            if (session is not null) request.Headers.Add("Mcp-Session-Id", session);
            if (body is not null) request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            return http.SendAsync(request);
        }
    }

    private const string List = """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""";

    [Fact]
    public void The_lists_of_a_gateway_name_every_setting()
    {
        using var folder = new Folder();
        string config = folder.File("p.json", """
            {"profiles":{"sv":{"serve":{"maxConnections":3,"maxRequests":4,"connectionLifetime":5,"retry":6,"rewriteBody":true,
             "sites":[{"name":"api","upstream":"https://10.0.0.1","sni":"api.test"}]}}}}
            """);
        var output = new StringWriter();
        Assert.Equal(0, CliApp.Run(["config", "show", "--config", config, "--profile", "sv"], output, output, services: RunningCommand.Services(default)));
        string shown = output.ToString();
        foreach (string line in new[] { "maxConnections", "maxRequests", "connectionLifetime", "retry", "rewriteBody" })
            Assert.Contains("serve." + line, shown);
        Assert.Contains("sni api.test", shown);

        string bundle = ServeSummary.Gateway(new ServeSummary.GatewayFacts
            { BrowserBundle = true, Browser = ["cors (https://app.test)", "rewrite-cookies", "rewrite-body"] });
        Assert.Contains("browser · cors (https://app.test) · rewrite-body", bundle);
        Assert.DoesNotContain("rewrite-cookies", bundle);
    }
}
