using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What the gateway answers itself reaches a caller that asked with HEAD: the status and the
/// headers a GET would get, and no body.</summary>
public class GatewayHeadAnswerTests
{
    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_head_request_gets_the_gateway_s_own_answer_without_a_body(bool h2)
    {
        int closed = ServeFixture.FreePort();
        await using var serve = await RunningCommand.StartAsync(port => ["serve", "--upstream", $"dead=http://127.0.0.1:{closed}", "--port", $"{port}",
            "--no-config", "--no-proxy", .. h2 ? new[] { "--h2-listener" } : []]);

        foreach (var (path, status) in new[] { ("/dead/x", 502), ("/nowhere", 404), ("/_certapi/health", 200), ("/_certapi/none", 404) })
        {
            var get = await Wire.SendAsync(serve.Port, $"GET {path} HTTP/1.1", "Connection: close");
            var head = await Wire.SendAsync(serve.Port, $"HEAD {path} HTTP/1.1", "Connection: close");
            Assert.StartsWith($"HTTP/1.1 {status} ", get.Text);
            if (status != 404) Assert.NotEqual("", get.Body);
            Assert.StartsWith($"HTTP/1.1 {status} ", head.Text);
            Assert.Equal("", head.Body);
            Assert.True(head.Ended);
        }
    }

    [Fact]
    public async Task A_recorded_answer_has_no_body_for_head()
    {
        using var folder = new Folder();
        string har = folder.File("s.har", Recording("HEAD", "text/plain", "never sent"));
        await using var serve = await RunningCommand.StartAsync(port => ["serve", "http://site.test", "--port", $"{port}", "--no-config", "--replay", har]);

        var head = await Wire.SendAsync(serve.Port, "HEAD /x HTTP/1.1", "Connection: close");

        Assert.StartsWith("HTTP/1.1 200 ", head.Text);
        Assert.Equal("", head.Body);
    }

    internal static string Recording(string method, string type, string body, string headers = "", int status = 200) => $$$"""
        {"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":1,
          "request":{"method":"{{{method}}}","url":"http://site.test/x","httpVersion":"HTTP/1.1","headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":-1},
          "response":{"status":{{{status}}},"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{{headers}}}],"cookies":[],
            "content":{"size":1,"mimeType":"{{{type}}}","text":{{{System.Text.Json.JsonSerializer.Serialize(body)}}}},"redirectURL":"","headersSize":-1,"bodySize":-1},
          "cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}
        """;
}
