using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>--safe-mode: a GET with a header that asks the server for DELETE is a DELETE.</summary>
public sealed class SafeModeOverrideTests
{
    [Fact]
    public async Task No_command_sends_a_header_that_asks_for_a_writing_method()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}",
            "Access-Control-Allow-Origin: *", "Access-Control-Allow-Headers: X-HTTP-Method-Override"));
        using var folder = new CliFolder();
        string url = server.BaseUrl + "/x";
        const string header = "X-HTTP-Method-Override: DELETE";
        folder.Save(("one", new RequestModel { Method = "GET", BaseUrl = server.BaseUrl, Path = "/x", Headers = { new() { Name = "X_Method_Override", Value = "delete" } } }));
        string har = folder.Write("r.har", $$$"""{"log":{"entries":[{"request":{"method":"GET","url":"{{{url}}}","headers":[{"name":"X-HTTP-Method","value":"PUT"}]},"response":{"status":200}}]}}""");
        foreach (string[] command in new string[][]
        {
            ["send", url, "-H", header], ["curl", url, "-H", header], ["bench", url, "-n", "1", "-H", header],
            ["fuzz", url, "-w", folder.Write("w.txt", "/a"), "-H", header], ["audit", url, "-H", header], ["cors", url, "--origin", "https://a.example", "-H", header],
            ["cassette", "record", folder.File("c.certsnap"), "--url", url, "-H", header],
            ["run", "--all"], ["run", har], ["batch", folder.Write("b.jsonl", $$$"""{"url":"{{{url}}}","headers":{"X-HTTP-Method-Override":"DELETE"}}""")]
        })
        {
            var r = folder.Run([.. command, "--safe-mode", "--no-config"]);
            Assert.True(r.Code == 2, string.Join(' ', command) + ": " + r.Code + r.Out + r.Err);
            Assert.Contains("header asks for HTTP", r.Err);
        }
        Assert.All(server.Requests, r => Assert.StartsWith("OPTIONS ", r.RequestLine)); // the preflight cors sends first

        Assert.Equal(0, folder.Run("send", url, "-H", "X-HTTP-Method-Override: HEAD", "--safe-mode", "--no-config").Code);
        Assert.Equal(0, folder.Run("send", url, "-H", header, "--no-config").Code);
    }

    [Fact]
    public async Task The_gateway_does_not_pass_one_on()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        await using var serve = await Servers.RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--safe-mode" });
        var refused = await Servers.Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "X-HTTP-Method-Override: DELETE", "Connection: close");
        Assert.StartsWith("HTTP/1.1 403", refused.Text);
        Assert.Empty(site.Requests);
        Assert.StartsWith("HTTP/1.1 200", (await Servers.Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close")).Text);
    }

    [Fact]
    public async Task A_response_header_is_shown_as_the_text_the_server_sent()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "X-Name: Zoë 日本"));
        Assert.Contains("Zoë 日本", Run(5, "send", server.BaseUrl + "/", "-i").Out);
    }
}
