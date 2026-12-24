using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

public class TypedSignInWinsTests
{
    [Theory]
    [InlineData("bench", "-n", "1")]
    [InlineData("crawl")]
    [InlineData("graphql", "query")]
    public async Task A_typed_Authorization_header_is_sent_alone(params string[] command)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", """{"data":{}}""", "Content-Type: application/json"));
        string[] query = command[0] == "graphql" ? ["{a}"] : [];
        StreamsKit.Run(10, [.. command, server.BaseUrl + "/", .. query, "-H", "Authorization: Typed y", "--bearer", "x"]);
        Assert.NotEmpty(server.Requests);
        Assert.All(server.Requests, r => Assert.Equal("Typed y", r.Header("Authorization")));
    }

    [Fact]
    public async Task Fuzz_and_batch_send_it_alone_too()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        using var folder = new Folder();
        StreamsKit.Run(10, "fuzz", server.BaseUrl, "-w", folder.File("w.txt", "/a\n"), "-H", "Authorization: Typed y", "--bearer", "x");
        StreamsKit.Run(10, "batch", folder.File("b.txt", server.BaseUrl + "/b\n"), "-H", "Authorization: Typed y", "--bearer", "x");
        Assert.Contains(server.Requests, r => r.Path == "/a");
        Assert.Contains(server.Requests, r => r.Path == "/b");
        Assert.All(server.Requests, r => Assert.Equal("Typed y", r.Header("Authorization")));
    }

    [Theory]
    [InlineData("run", "--workspace", "FILE", "--all")]
    [InlineData("mock", "--routes", "FILE", "--port", "0")]
    [InlineData("serve", "--routes", "FILE", "--port", "8799", "--check")]
    [InlineData("cassette", "inspect", "FILE")]
    [InlineData("batch", "FILE")]
    [InlineData("diff-env", "--left-url", "http://127.0.0.1:1", "--right-url", "http://127.0.0.1:2", "--openapi", "FILE")]
    [InlineData("mcp", "--allow-any", "--openapi", "FILE")]
    public void A_file_that_cannot_be_read_is_not_quoted(params string[] command)
    {
        using var folder = new Folder();
        string file = folder.File("f.json", """{"password": tHESECRET9, "b": 1}""");
        var r = StreamsKit.Run(10, command.Select(a => a == "FILE" ? file : a).ToArray());
        Assert.NotEqual(0, r.Code);
        Assert.Contains("invalid JSON literal", r.Err + r.Out);
        Assert.DoesNotContain("SECRET9", r.Err + r.Out);
    }
}
