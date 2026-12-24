using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A curl command is often pasted with what the shell does around it: a pipe, a redirection,
/// the next command. None of that is part of the request.</summary>
public sealed class PastedCommandTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-paste-").FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }
    private string At(string name) => Path.Combine(_dir, name);

    [Theory]
    [InlineData("curl -s http://h/p1 | jq .", "Everything after the '|'")]
    [InlineData("curl -s http://h/p1|jq .", "Everything after the '|'")]
    [InlineData("curl http://h/p1 || echo failed", "Everything after the '||'")]
    [InlineData("curl http://h/p1 && echo done", "Everything after the '&&'")]
    [InlineData("curl http://h/p1 & sleep 1", "Everything after the '&'")]
    [InlineData("curl http://h/p1; echo done", "Everything after the ';'")]
    [InlineData("curl http://h/p1 # the list", "Everything after the '#'")]
    [InlineData("curl http://h/p1 > out.json", "'> out.json'")]
    [InlineData("curl http://h/p1 >'my out.json'", "'>'my out.json''")]
    [InlineData("curl http://h/p1 2>/dev/null", "'2>/dev/null'")]
    [InlineData("curl > out.json 2>&1 http://h/p1", "'> out.json'", "'2>&1'")]
    [InlineData("curl &> all.txt http://h/p1", "'&> all.txt'")]
    [InlineData("curl http://h/p1\ncurl http://other/p2", "The next curl command")]
    public void What_the_shell_does_around_the_command_is_left_out(string command, params string[] leftOut)
    {
        var parsed = CurlParser.Parse(command);

        Assert.Equal(("GET", "http://h/p1"), (parsed.Method, parsed.Url));
        Assert.Equal(leftOut.Select(part => part + " is left out: only the curl command itself is imported."), parsed.Warnings);
    }

    [Theory]
    [InlineData("curl http://h/p?a=1&b=2#top", "http://h/p?a=1&b=2#top")]
    [InlineData("curl http://h/p;v=1/x", "http://h/p;v=1/x")]
    [InlineData("curl http://h/p?a=1 ;", "http://h/p?a=1")]
    [InlineData("curl http://h/p?a=1 &", "http://h/p?a=1")]
    [InlineData("curl 'http://h/p?a=1|2 > 3; # 4 & 5'", "http://h/p?a=1|2 > 3; # 4 & 5")]
    [InlineData("curl http://h/users/<id>/x", "http://h/users/<id>/x")]
    [InlineData("curl http://h/{{a|b}}", "http://h/{{a|b}}")]
    [InlineData("curl http://h/p \\\n  -s\n  -k", "http://h/p")]
    public void A_character_of_the_address_is_not_the_shells(string command, string address)
    {
        var parsed = CurlParser.Parse(command);
        Assert.Equal(address, parsed.Url);
        Assert.Empty(parsed.Warnings);
    }

    [Fact]
    public async Task With_f_the_body_of_a_failure_is_left_out_as_curl_does()
    {
        await using var server = new RawHttpServer(r => r.Path == "/ok"
            ? RawHttpServer.Response(200, "OK", "fine") : RawHttpServer.Response(404, "Not Found", "no such page"));
        (int Code, string Out, string Err) Curl(string path, params string[] options)
        {
            using var body = new MemoryStream();
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int code = CliApp.Run(["curl", .. options, server.BaseUrl + path, "--no-config"], TextReader.Null, stdout, stderr, body,
                new CliServices { LiveStatePath = At("state.json"), UserConfigPath = null });
            return (code, stdout + System.Text.Encoding.UTF8.GetString(body.ToArray()), stderr.ToString());
        }

        foreach (string[] options in new string[][] { ["-f"], ["-f", "-s", "-fsS"], ["--fail", "-s"], ["--fail-with-body", "-sf"], ["-f", "-o", At("page.txt")] })
        {
            var r = Curl("/gone", options);
            Assert.True((r.Code, r.Out) == (1, ""), string.Join(" ", options) + ": " + r);
            Assert.Contains("404 Not Found", r.Err);
        }
        Assert.False(File.Exists(At("page.txt")));
        Assert.Equal((1, "no such page"), Curl("/gone", "-sf", "--fail-with-body") is var kept ? (kept.Code, kept.Out) : default);
        Assert.Equal((0, "no such page"), Curl("/gone", "-s") is var plain ? (plain.Code, plain.Out) : default);
        Assert.Equal((0, "fine"), Curl("/ok", "-sf") is var fine ? (fine.Code, fine.Out) : default);
    }

    [Fact]
    public void Two_pasted_commands_are_never_mixed()
    {
        // What a browser's "Copy all as cURL" writes, for bash and for cmd.
        foreach (string both in new[]
        {
            "curl 'http://a.test/a' -H 'Cookie: sid=A' --data-raw 'x=1&y=2' ;\ncurl 'http://b.test/b'",
            "curl ^\"http://a.test/a^\" ^\r\n  -H ^\"Cookie: sid=A^\" ^\r\n  --data-raw ^\"x=1^&y=2^\" &\r\ncurl ^\"http://b.test/b^\"",
            "curl ^\"http://a.test/a^\" ^\r\n  -H ^\"Cookie: sid=A^\" ^\r\n  --data-raw ^\"x=1^&y=2^\"\r\ncurl ^\"http://b.test/b^\""
        })
        {
            var parsed = CurlParser.Parse(both);
            Assert.Equal(("POST", "http://a.test/a", "x=1&y=2"), (parsed.Method, parsed.Url, parsed.Body));
            Assert.Equal(new("Cookie", "sid=A"), Assert.Single(parsed.Headers));
            Assert.EndsWith("is left out: only the curl command itself is imported.", Assert.Single(parsed.Warnings));
        }
        Assert.Equal(["curl", "http://a.test/a"], CurlParser.Tokenize("curl ^\"http://a.test/a^\" 2>nul | jq ."));
    }

    [Fact]
    public async Task Curl_says_that_a_pipe_is_the_shells_and_sends_nothing()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        var ran = StreamsKit.Run(5, "curl", $"curl {server.BaseUrl}/x | jq .", "--no-auto-token");
        Assert.Equal(2, ran.Code);
        Assert.Contains("everything after the '|' belongs to the shell", ran.Err);
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("curl localhost:8080/ns -d a=1", "http://localhost:8080/ns")]
    [InlineData("curl api.example.com", "http://api.example.com")]
    [InlineData("api.example.com/x", "http://api.example.com/x")]
    [InlineData("curl {{host}}/x", "{{host}}/x")]
    public void An_address_without_a_scheme_is_http_as_curl_reads_it(string command, string address) =>
        Assert.Equal(address, CurlParser.Parse(command).Url);

    [Fact]
    public async Task Curl_sends_to_an_address_without_a_scheme()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string bare = server.BaseUrl["http://".Length..];

        Assert.Equal(0, StreamsKit.Run(5, "curl", bare + "/ns", "--no-auto-token").Code);
        Assert.Equal(0, StreamsKit.Run(5, "curl", "-s", $"bob:pw@{bare}/in", "--no-auto-token").Code);

        Assert.Equal(["/ns", "/in"], server.Requests.Select(r => r.Path));
        Assert.StartsWith("Basic ", server.Requests.Last().Header("Authorization"));
    }

    private static string Spec(string servers) =>
        "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"T\",\"version\":\"1\"}" + servers + ",\"paths\":{\"/m\":{\"get\":{\"operationId\":\"m\",\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}";

    [Fact]
    public async Task A_servers_variables_have_their_defaults()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string host = server.BaseUrl["http://".Length..];
        File.WriteAllText(At("s.json"), Spec(",\"servers\":[{\"url\":\"{scheme}://{host}/api/{ver}\",\"variables\":{\"scheme\":{\"default\":\"http\"},\"host\":{\"default\":\"" + host + "\"},\"ver\":{\"default\":\"v1\"}}}]"));

        Assert.Equal(0, StreamsKit.Run(5, "call", At("s.json"), "m", "--no-auto-token").Code);
        var imported = StreamsKit.Run(5, "import", "openapi", At("s.json"), "--workspace", At("w.json"));
        Assert.Equal(0, imported.Code);
        Assert.DoesNotContain("warning", imported.Err);
        Assert.Equal(0, StreamsKit.Run(5, "run", "--all", "--workspace", At("w.json"), "--no-auto-token").Code);

        Assert.Equal(["/api/v1/m", "/api/v1/m"], server.Requests.Select(r => r.Path));
    }

    [Theory]
    [InlineData(",\"servers\":[{\"url\":\"/api/v3\"}]", " beyond '/api/v3'", "/api/v3/m")]
    [InlineData(",\"servers\":[{\"url\":\"/\"}]", "", "/m")]
    [InlineData("", "", "/m")]
    public async Task A_document_without_a_host_gets_one_variable_to_fill_in(string servers, string beyond, string path)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        File.WriteAllText(At("s.json"), Spec(servers));

        var imported = StreamsKit.Run(5, "import", "openapi", At("s.json"), "--workspace", At("w.json"));
        Assert.Equal(0, imported.Code);
        Assert.Contains($"the document names no server{beyond}, so the requests start with {{{{baseUrl}}}}", imported.Err);
        var ran = StreamsKit.Run(5, "run", "--all", "--workspace", At("w.json"), "--var", "baseUrl=" + server.BaseUrl, "--no-auto-token");

        Assert.True(ran.Code == 0, ran.Out + ran.Err);
        Assert.Equal(path, Assert.Single(server.Requests).Path);
    }
}
