using System.Text;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Where <c>certapi curl</c> writes the head, the body and the cookies is where curl does.</summary>
public sealed class CurlOutputTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-curl-").FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }
    private string At(string name) => Path.Combine(_dir, name);

    private static RawHttpServer Server() => new(r => RawHttpServer.Response(r.Path == "/missing" ? 404 : 200, r.Path == "/missing" ? "Not Found" : "OK", r.RequestLine.StartsWith("HEAD") ? "" : "body-text",
        r.Path == "/login" ? "Set-Cookie: sid=abc; Path=/" : "X-A: 1"));

    private (int Code, string Out, string Err) Curl(params string[] args)
    {
        using var body = new MemoryStream();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int code = CliApp.Run(["curl", .. args, "--no-config"], TextReader.Null, stdout, stderr, body, new CliServices { UserConfigPath = null, LiveStatePath = At("ws.json") });
        return (code, stdout.ToString() + Encoding.UTF8.GetString(body.ToArray()), stderr.ToString());
    }

    [Fact]
    public async Task A_file_for_the_headers_may_come_before_the_address()
    {
        await using var server = Server();
        Assert.Equal((0, "body-text"), (Curl("-s", "-D", At("h1"), server.BaseUrl + "/x").Code, Curl("-sD", At("h2"), server.BaseUrl + "/x").Out));
        Assert.StartsWith("200 OK", File.ReadAllText(At("h1")));
        Assert.StartsWith("200 OK", File.ReadAllText(At("h2")));
        // Without a scheme the address is looked up in the command line, and the file must not be taken for it.
        Assert.Equal(0, Curl("-s", "-D", At("h3"), server.BaseUrl["http://".Length..] + "/x").Code);
        Assert.True(File.Exists(At("h3")));
    }

    [Fact]
    public async Task A_dash_writes_the_headers_to_stdout_in_front_of_the_body()
    {
        await using var server = Server();
        foreach (string command in new[] { "curl", "send" })
        {
            using var body = new MemoryStream();
            var stdout = new StringWriter();
            int code = CliApp.Run([command, "-s", "-D", "-", server.BaseUrl + "/x", "-o", At("b"), "--no-config"],
                stdout, new StringWriter(), body, new CliServices { UserConfigPath = null, LiveStatePath = At("ws.json") });
            Assert.Equal(0, code);
            Assert.StartsWith("200 OK", stdout.ToString());
            Assert.EndsWith(Environment.NewLine + Environment.NewLine, stdout.ToString());
            Assert.Equal("body-text", File.ReadAllText(At("b")));
        }
        Assert.False(File.Exists("-"));
    }

    [Fact]
    public async Task With_an_output_file_the_headers_go_into_it()
    {
        await using var server = Server();
        var head = Curl("-s", "-I", "-o", At("head"), "-w", "%{http_code}", server.BaseUrl + "/x");
        var both = Curl("-s", "-i", "-o", At("both"), server.BaseUrl + "/x");

        Assert.Equal((0, "200"), (head.Code, head.Out));
        Assert.Equal((0, ""), (both.Code, both.Out));
        Assert.StartsWith("200 OK", File.ReadAllText(At("head")));
        string text = File.ReadAllText(At("both"));
        Assert.StartsWith("200 OK", text);
        Assert.EndsWith(Environment.NewLine + Environment.NewLine + "body-text", text);
        Assert.Equal(1, Curl("-s", "-f", "-i", "-o", At("failed"), server.BaseUrl + "/missing").Code);
        Assert.StartsWith("404 Not Found", File.ReadAllText(At("failed")));
        Assert.DoesNotContain("body-text", File.ReadAllText(At("failed")));
        // The usual way to ask for a status code only.
        Assert.Equal("200", Curl("-s", "-I", "-o", "/dev/null", "-w", "%{http_code}", server.BaseUrl + "/x").Out);
    }

    [Fact]
    public async Task Cookies_one_command_saved_are_sent_by_the_next()
    {
        await using var server = Server();
        Curl("-s", "-c", At("jar"), server.BaseUrl + "/login");
        var sent = Curl("-s", "-b", At("jar"), server.BaseUrl + "/one");
        Curl("-s", "-b", At("jar"), "-c", At("jar"), server.BaseUrl + "/two");

        Assert.Equal((0, ""), (sent.Code, sent.Err));
        Assert.Equal(["sid=abc", "sid=abc"], server.Requests.Skip(1).Select(r => r.Header("Cookie")));
    }

    [Fact]
    public async Task A_cookie_file_without_a_cookie_is_said_so()
    {
        await using var server = Server();
        File.WriteAllText(At("notes"), "sid abc\n");
        File.WriteAllText(At("empty"), "# Netscape HTTP Cookie File\n\n");

        var notes = Curl("-s", "-b", At("notes"), server.BaseUrl + "/x");
        var empty = Curl("-s", "-b", At("empty"), server.BaseUrl + "/x");

        Assert.Equal((0, 0), (notes.Code, empty.Code));
        Assert.Contains("has no cookie in it that can be read", notes.Err);
        Assert.Equal("", empty.Err);
    }

    [Fact]
    public async Task A_compression_header_that_is_taken_out_is_not_sent()
    {
        await using var server = Server();
        Curl("-s", "-H", "Accept-Encoding:", server.BaseUrl + "/a");
        Curl("-s", "-H", "Accept-Encoding:", "--compressed", server.BaseUrl + "/b");
        Curl("-s", "--compressed", server.BaseUrl + "/c");
        Assert.Equal([null, null, "gzip, deflate, br"], server.Requests.Select(r => r.Header("Accept-Encoding")));
    }

    [Fact]
    public async Task A_header_file_is_UTF8_with_or_without_a_mark()
    {
        await using var server = Server();
        File.WriteAllText(At("h"), "X-One: 1\r\nX-Two: 2\r\n", new UTF8Encoding(true));
        File.WriteAllBytes(At("ansi"), Encoding.Latin1.GetBytes("X-Name: M\u00fcller\n"));

        Assert.Equal(0, Curl("-s", "-H", "@" + At("h"), server.BaseUrl + "/x").Code);
        Assert.Equal(("1", "2"), (server.Requests.First().Header("X-One"), server.Requests.First().Header("X-Two")));
        var refused = Curl("-s", "-H", "@" + At("ansi"), server.BaseUrl + "/x");
        Assert.Equal(ExitCodes.Data, refused.Code);
        Assert.Contains("is not UTF-8 text (line 1)", refused.Err);
    }

    [Theory]
    [InlineData("--version")]
    [InlineData("help")]
    [InlineData("help", "config")]
    [InlineData("--help")]
    [InlineData("completion", "powershell")]
    [InlineData("wiki", "list")]
    public void What_uses_no_profile_works_with_a_broken_configuration(params string[] args)
    {
        File.WriteAllText(At("certapi.config.json"), "{bad json");
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        Assert.Equal(0, CliApp.Run(args, TextReader.Null, stdout, stderr, null, new CliServices { WorkingDirectory = _dir, UserConfigPath = null, Environment = _ => null }));
        Assert.Equal("", stderr.ToString());
        Assert.NotEqual("", stdout.ToString());
    }

    [Fact]
    public void An_unsigned_token_is_read_as_a_token()
    {
        const string token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJib2IiLCJleHAiOjF9.";
        var inspected = StreamsKit.Run(5, "token", "inspect", token);
        Assert.Equal(0, inspected.Code);
        Assert.Contains("bob", inspected.Out);
        Assert.False(JwtInspector.LooksLikeJwt("api.example."));
    }

    [Fact]
    public void Inspect_says_that_a_file_is_not_there()
    {
        var run = StreamsKit.Run(5, "inspect", At("nofile.pem"));
        Assert.Equal(ExitCodes.Data, run.Code);
        Assert.StartsWith("There is no file of that name", run.Err);
    }

    [Fact]
    public void Completion_offers_every_grant()
    {
        var stdout = new StringWriter();
        CliApp.Run(["__complete", "--empty", "--", "token", "--grant"], stdout, new StringWriter());
        Assert.Contains("code", stdout.ToString().Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
    }
}
