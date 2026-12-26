using System.IO;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>JSON that is not UTF-8 can have a letter past ASCII in the name of a field. The request was sent by
/// then: a command that fails over it looks as if nothing had happened, and the request is made again.</summary>
public sealed class JsonInAnotherCharsetTests
{
    [Theory]
    [InlineData("application/json; charset=iso-8859-1")]
    [InlineData("application/json")]
    public void A_name_with_such_a_letter_does_not_make_a_command_fail(string type)
    {
        byte[] body = Encoding.Latin1.GetBytes("""{"é":1,"nom":"José","id":7,"access_token":"SYNTHTOKEN"}""");
        int asked = 0;
        using var server = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            Interlocked.Increment(ref asked);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {type}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(body, ct);
        });
        string url = server.Http() + "x";
        using var folder = new CliFolder();
        folder.Save(("one", new RequestModel
        {
            Method = "GET", BaseUrl = url,
            Assertions = [new() { Target = AssertTarget.Body, Path = "id", Op = AssertOp.Equals, Value = "7" }],
            Captures = [new() { Variable = "id", Path = "id" }]
        }));
        foreach (string[] command in new string[][]
        {
            ["send", url], ["send", url, "--json"], ["send", url, "--select", "id"], ["run", "one"], ["run", "one", "--json"]
        })
        {
            asked = 0;
            var r = folder.Run([.. command, "--workspace", folder.Workspace, "--no-config"]);
            Assert.True(r.Code == 0 && !(r.Out + r.Err).Contains("transcode"), string.Join(' ', command) + ": " + r.Out + r.Err);
            Assert.Equal(1, asked);
        }
        foreach (string call in new[] { $$$"""{"name":"send_request","arguments":{"method":"GET","url":"{{{url}}}"}}""", """{"name":"run_saved","arguments":{"path":"one"}}""" })
        {
            string answer = folder.RunWith($$$"""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{{call}}}}""", "mcp", "--allow", "127.0.0.1", "--workspace", folder.Workspace, "--no-config").Out;
            Assert.DoesNotContain("transcode", answer);
            Assert.Contains("\"status\":200", answer.Replace("\\\"", "\"").Replace(" ", ""));
        }
        // A recording keeps its text in UTF-8.
        static ResponseSnapshot Snapshot(byte[] body, string type) => new(200, [], body, type);
        var actual = Snapshot(body, type);
        Assert.True(ResponseDiff.Compare(actual, Snapshot([.. body], type)).Identical);
        Assert.False(ResponseDiff.Compare(Snapshot(Encoding.Latin1.GetBytes(Encoding.Latin1.GetString(body).Replace('é', 'è')), type), actual).Identical);
        if (type.Contains("charset")) Assert.True(ResponseDiff.Compare(Snapshot(Encoding.UTF8.GetBytes(Encoding.Latin1.GetString(body)), type), actual).Identical);
        Assert.Equal("SYNTHTOKEN", TokenService.Detect(url, body, type, [])!.Token);   // still found
    }

    [Fact]
    public void A_token_is_found_in_utf16() =>
        Assert.Equal("SYNTHTOKEN", TokenService.Detect("https://api.test/token", Encoding.Unicode.GetBytes("""{"access_token":"SYNTHTOKEN"}"""), "application/json; charset=utf-16", [])!.Token);

    /// <summary>A byte that is half a character reads as U+FFFD, whichever it is.</summary>
    [Fact]
    public void Two_answers_that_cannot_be_read_whole_are_compared_by_their_bytes()
    {
        static ResponseSnapshot Snapshot(byte last) => new(200, [], [(byte)'{', 0, (byte)'}', 0, last], "application/json; charset=utf-16");
        Assert.False(ResponseDiff.Compare(Snapshot(0x41), Snapshot(0x42)).Identical);
        Assert.True(ResponseDiff.Compare(Snapshot(0x41), Snapshot(0x41)).Identical);
    }
}
