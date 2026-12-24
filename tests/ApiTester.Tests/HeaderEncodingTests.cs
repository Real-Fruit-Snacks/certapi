using System.Text;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What is typed into a header goes out as UTF-8, and a cookie as the bytes the server set.</summary>
public class HeaderEncodingTests
{
    /// <summary>Keeps the value of one header of every request, read as the UTF-8 it should be.</summary>
    private static Peer Server(string header, List<string?> seen, string answer = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") => new(async (stream, ct) =>
    {
        string? value = Header(await HeadAsync(stream, ct), header);   // one character per byte
        bool first;
        lock (seen)
        {
            first = seen.Count == 0;
            seen.Add(value is null ? null : new UTF8Encoding(false, true).GetString(Encoding.Latin1.GetBytes(value)));
        }
        await stream.WriteAsync(Encoding.UTF8.GetBytes(first ? answer : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), ct);
    });

    [Theory]
    [InlineData("send")]
    [InlineData("curl")]
    [InlineData("bench", "-n", "1")]
    [InlineData("fuzz", "-w", "-", "--raw-engine")]
    public void A_typed_header_is_sent_as_utf_8(string command, params string[] more)
    {
        var seen = new List<string?>();
        using var server = Server("X-U", seen);
        var r = RunWith(null, 5, "/x\n", [command, server.Http(), "-H", "X-U: café €", .. more]);
        Assert.True(r.Code == 0, r.Err);
        Assert.NotEmpty(seen);
        Assert.All(seen, value => Assert.Equal("café €", value));
    }

    [Theory]
    [InlineData("ws")]
    [InlineData("sse")]
    public void So_is_one_typed_for_a_stream(string command)
    {
        var seen = new List<string?>();
        using var server = Server("X-U", seen);
        Run(5, command, command == "ws" ? server.Ws : server.Http(), "-H", "X-U: café €");
        Assert.Equal("café €", Assert.Single(seen));
    }

    [Fact]
    public void A_cookie_goes_back_as_the_server_set_it()
    {
        var seen = new List<string?>();
        using var server = Server("Cookie", seen,
            "HTTP/1.1 302 Found\r\nLocation: /b\r\nSet-Cookie: n=café\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        var r = Run(5, "send", server.Http());
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal([null, "n=café"], seen);
    }
}
