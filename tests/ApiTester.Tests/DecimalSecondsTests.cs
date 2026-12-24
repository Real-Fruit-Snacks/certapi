using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>--timeout, -m and --connect-timeout take decimals, as curl does.</summary>
public class DecimalSecondsTests
{
    [Theory]
    [InlineData("send", "--timeout")]
    [InlineData("send", "-m")]
    [InlineData("send", "--connect-timeout")]
    [InlineData("curl", "-m")]
    [InlineData("curl", "--max-time")]
    [InlineData("curl", "--connect-timeout")]
    public async Task A_request_goes_out_with_a_decimal_limit(string command, string option)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        var r = StreamsKit.Run(5, command, option, "5.5", server.BaseUrl + "/x");
        Assert.True(r.Code == 0, r.Err);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task Run_and_the_streams_take_a_decimal_connect_limit()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "data: x\n\n", "Content-Type: text/event-stream"));
        string har = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".har");
        File.WriteAllText(har, HarWriter.Write([new HarEntry { Request = new HarRequest { Method = "GET", Url = server.BaseUrl + "/x" } }], "1.0"));
        try
        {
            Assert.Equal(0, StreamsKit.Run(5, "run", har, "--connect-timeout", "5.5").Code);
            Assert.Equal(0, StreamsKit.Run(5, "sse", server.BaseUrl + "/x", "--connect-timeout", "5.5", "--max-events", "1").Code);
        }
        finally { File.Delete(har); }
    }

    [Fact]
    public void The_decimals_count()
    {
        Assert.Equal(TimeSpan.FromMilliseconds(1500), TransportFlags.Seconds("1.5", "--timeout"));
        Assert.Equal(TimeSpan.FromSeconds(100), TransportFlags.Seconds("100", "--timeout"));
        Assert.Equal(TimeSpan.FromMilliseconds(1), TransportFlags.Seconds("0.0001", "--timeout"));   // not "no limit"

        using var silent = StreamsKit.Peer.Silent();
        var r = StreamsKit.Run(5, "send", silent.Http(), "-m", "0.2");
        Assert.Equal(1, r.Code);
        Assert.Contains("[Timeout]", r.Err);
    }

    [Theory]
    [InlineData("1,5", "expects a positive number of seconds, got '1,5'")]
    [InlineData("0", "expects a positive number of seconds, got '0'")]
    [InlineData("-1.5", "expects a positive number of seconds, got '-1.5'")]
    [InlineData("NaN", "expects a positive number of seconds, got 'NaN'")]
    [InlineData("abc", "expects a positive number of seconds, got 'abc'")]
    [InlineData("Infinity", "takes at most 2147483 seconds, got 'Infinity'")]
    [InlineData("2147484", "takes at most 2147483 seconds, got '2147484'")]
    public void What_is_not_a_limit_is_refused(string value, string why)
    {
        foreach (string option in new[] { "--timeout", "--connect-timeout" })
        {
            var r = StreamsKit.Run(5, "send", "http://127.0.0.1:9/", $"{option}={value}");
            Assert.Equal(2, r.Code);
            Assert.Contains($"{option} {why}", r.Err);
        }
    }
}
