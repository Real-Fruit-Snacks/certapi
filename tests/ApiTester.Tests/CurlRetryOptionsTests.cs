using System.IO;
using System.Net.Http;
using System.Text;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>curl's --retry-delay counts seconds, and its --retry also takes 408 and 500 for passing
/// troubles.</summary>
public sealed class CurlRetryOptionsTests
{
    [Theory]
    [InlineData("2", "--retry-delay=2000")]
    [InlineData("0.25", "--retry-delay=250")]
    [InlineData("3600", "--retry-delay=3600000")]
    public void The_delay_is_translated(string typed, string passed)
    {
        Assert.Contains(passed, CurlCommand.Translate(["--retry", "2", "--retry-delay", typed, "http://h/"]));
        Assert.Contains(passed, CurlCommand.Translate(["--retry-delay=" + typed, "http://h/"]));
    }

    [Fact]
    public void Zero_is_curls_way_to_ask_for_the_usual_delay() =>
        Assert.DoesNotContain(CurlCommand.Translate(["--retry-delay", "0", "http://h/"]), a => a.StartsWith("--retry-delay"));

    [Theory]
    [InlineData("1,5")]
    [InlineData("x")]
    [InlineData("-1")]
    public void What_is_no_number_of_seconds_is_refused(string typed)
    {
        var r = Run(5, "curl", "--retry", "1", "--retry-delay", typed, "http://127.0.0.1:9/");
        Assert.Equal(2, r.Code);
        Assert.Contains("--retry-delay", r.Err);
    }

    [Theory]
    [InlineData(500, 2)]
    [InlineData(408, 2)]
    [InlineData(503, 2)]
    [InlineData(404, 1)]
    [InlineData(500, 1, "--retry-on", "503")]
    public async Task The_statuses_curl_retries_are_retried(int status, int requests, params string[] more)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(status, "No"));
        Assert.Equal(0, Run(5, ["curl", "-s", "--retry", "1", "--retry-delay", "0.001", .. more, server.BaseUrl + "/"]).Code);
        Assert.Equal(requests, server.Requests.Count);
    }

    /// <summary>Says when something has been written to it.</summary>
    private sealed class Written : MemoryStream
    {
        public readonly TaskCompletionSource Start = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await base.WriteAsync(buffer, cancellationToken);
            Start.TrySetResult();
        }
    }

    /// <summary>What has been written to a file or a pipe cannot be taken back, so a second answer would come
    /// after the start of the first.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_answer_that_has_begun_to_be_written_is_not_asked_for_again(bool brokenOff)
    {
        int asked = 0;
        using var sink = new Written();
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            Interlocked.Increment(ref asked);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nSTART"u8.ToArray(), ct);
            await (brokenOff ? sink.Start.Task : Task.Delay(Timeout.Infinite, ct));
        });
        using var client = new ApiClient();

        var answer = await client.SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = site.Http(), ResponseStreamSink = sink, Timeout = TimeSpan.FromSeconds(brokenOff ? 30 : 2) },
            null, new TransportOptions { Retries = 2, RetryDelay = TimeSpan.FromMilliseconds(1), RetryOnTransportError = true, Proxy = ProxyMode.None });

        Assert.NotNull(answer.Error);
        Assert.StartsWith("START", Encoding.ASCII.GetString(sink.ToArray()));
        Assert.Equal(1, asked);
    }
}
