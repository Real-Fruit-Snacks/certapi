using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Cli;

namespace ApiTester.Tests;

/// <summary>The time a body takes to arrive is part of the times reported, everywhere they are.</summary>
[Collection(nameof(TimingCliTests))]
public class BodyTimingTests
{
    private const int BodyMs = 300;
    // The clocks of the server's wait and of the events are not the same one.
    private const double AtLeast = BodyMs * 0.9;

    /// <summary>/redirect leads to /slow, whose body ends <see cref="BodyMs"/> after its headers.</summary>
    private static StreamsKit.Peer Server() => new(async (stream, ct) =>
    {
        string head = await StreamsKit.HeadAsync(stream, ct);
        if (head.Contains("/redirect"))
        {
            await stream.WriteAsync("HTTP/1.1 302 Found\r\nLocation: /slow\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), ct);
            await StreamsKit.HeadAsync(stream, ct);
        }
        await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n12345"u8.ToArray(), ct);
        await stream.FlushAsync(ct);
        await Task.Delay(BodyMs, ct);
        await stream.WriteAsync("67890"u8.ToArray(), ct);
    });

    [Theory]
    [InlineData("")]
    [InlineData("redirect")]
    public void Timing_and_write_out_include_the_body(string path)
    {
        using var server = Server();
        var r = StreamsKit.Run(5, "send", server.Http() + path, "--json", "--timing",
            "-w", "|%{time_starttransfer} %{time_total} %{speed_download}");
        Assert.True(r.Code == 0, r.Err);

        int cut = r.Out.LastIndexOf('|');
        var timing = JsonDocument.Parse(r.Out[..cut]).RootElement.GetProperty("timing");
        double first = timing.GetProperty("firstByteMs").GetDouble(), download = timing.GetProperty("downloadMs").GetDouble(), total = timing.GetProperty("totalMs").GetDouble();
        Assert.True(total >= AtLeast, $"total {total} ms");
        Assert.InRange(total, first + download - 1, first + download + 1);

        var written = r.Out[(cut + 1)..].Split(' ').Select(v => double.Parse(v, CultureInfo.InvariantCulture)).ToArray();
        Assert.InRange(written[1] * 1000, total - 1, total + 1);
        Assert.InRange(written[2], 0, 10 / (AtLeast / 1000));
    }

    [Fact]
    public void An_archive_splits_the_time_of_the_last_request_into_waiting_and_receiving()
    {
        string har = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".har");
        try
        {
            using var server = Server();
            var r = StreamsKit.Run(5, "send", server.Http() + "redirect", "--har", har);
            Assert.True(r.Code == 0, r.Err);

            var entries = HarReader.ParseFile(har).Log.Entries;
            Assert.Equal(2, entries.Count);
            var last = entries[1];
            Assert.True(last.Timings.Receive > 0, $"receive {last.Timings.Receive}");
            Assert.True(last.Time >= AtLeast, $"time {last.Time}");
            Assert.InRange(last.Timings.Wait + last.Timings.Receive, last.Time - 1, last.Time + 1);
        }
        finally { File.Delete(har); }
    }

    [Fact]
    public void Each_entry_of_a_redirected_request_has_its_own_time()
    {
        var entries = HarWriter.FromExchangeWithRedirects(
            new ApiRequest { Method = HttpMethod.Get, Url = "http://a.test/" },
            new ApiResponse
            {
                StatusCode = 200,
                Elapsed = TimeSpan.FromMilliseconds(100),
                BodyElapsed = TimeSpan.FromMilliseconds(30),
                Redirects = [new RedirectHop(302, "http://a.test/", "http://a.test/b", false, false) { Elapsed = TimeSpan.FromMilliseconds(40) }]
            }, includeSecrets: false);

        Assert.Equal([40, 60], entries.Select(e => e.Time));
        Assert.Equal((30, 30), (entries[1].Timings.Wait, entries[1].Timings.Receive));
    }
}
