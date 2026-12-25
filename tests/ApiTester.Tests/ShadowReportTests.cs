using System.IO;
using System.Text;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>The files of `serve --shadow` hold a limited number of exchanges. What did not fit is counted
/// and said, and what drifted is kept before what did not.</summary>
public class ShadowReportTests
{
    private static ShadowJob Job(int number, string primary) => new("GET", $"/item{number}", [], null, [],
        new ResponseSnapshot(200, [new("Content-Type", "application/json")], Encoding.ASCII.GetBytes(primary), "application/json"), 1);

    [Fact]
    public async Task Identical_exchanges_are_left_out_first_and_the_number_is_said()
    {
        using var folder = new Folder();
        string report = folder.At("diff.json"), suite = folder.At("suite.json");
        const string same = """{"the":"same"}""";
        using var canary = new StreamsKit.Peer(async (stream, ct) =>
        {
            byte[] answer = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {same.Length}\r\n\r\n{same}");
            while (true)
            {
                await StreamsKit.HeadAsync(stream, ct);
                await stream.WriteAsync(answer, ct);
            }
        });
        const int extra = 40, drifted = 10;
        int total = TrafficShadowEngine.MaxStoredDiffs + extra;

        await using var engine = new TrafficShadowEngine(new ShadowOptions(new Uri(canary.Http()),
            DiffOutputPath: report, ExportSuitePath: suite, QueueCapacity: total, MaxWorkers: 8));
        for (int i = 0; i < drifted; i++) Assert.True(engine.TryEnqueue(Job(i, """{"another":"answer"}""")));
        for (int i = drifted; i < total; i++) Assert.True(engine.TryEnqueue(Job(i, same)));
        await engine.FlushAndWriteOutputsAsync(ServeFixture.Limit);

        Assert.Equal(total, engine.CompletedCount);
        Assert.Equal(drifted, engine.DriftedCount);
        using var json = JsonDocument.Parse(File.ReadAllText(report));
        var root = json.RootElement;
        Assert.Equal(extra, root.GetProperty("diffsLeftOut").GetInt64());
        Assert.Equal(0, root.GetProperty("driftsLeftOut").GetInt64());
        Assert.Equal(TrafficShadowEngine.MaxStoredDiffs, engine.GetDiffs().Count);
        Assert.Equal(drifted, engine.GetDiffs().Count(d => !d.Identical));
        Assert.Contains($"holds {TrafficShadowEngine.MaxStoredDiffs} and leaves out {extra}, identical ones first", engine.LeftOut());
        Assert.Contains($"holds the first {TrafficShadowEngine.MaxExportedRequests} requests and leaves out {total - TrafficShadowEngine.MaxExportedRequests}", engine.LeftOut());
    }

    [Fact]
    public async Task A_listener_finds_the_exchange_it_is_told_about_in_the_counts()
    {
        await using var canary = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "another answer"));
        var seen = new List<(long Completed, long Drifted, long Errors)>();
        TrafficShadowEngine? engine = null;
        // One worker, so the exchanges are compared in order.
        engine = new TrafficShadowEngine(new ShadowOptions(new Uri(canary.BaseUrl), MaxWorkers: 1),
            _ => seen.Add((engine!.CompletedCount, engine.DriftedCount, engine.ErrorCount)));
        await using (engine)
        {
            Assert.True(engine.TryEnqueue(Job(1, "an answer")));
            Assert.True(engine.TryEnqueue(Job(2, "an answer") with { PathAndQuery = "//elsewhere.example/" }));   // refused
            await engine.FlushAndWriteOutputsAsync(ServeFixture.Limit);
        }

        Assert.Equal([(1, 1, 0), (2, 1, 1)], seen);
    }

    [Fact]
    public async Task The_closing_summary_says_what_was_not_compared()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", new string('x', 200)));
        await using var canary = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        var serve = await RunningCommand.StartAsync(port => ["serve", site.BaseUrl, "--port", $"{port}", "--no-config", "--no-proxy",
            "--shadow", canary.BaseUrl, "--shadow-max-body", "100"]);
        await Wire.SendAsync(serve.Port, "GET /large HTTP/1.1", "Connection: close");
        await ServersTests.WaitUntil(() => serve.Error.Contains("-> 200"));   // the shadow has the exchange by then
        await serve.DisposeAsync();

        Assert.Contains("1 not compared (a body over 100 B, or an event stream)", serve.Error);
    }

    [Fact]
    public async Task The_report_replaces_a_file_that_another_program_reads()
    {
        using var folder = new Folder();
        string report = folder.File("diff.json", "old");
        await using var engine = new TrafficShadowEngine(new ShadowOptions(new Uri("http://127.0.0.1:1"), DiffOutputPath: report));
        var reader = new FileStream(report, FileMode.Open, FileAccess.Read, FileShare.Read);
        var release = Task.Run(async () => { await Task.Delay(150); reader.Dispose(); });

        await engine.FlushAndWriteOutputsAsync(ServeFixture.Limit);
        await release;

        Assert.Contains("diffsLeftOut", File.ReadAllText(report));
    }

    [Fact]
    public async Task An_untrusted_shadow_is_explained_with_the_options_that_accept_it()
    {
        using var folder = new Folder();
        var made = MockCertificates.Generate(MockTlsMode.Https, folder.At("certs"));
        await using var canary = MockServer.Start(0, MockTlsMode.Https, made.ServerCertificate);
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        string report = folder.At("diff.json");
        var serve = await RunningCommand.StartAsync(port => ["serve", site.BaseUrl, "--port", $"{port}", "--no-config", "--no-proxy",
            "--shadow", $"https://localhost:{canary.Port}", "--shadow-diff", report]);
        await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close");
        await ServersTests.WaitUntil(() => serve.Error.Contains("-> 200"));
        await serve.DisposeAsync();

        string said = File.ReadAllText(report);
        Assert.True(said.Contains("its issuer is not trusted here"), said);
        Assert.Contains("--shadow-ca-file", said);
    }
}
