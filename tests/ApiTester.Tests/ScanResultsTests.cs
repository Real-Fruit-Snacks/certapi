using System.IO;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>fuzz and crawl: what was found is kept, and what was asked for but not done is an error.</summary>
public sealed class ScanResultsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-scan-").FullName;
    private string In(string name) => Path.Combine(_dir, name);
    public void Dispose()
    {
        foreach (string file in Directory.GetFiles(_dir)) File.SetAttributes(file, FileAttributes.Normal);
        try { Directory.Delete(_dir, true); } catch { }
    }

    private (int Code, string Out, string Err) Run(CancellationToken cancel, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        int code = CliApp.Run([.. args, "--no-config"], so, se, new MemoryStream(),
            new CliServices { LiveStatePath = In("live.json"), UserConfigPath = null, Cancel = cancel });
        return (code, so.ToString(), se.ToString());
    }

    private static RawHttpServer Server() => new(r => RawHttpServer.Response(200, "OK", "{}"));

    [Fact]
    public async Task Safe_mode_refuses_a_wordlist_that_writes_and_leaves_such_entries_of_the_built_in_list_out()
    {
        await using var server = Server();
        File.WriteAllText(In("w.txt"), "/echo\nPOST /count\nDELETE /count\nHEAD /count\n");

        var refused = Run(default, "fuzz", server.BaseUrl, "-w", In("w.txt"), "--safe-mode");
        Assert.Equal(ExitCodes.Usage, refused.Code);
        Assert.Contains("POST /count", refused.Err);
        Assert.Empty(server.Requests);

        File.WriteAllText(In("r.txt"), "/echo\nHEAD /count\n");
        Assert.Equal(0, Run(default, "fuzz", server.BaseUrl, "-w", In("r.txt"), "--safe-mode").Code);

        var builtIn = Run(default, "fuzz", server.BaseUrl, "--safe-mode");
        Assert.Equal(0, builtIn.Code);
        Assert.Contains("safe mode leaves out", builtIn.Err);
        Assert.NotEmpty(server.Requests);
        Assert.All(server.Requests, r => Assert.Contains(r.RequestLine.Split(' ')[0], new[] { "GET", "HEAD", "OPTIONS" }));
    }

    [Fact]
    public async Task A_cancelled_scan_reports_and_saves_what_it_found()
    {
        using var stop = new CancellationTokenSource();
        int seen = 0;
        await using var server = new RawHttpServer(_ =>
        {
            if (Interlocked.Increment(ref seen) == 20) stop.Cancel();
            return RawHttpServer.Response(200, "OK", "{}");
        });
        File.WriteAllLines(In("w.txt"), Enumerable.Range(0, 3000).Select(i => $"/p{i}"));

        var r = Run(stop.Token, "fuzz", server.BaseUrl, "-w", In("w.txt"), "--concurrency", "2", "--json", "--har", In("f.har"),
            "--save-collection", "Found", "--workspace", In("ws.json"));
        Assert.Equal(ExitCodes.Failure, r.Code);
        Assert.Contains("cancelled after", r.Err);
        using var json = JsonDocument.Parse(r.Out);
        var summary = json.RootElement.GetProperty("summary");
        Assert.Equal(3000, summary.GetProperty("cancelledOf").GetInt32());
        int found = json.RootElement.GetProperty("results").GetArrayLength();
        Assert.InRange(found, 10, 100);
        Assert.Equal(found, AppState.LoadFrom(In("ws.json")).Collections.Single().Children.Count);
        Assert.Contains("/p0", File.ReadAllText(In("f.har")));
    }

    [Fact]
    public async Task Found_endpoints_are_written_with_the_method_that_found_them()
    {
        await using var server = Server();
        File.WriteAllText(In("w.txt"), "/a\nPOST /count\n");
        Assert.Equal(0, Run(default, "fuzz", server.BaseUrl, "-w", In("w.txt"), "-o", In("found.txt")).Code);
        Assert.Equal(["/a", "POST /count"], File.ReadAllLines(In("found.txt")).Order());
        Assert.Equal(0, Run(default, "fuzz", server.BaseUrl, "-w", In("found.txt")).Code);
        Assert.Equal(2, server.Requests.Count(r => r.RequestLine.StartsWith("POST /count")));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_result_that_could_not_be_saved_fails_the_scan_and_is_still_shown()
    {
        await using var server = Server();
        File.WriteAllText(In("w.txt"), "/a\n");
        new AppState().SaveTo(In("ro.json"));
        File.SetAttributes(In("ro.json"), FileAttributes.ReadOnly);

        foreach (string[] asked in new[]
        {
            new[] { "--save-collection", "D", "--workspace", In("ro.json") }, ["--har", _dir], ["-o", _dir], ["--json", "-o", _dir]
        })
        {
            var r = Run(default, ["fuzz", server.BaseUrl, "-w", In("w.txt"), .. asked]);
            Assert.True(r.Code == ExitCodes.Failure, string.Join(' ', asked) + ": " + r.Code + r.Err);
            Assert.Contains("error: could not", r.Err);
            Assert.Contains("/a", r.Out);
        }
    }

    [Fact]
    public async Task A_mirror_that_cannot_be_written_fails_the_crawl()
    {
        await using var server = new RawHttpServer(r => RawHttpServer.Response(200, "OK",
            r.Path == "/" ? "<a href=\"/page\">x</a>" : "<p>page</p>", "Content-Type: text/html"));
        File.WriteAllText(In("afile"), "");
        var file = Run(default, "crawl", server.BaseUrl + "/", "--mirror", In("afile"));
        Assert.Equal(ExitCodes.Data, file.Code);
        Assert.Empty(server.Requests);

        // A folder stands where the page's file has to go.
        string host = new Uri(server.BaseUrl).Authority;
        Assert.Equal(0, Run(default, "crawl", server.BaseUrl + "/", "--mirror", In("m")).Code);
        string saved = Directory.GetFiles(In("m"), "page*", SearchOption.AllDirectories).Single();
        File.Delete(saved);
        Directory.CreateDirectory(saved);
        var one = Run(default, "crawl", server.BaseUrl + "/", "--mirror", In("m"));
        Assert.Equal(ExitCodes.Failure, one.Code);
        Assert.Contains("1 not saved", one.Out + one.Err);
    }

    [Fact]
    public void Characters_split_between_two_writes_reach_a_console_whole()
    {
        var console = new StringWriter();
        var stream = new Utf8TextStream(console);
        string text = "Zoë Kraków 日本 " + new string('é', 5000);
        foreach (byte b in Encoding.UTF8.GetBytes(text)) stream.Write([b], 0, 1);
        stream.Write(Encoding.UTF8.GetBytes(text));
        Assert.Equal(text + text, console.ToString());
    }
}
