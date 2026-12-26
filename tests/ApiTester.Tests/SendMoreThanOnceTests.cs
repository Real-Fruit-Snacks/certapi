using System.IO;
using System.Net;
using ApiTester.Cli;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>--watch and --all-ips send more than once and print a line each time: an option that is about
/// one response is refused rather than left out.</summary>
public sealed class SendMoreThanOnceTests
{
    [Theory]
    [InlineData("--assert", "--assert", "status == 200")]
    [InlineData("--capture", "--capture", "a=b")]
    [InlineData("--diff", "--diff", "known-good")]
    [InlineData("--json", "--json")]
    [InlineData("--output", "-o", "body.out")]
    [InlineData("--remote-name", "-O")]
    [InlineData("--dump-header", "-D", "head.out")]
    [InlineData("--write-out", "-w", "%{http_code}")]
    [InlineData("--cassette", "--cassette", "x.certsnap")]
    [InlineData("--wire", "--wire")]
    [InlineData("--wire-file", "--wire-file", "wire.out")]
    [InlineData("--frames", "--frames")]
    [InlineData("--timing", "--timing")]
    [InlineData("--max-size", "--max-size", "10")]
    [InlineData("--max-filesize", "--max-filesize", "10")]
    [InlineData("--include", "-i")]
    [InlineData("--pretty", "--pretty")]
    public async Task An_option_for_one_response_is_refused(string named, params string[] option)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        foreach (string[] repeated in new[] { new[] { "--watch", "1" }, ["--all-ips"] })
        {
            var r = Run(5, ["send", server.BaseUrl + "/file.txt", .. repeated, .. option]);
            Assert.Equal(2, r.Code);
            Assert.Contains(repeated[0], r.Err);
            Assert.Contains(named, r.Err);
        }
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("--watch", "--fail", "-f")]
    [InlineData("--watch", "--har", "--har", "x.har")]
    [InlineData("--watch", "--show-redirects", "--show-redirects")]
    [InlineData("--watch", "--max-wait", "--max-wait", "3")]
    [InlineData("--watch", "--all-ips", "--all-ips")]
    [InlineData("--all-ips", "--select", "--select", "a")]
    [InlineData("--all-ips", "--until", "--until", "status == 200")]
    public async Task So_is_one_that_only_the_other_carries_out(string repeated, string named, params string[] option)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        var r = Run(5, ["send", server.BaseUrl + "/", repeated, .. repeated == "--watch" ? new[] { "1" } : [], .. option]);
        Assert.Equal(2, r.Code);
        Assert.Contains(repeated, r.Err);
        Assert.Contains(named, r.Err);
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("--watch=1")]
    [InlineData("--all-ips")]
    public async Task Call_does_not_leave_out_the_check_against_the_document(string repeated)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(500, "Error", "x"));
        using var folder = new CliFolder();
        string document = folder.Write("api.json", """{"openapi":"3.0.0","paths":{"/a":{"get":{"operationId":"a","responses":{"200":{"description":"ok"}}}}}}""");

        var r = Run(5, "call", document, "a", "--server", server.BaseUrl, repeated);
        Assert.Equal(2, r.Code);
        Assert.Contains("--no-validate", r.Err);
        Assert.Empty(server.Requests);

        if (repeated == "--all-ips") Assert.Equal(0, folder.Run("call", document, "a", "--server", server.BaseUrl, repeated, "--no-validate").Code);
    }

    [Fact]
    public async Task All_ips_still_does_what_it_can_do()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(404, "Not Found", "x"));
        using var folder = new CliFolder();
        var r = folder.Run("send", server.BaseUrl + "/", "--all-ips", "--fail", "--show-redirects", "--har", folder.File("a.har"));
        Assert.Equal(1, r.Code);
        Assert.Contains("1 responded", r.Out);
        Assert.True(File.Exists(folder.File("a.har")));
    }

    [Theory]
    [InlineData("--all-ips")]
    [InlineData("--watch")]
    public async Task What_the_answers_set_goes_into_the_cookie_jar(string repeated)
    {
        int n = 0;
        // Only the first two answers set it: the watch may send again before it is stopped.
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x",
            Interlocked.Increment(ref n) is var answer and <= 2 ? [$"Set-Cookie: sid=v{answer}; Max-Age=600"] : []));
        using var folder = new CliFolder();
        string jar = folder.File("jar.json");
        if (repeated == "--all-ips") Assert.Equal(0, folder.Run("send", server.BaseUrl + "/", repeated, "--cookie-jar", jar).Code);
        else await WatchAsync(server, 2, "--cookie-jar", jar);
        Assert.Contains(repeated == "--all-ips" ? "v1" : "v2", File.ReadAllText(jar));
    }

    [Fact]
    public async Task Origin_gives_its_verdict_for_every_address_and_once_while_watching()
    {
        await using var server = new RawHttpServer(r => RawHttpServer.Response(200, "OK", "x", "Access-Control-Allow-Origin: https://app.example"));
        var all = Run(5, "send", server.BaseUrl + "/", "--all-ips", "--origin", "https://app.example");
        Assert.Contains("127.0.0.1: cors: a page on https://app.example can read this response", all.Err);
        string watched = await WatchAsync(server, 3, "--origin", "https://app.example");
        Assert.Equal(2, watched.Split("cors: a page on https://app.example can read").Length);
    }

    [Fact]
    public async Task All_ips_keeps_a_typed_resolve()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        // The name exists nowhere: only the typed address can answer for it.
        var r = Run(5, "send", $"http://node.invalid:{server.Port}/", "--all-ips", "--resolve", $"node.invalid:{server.Port}:127.0.0.1", "--no-proxy");
        Assert.True(r.Code == 0, r.Err);
        Assert.StartsWith("127.0.0.1 ", r.Out);
        Assert.Contains("1 address ", r.Out);
    }

    /// <summary>Runs `send --watch` until it has printed this many answers, at least, and returns its messages.
    /// What it does with an answer it has printed, it still does after it is stopped.</summary>
    private static async Task<string> WatchAsync(RawHttpServer server, int answers, params string[] options)
    {
        int before = server.Requests.Count;
        using var stop = new CancellationTokenSource();
        var se = new StringWriter();
        var text = new StringWriter();
        var so = TextWriter.Synchronized(text);   // locks itself, so that is the lock to read under
        int Lines() { lock (so) return text.ToString().Split('\n').Length - 1; }
        var run = Task.Run(() => CliApp.Run(["send", server.BaseUrl + "/", "--watch", "0.05", .. options, "--no-config"], so, se, services: Servers.RunningCommand.Services(stop.Token)));
        await Servers.ServersTests.WaitUntil(() => Lines() >= answers || run.IsCompleted);
        stop.Cancel();
        Assert.True(await run.WaitAsync(TimeSpan.FromSeconds(20)) == 0, se.ToString());
        Assert.True(server.Requests.Count - before >= answers);
        return se.ToString();
    }

    [Theory]
    [InlineData("-4", "127.0.0.1", "::1")]
    [InlineData("-6", "::1", "127.0.0.1")]
    public void All_ips_keeps_to_the_address_family_that_was_asked_for(string family, string kept, string left)
    {
        // Nothing has to listen: a row for each address is printed either way.
        if (!Dns.GetHostAddresses("localhost").Any(a => a.ToString() == kept)) return;
        var r = Run(5, "send", "http://localhost:9/", "--all-ips", family, "--no-proxy");
        Assert.Contains(kept + " ", r.Out);
        Assert.DoesNotContain(left + " ", r.Out);
        Assert.Contains("1 address ", r.Out);
    }
}
