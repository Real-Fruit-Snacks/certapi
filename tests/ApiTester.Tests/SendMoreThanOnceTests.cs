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
