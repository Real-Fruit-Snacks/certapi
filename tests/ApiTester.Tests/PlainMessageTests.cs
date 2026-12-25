using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What a command says when it cannot start, when a file holds something else, and why a server
/// is not trusted: in words, with what to do about it.</summary>
public class PlainMessageTests
{
    private const string Api = """{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}""";

    [Theory]
    [InlineData("--port", "twin", "--openapi", "API", "--port", "PORT")]
    [InlineData("--port", "pki", "serve", "--dir", "PKI", "--port", "PORT")]
    [InlineData("--port", "mock", "--port", "PORT")]
    [InlineData("--http <port>", "mcp", "--allow", "127.0.0.1", "--http", "PORT")]
    [InlineData("--listen-port", "guard", "http://127.0.0.1:9/", "--once", "--listen-port", "PORT")]
    public void A_port_that_is_taken_is_named_with_the_option_that_changes_it(string option, params string[] command)
    {
        using var folder = new CliFolder();
        using var taken = Taken(out int port);
        if (command.Contains("PKI")) Assert.Equal(0, folder.Run("pki", "init", "--dir", folder.File("pki")).Code);
        string api = folder.Write("api.json", Api);
        var r = StreamsKit.Run(5, command.Select(a => a switch { "PORT" => $"{port}", "API" => api, "PKI" => folder.File("pki"), _ => a }).ToArray());
        Assert.Equal(1, r.Code);
        Assert.Contains($"error: could not listen on port {port} (", r.Err);
        Assert.Contains($"Try a different {option}.", r.Err);
    }

    [Fact]
    public void Mitm_names_a_port_that_is_taken()
    {
        using var folder = new CliFolder();
        using var taken = Taken(out int port);
        var ex = Assert.Throws<CliFailureException>(() => MitmCommand.Run(new Args(["--port", $"{port}", "--no-auto-cert"], "mitm"),
            TextWriter.Null, TextWriter.Null, new CliServices { UserConfigPath = null, LiveStatePath = folder.Workspace }, new NoProxySetting(), folder.File("record.json")));
        Assert.StartsWith($"could not listen on port {port} (", ex.Message);
        Assert.EndsWith("Try a different --port.", ex.Message);
    }

    private static TcpListener Taken(out int port)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        listener.Start();
        port = ((IPEndPoint)listener.LocalEndpoint).Port;
        return listener;
    }

    private sealed class NoProxySetting : ISystemProxyValues
    {
        public int? Enable { get; set; }
        public string? Server { get; set; }
        public string? Override { get; set; }
        public void Announce() { }
    }

    [Theory]
    [InlineData("""[{"name":"api"}]""", "target 1 has no \"url\"")]
    [InlineData("""[{"url":"http://127.0.0.1:9/"},{"name":"api","url":null}]""", "target 2 has no \"url\"")]
    [InlineData("[null]", "target 1 has no \"url\"")]
    [InlineData("""{"targets":[]}""", "it holds no list of targets, such as [{")]
    [InlineData("[]", "lists no targets")]
    public void A_targets_file_that_guard_cannot_use_is_explained(string text, string reason)
    {
        using var folder = new CliFolder();
        var r = folder.Run("guard", "--once", "--targets", folder.Write("targets.json", text));
        Assert.Equal(3, r.Code);
        Assert.Contains(reason, r.Err);
        Assert.DoesNotContain("Path: $", r.Err);
    }

    [Fact]
    public void A_certificate_that_would_outlive_its_ca_is_refused_with_the_days_there_are()
    {
        using var folder = new CliFolder();
        string dir = folder.File("pki");
        Assert.Equal(0, folder.Run("pki", "init", "--dir", dir).Code);
        foreach (string days in new[] { "99999", "2147483647" })
        {
            var r = folder.Run("pki", "issue", "--dir", dir, "--cn", "api.local", "--days", days);
            Assert.Equal(3, r.Code);
            var most = System.Text.RegularExpressions.Regex.Match(r.Err, @"valid until \d{4}-\d\d-\d\d, so a certificate cannot be valid for \d+ days: --days (\d+) is the most");
            Assert.True(most.Success, r.Err);
            Assert.Equal(0, folder.Run("pki", "issue", "--dir", dir, "--cn", "most.local", "--days", most.Groups[1].Value).Code);
        }
    }

    [Fact]
    public void A_file_without_trace_events_is_not_replayed_as_one()
    {
        using var folder = new CliFolder();
        var other = folder.Run("trace", "--replay-events", folder.Write("a.jsonl", "{\"name\":\"package\"}\n"));
        Assert.Equal(3, other.Code);
        Assert.Contains("line 1: it has no \"provider\"", other.Err);
        Assert.Equal(0, folder.Run("trace", "--replay-events", folder.Write("b.jsonl", "{\"timestampUtc\":\"2026-01-01T00:00:00Z\"}\n")).Code);
    }

    [Fact]
    public void Tls_says_in_words_why_a_server_is_not_trusted()
    {
        using var issuer = SelfSignedCertificateFactory.CreateCertificateAuthority("Words test CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("api.words.test", issuer, true, false);
        using var site = StreamsKit.Peer.Http("text/plain", "ok", tls: certificate);

        var r = StreamsKit.Run(5, "tls", $"127.0.0.1:{site.Port}");
        Assert.Equal(0, r.Code);
        Assert.Matches(@"trusted +NO \W it was not issued for 127\.0\.0\.1; its issuer is not trusted here \(Words test CA\)", r.Out);
        // Programs read the name of the error, which stays what it was.
        var json = JsonDocument.Parse(StreamsKit.Run(5, "tls", $"127.0.0.1:{site.Port}", "--json").Out).RootElement;
        Assert.Contains("RemoteCertificateChainErrors", json.GetProperty("TrustProblem").GetString());
    }

    [Fact]
    public void Tls_says_nothing_about_the_trust_of_a_server_that_never_answered()
    {
        using var site = StreamsKit.Peer.Silent();
        var r = StreamsKit.Run(5, "tls", $"127.0.0.1:{site.Port}", "--timeout", "1");
        Assert.Equal(1, r.Code);
        Assert.DoesNotContain("trusted", r.Out);
        Assert.DoesNotContain("not requested", r.Out);
        Assert.Contains("error: ", r.Err);
    }
}
