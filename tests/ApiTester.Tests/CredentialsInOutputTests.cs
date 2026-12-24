using System.IO;
using ApiTester.Cli;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What a command prints ends up in a build log, so a credential in an address, a header or an
/// answer is not in it.</summary>
public sealed class CredentialsInOutputTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-shown-").FullName;
    private string At(string name) => Path.Combine(_dir, name);
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void Config_show_names_a_credential_header_without_its_value_and_hides_the_proxy_password()
    {
        File.WriteAllText(At("cfg.json"), """
            {"defaultProfile":"p","profiles":{"p":{"headers":{"X-Password":"CANARY","X-Session":"CANARY","X-Auth":"CANARY","X-Credential":"CANARY",
            "X-Api-Key":"CANARY","X-Functions-Key":"CANARY","X-Monkey":"CANARY","X-Region":"eu"},"proxy":"svc:CANARY@127.0.0.1:1"}}}
            """);
        var so = new StringWriter();
        Assert.Equal(0, CliApp.Run(["config", "show", "--config", At("cfg.json")], so, new StringWriter(), services: new CliServices { LiveStatePath = At("s.json"), UserConfigPath = null }));
        Assert.DoesNotContain("CANARY", so.ToString());
        Assert.Contains("X-Session: (set)", so.ToString());
        Assert.Contains("X-Region: eu", so.ToString());
        Assert.Contains("svc:REDACTED@127.0.0.1:1", so.ToString());
    }

    [Theory]
    [InlineData("svc:CANARY@127.0.0.1:1", "svc:REDACTED@127.0.0.1:1")]
    [InlineData("svc:CAN@ARY@127.0.0.1:1", "svc:REDACTED@127.0.0.1:1")]
    [InlineData("ftp://svc:CANARY/x@127.0.0.1:1", "ftp://svc:REDACTED@127.0.0.1:1")]
    [InlineData("127.0.0.1:1", "'127.0.0.1:1'")]
    public void A_refused_proxy_address_is_repeated_without_its_password(string proxy, string shown)
    {
        var r = Run(5, "send", "http://127.0.0.1:9/", "--proxy", proxy, "--log-file", At("log"));
        Assert.NotEqual(0, r.Code);
        Assert.Contains(shown, r.Err);
        string all = r.Out + r.Err + File.ReadAllText(At("log"));
        Assert.DoesNotContain("CANARY", all);
        Assert.DoesNotContain("ARY", all);
    }

    [Fact]
    public async Task The_debug_log_of_a_token_request_holds_no_token()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{\"id_token\":\"CANARY\",\"refresh_token\":\"CANARY\",\"token_type\":\"Bearer\"}", "Content-Type: application/json"));
        var r = Run(5, "token", "--token-url", server.BaseUrl + "/t", "--client-id", "a", "--client-secret", "CANARY", "--workspace", At("w.json"), "--log-file", At("log"));
        Assert.Equal(1, r.Code);
        string log = File.ReadAllText(At("log"));
        Assert.Contains("token endpoint response", log);
        Assert.Contains("\"token_type\": \"Bearer\"", log);
        Assert.DoesNotContain("CANARY", log + r.Err);
    }

    [Fact]
    public async Task Json_output_has_the_address_without_its_credentials()
    {
        int answers = 0;
        await using var server = new RawHttpServer(r => r.Path.StartsWith("/go", StringComparison.Ordinal)
            ? RawHttpServer.Response(302, "Found", "", "Location: /end?code=CANARY&page=2")
            : RawHttpServer.Response(200, "OK", "{}", "X-Api-Key: CANARY" + Interlocked.Increment(ref answers)));
        string credentials = server.BaseUrl.Replace("//", "//svc:CANARY@");
        var state = new AppState();
        state.Environments.Add(new ApiEnvironment { Name = "Dev", Variables = { new Variable { Key = "s", Value = "CANARY", Secret = true }, new Variable { Key = "p", Value = "7" } } });
        state.Collections.Add(new CollectionNode { Name = "me", Request = new RequestModel { Method = "GET", BaseUrl = server.BaseUrl.Replace("//", "//svc:{{s}}@"), Path = "/me", QueryParams = { new ParamRow { Key = "api_key", Value = "{{s}}" }, new ParamRow { Key = "page", Value = "{{p}}" } } } });
        state.SaveTo(At("w.json"));

        var run = Run(5, "run", "me", "--workspace", At("w.json"), "--env", "Dev", "--json", "--har", At("a.har"));
        Assert.Contains($"{server.BaseUrl.Replace("//", "//svc:REDACTED@")}/me?api_key=REDACTED&page=7", run.Out.Replace("\\u0026", "&"));
        Assert.Equal("/me?api_key=CANARY&page=7", server.Requests.Last().Path);

        // The archive has "[redacted]" where the answer has a key: nothing to compare it with.
        var same = Run(5, "run", "--diff-har", At("a.har"), "--json");
        Assert.True(same.Code == 0, same.Out + same.Err);

        Assert.Equal(0, Run(5, "send", credentials + "/me?api_key=CANARY", "--har", At("full.har"), "--har-include-secrets").Code);
        var diff = Run(5, "run", "--diff-har", At("full.har"), "--json", "--html-report", At("a.html"));
        Assert.Equal(1, diff.Code);
        Assert.Contains("\"X-Api-Key\"", diff.Out);
        Assert.Contains("header X-Api-Key: [redacted] -> [redacted]", diff.Err);
        var sent = Run(5, "send", credentials + "/me?api_key=CANARY", "--diff", At("full.har"));
        Assert.DoesNotContain("CANARY", sent.Err);
        var replay = Run(5, "run", At("full.har"), "--json");
        var connections = Run(5, "connections", credentials + "/c?api_key=CANARY", "-n", "1", "--json");
        Assert.Equal("/c?api_key=CANARY", server.Requests.Last().Path);
        File.WriteAllText(At("words"), "/f?api_key=CANARY\n");
        var fuzz = Run(5, "fuzz", credentials, "-w", At("words"), "--json", "--all");
        var redirects = Run(5, "send", server.BaseUrl + "/go", "-L", "--show-redirects");
        Assert.Contains("/end?code=REDACTED&page=2", redirects.Err);
        Assert.Contains("header X-Api-Key: [redacted] -> [redacted]", sent.Err);
        foreach (var r in new[] { run, same, diff, replay, connections, fuzz, Run(5, "fuzz", credentials, "-w", At("words"), "--all") })
        {
            Assert.Contains("api_key=REDACTED", r.Out);
            Assert.DoesNotContain("CANARY", r.Out + r.Err);
        }
        Assert.DoesNotContain("CANARY", redirects.Err + File.ReadAllText(At("a.html")));
    }
}
