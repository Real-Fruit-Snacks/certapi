using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`certapi cors --audit` and `--diff` against a server that gives no answer: nothing was found
/// because nothing was looked at, and a CI step must not pass on it.</summary>
public class CorsNoAnswerTests
{
    private const string Origin = "https://app.example";

    private static (int Code, string Out, string Err) Cli(params string[] args)
    {
        var (so, se) = (new StringWriter(), new StringWriter());
        string state = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json");
        int code = CliApp.Run([.. args, "--no-config"], so, se, new MemoryStream(), new CliServices { LiveStatePath = state, UserConfigPath = null });
        return (code, so.ToString(), se.ToString());
    }

    /// <summary>Takes every connection and closes it without a word.</summary>
    private static RawHttpServer Silent() => new(_ => "");

    [Theory]
    [InlineData("http", "none of the 13 requests got an answer")]
    [InlineData("ws", "none of the 12 handshakes got an answer")]
    public async Task An_audit_without_an_answer_is_incomplete(string scheme, string said)
    {
        await using var server = Silent();
        string[] ask = ["cors", $"{scheme}://127.0.0.1:{server.Port}/", "--audit", "--origin", Origin];
        var (text, quiet, json) = (Cli(ask), Cli([.. ask, "-q"]), Cli([.. ask, "--json"]));

        foreach (var r in new[] { text, quiet, json })
        {
            Assert.Equal(1, r.Code);
            Assert.Contains(said, r.Out);
            Assert.DoesNotContain("no findings", r.Out);
        }
        Assert.DoesNotContain("findings   none", text.Out);
        Assert.DoesNotContain("refused ", text.Out);
        Assert.DoesNotContain("was not allowed", text.Out);
        Assert.StartsWith("incomplete: ", quiet.Out);
        Assert.StartsWith("none of the", JsonDocument.Parse(json.Out).RootElement.GetProperty("incomplete").GetString());
    }

    [Fact]
    public async Task One_probe_without_an_answer_leaves_the_audit_incomplete_and_keeps_what_was_found()
    {
        await using var server = new RawHttpServer(r => r.Header("Origin") switch
        {
            "null" => "",
            { } origin when origin.StartsWith("https://certapi-cors-audit.app", StringComparison.Ordinal) =>
                RawHttpServer.Response(200, "OK", "{}", "Vary: Origin", "Access-Control-Allow-Origin: " + origin),
            _ => RawHttpServer.Response(200, "OK", "{}")
        });

        var r = Cli("cors", server.BaseUrl + "/", "--audit", "--origin", Origin);

        Assert.Equal(1, r.Code);
        Assert.Contains("Every subdomain is trusted", r.Out);
        Assert.Contains("incomplete 1 of the 13 requests got no answer, so there may be more to find", r.Out);
    }

    [Fact]
    public async Task An_audit_with_every_answer_is_complete()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));

        var r = Cli("cors", server.BaseUrl + "/", "--audit", "--origin", Origin);
        var json = Cli("cors", server.BaseUrl + "/", "--audit", "--origin", Origin, "--json");

        Assert.Equal((0, 0), (r.Code, json.Code));
        Assert.Contains("findings   none: only the origins it should allow were allowed", r.Out);
        Assert.DoesNotContain("incomplete", r.Out);
        Assert.Equal(JsonValueKind.Null, JsonDocument.Parse(json.Out).RootElement.GetProperty("incomplete").ValueKind);
    }

    [Fact]
    public async Task Two_addresses_that_gave_no_answer_are_not_called_the_same()
    {
        await using var server = Silent();
        foreach (string[] more in new string[][] { [], ["-X", "PUT"] })   // the request, and a preflight
        {
            var r = Cli(["cors", server.BaseUrl + "/a", "--diff", server.BaseUrl + "/b", "--origin", Origin, .. more]);

            Assert.Equal(1, r.Code);
            Assert.Contains("no answer  →  no answer", r.Out);
            Assert.DoesNotContain("identical", r.Out);
        }
    }

    // ---- WebSocket ----

    private static async Task<IReadOnlyList<WebSocketOriginProbe>> Handshakes(Func<string, (bool, int?, string?)> answer) =>
        await WebSocketOrigins.ProbeAsync(CorsAudit.ProbesFor(new Uri(Origin)), o => Task.FromResult(answer(o)));

    [Fact]
    public async Task A_server_that_hangs_up_on_other_origins_refuses_them()
    {
        var probes = await Handshakes(o => o == Origin ? (true, 101, null) : (false, null, "the connection was closed"));

        Assert.Null(WebSocketOrigins.Incomplete(probes));
        Assert.Contains("findings   none", WebSocketOrigins.Describe(probes, WebSocketOrigins.Grade(probes), "wss://api.example/"));
    }

    [Fact]
    public async Task A_server_that_went_away_refused_nothing()
    {
        int asked = 0;
        var probes = await Handshakes(_ => asked++ < 3 ? (false, 403, "403") : (false, null, "connection refused"));

        Assert.NotNull(WebSocketOrigins.Incomplete(probes));
        string shown = WebSocketOrigins.Describe(probes, WebSocketOrigins.Grade(probes), "wss://api.example/");
        Assert.Contains("incomplete the handshake from the trusted origin got no answer", shown);
        Assert.DoesNotContain("findings   none", shown);
    }

    [Fact]
    public async Task Each_origin_that_should_be_refused_is_a_finding_when_it_is_not()
    {
        foreach (var (kind, origin) in CorsAudit.ProbesFor(new Uri(Origin)))
        {
            var findings = WebSocketOrigins.Grade(await Handshakes(o => o == origin || o == Origin ? (true, 101, null) : (false, 403, null)));

            if (kind == "trusted origin") { Assert.Empty(findings); continue; }
            var expected = kind switch
            {
                "port look-alike" or "plain http" => CorsSeverity.Medium,
                "subdomain" => CorsSeverity.Low,
                _ => CorsSeverity.High
            };
            Assert.True(findings.Count == 1 && findings[0].Severity == expected, kind);
        }
        // One finding says it all when the server takes any origin.
        Assert.Equal(["Any origin may open the socket", "The null origin may open the socket"],
            WebSocketOrigins.Grade(await Handshakes(_ => (true, 101, null))).Select(f => f.Title));
    }
}
