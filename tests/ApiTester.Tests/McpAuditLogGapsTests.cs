using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>`certapi mcp --audit-log`: no call without an entry, and none that is made when the entry
/// cannot be written.</summary>
public sealed class McpAuditLogGapsTests
{
    private static string Call(int id, string tool, object arguments) => JsonSerializer.Serialize(new
    { jsonrpc = "2.0", id, method = "tools/call", @params = new { name = tool, arguments } });

    private static string Session(string log, string input) =>
        StreamsKit.RunWith(null, 5, input + "\n", "mcp", "--allow", "127.0.0.1", "--audit-log", log).Out;

    private static List<JsonElement> Entries(string log) =>
        File.ReadAllLines(log).Where(l => l.Length > 0).Select(l => JsonDocument.Parse(l).RootElement).ToList();

    [Fact]
    public async Task A_call_is_not_made_when_the_log_cannot_be_written()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        string log = folder.File("audit.jsonl");
        Session(log, Call(1, "send_request", new { method = "GET", url = server.BaseUrl + "/first" }));
        Assert.Single(Entries(log));

        // Taken away while the session runs, after the answer to its first call.
        Steps Input(Func<string> written) => new(
            Call(1, "send_request", new { method = "GET", url = server.BaseUrl + "/second" }),
            Answered(written, 1, () => File.SetAttributes(log, FileAttributes.ReadOnly)),
            Call(2, "send_request", new { method = "POST", url = server.BaseUrl + "/unlogged" }),
            Answered(written, 2));
        string answers;
        try { answers = folder.RunWith(Input, "mcp", "--allow", "127.0.0.1", "--audit-log", log, "--no-config").Out; }
        finally { File.SetAttributes(log, FileAttributes.Normal); }

        Assert.DoesNotContain(server.Requests, r => r.Path == "/unlogged");
        Assert.Contains("Not called: the audit log cannot be written", answers);
        Assert.Equal(2, Entries(log).Count);
    }

    /// <summary>The log goes while the request is on its way: the agent must not take the error for a
    /// request that was not made, and send it again.</summary>
    [Fact]
    public async Task An_answer_that_cannot_be_logged_is_withheld()
    {
        using var folder = new CliFolder();
        string log = folder.File("audit.jsonl");
        await using var server = new RawHttpServer(_ =>
        {
            File.SetAttributes(log, FileAttributes.ReadOnly);
            return RawHttpServer.Response(200, "OK", "synthetic answer");
        });

        string answer;
        try
        {
            answer = folder.RunWith(written => new Steps(Call(1, "send_request", new { method = "POST", url = server.BaseUrl + "/x" }), Answered(written, 1)),
                "mcp", "--allow", "127.0.0.1", "--audit-log", log, "--no-config").Out;
        }
        finally { File.SetAttributes(log, FileAttributes.Normal); }

        Assert.Single(server.Requests);
        Assert.DoesNotContain("synthetic answer", answer);
        Assert.Contains("Do not repeat the call", answer);
    }

    [Fact]
    public void A_call_whose_arguments_are_refused_is_logged()
    {
        using var folder = new CliFolder();
        string log = folder.File("audit.jsonl");

        Session(log, Call(1, "send_request", new { method = "GET", url = "http://127.0.0.1:9/", nonsense = true }) + "\n" +
                     Call(2, "send_request", new { method = "GET" }));

        var entries = Entries(log);
        Assert.Equal(2, entries.Count);
        Assert.All(entries, e => Assert.Contains("send_request", e.GetRawText()));
        Assert.Equal(0, folder.RunWith("", "mcp", "--verify-audit", log, "--no-config").Code);
    }

    /// <summary>Waits for the answer to a call: a server whose input ends gives up on the calls still
    /// under way.</summary>
    internal static Action Answered(Func<string> written, int id, Action? then = null) => () =>
    {
        Assert.True(SpinWait.SpinUntil(() => written().Contains($"\"id\":{id},", StringComparison.Ordinal), TimeSpan.FromSeconds(20)));
        then?.Invoke();
    };

    /// <summary>Lines for the server, with something to do before one of them is handed over.</summary>
    internal sealed class Steps(params object[] steps) : TextReader
    {
        private int _at;

        public override string? ReadLine()
        {
            while (_at < steps.Length)
            {
                object step = steps[_at++];
                if (step is string line) return line;
                ((Action)step)();
            }
            return null;
        }
    }

    /// <summary>A pattern that takes too long over an answer: the call was made, so it is in the log, and the
    /// answer nobody could look through is not handed over.</summary>
    [Theory]
    [InlineData("send_request", true)]
    [InlineData("run_saved", false)]   // without a body, only the whole answer with what was expected takes time
    public async Task An_answer_that_cannot_be_redacted_in_time_is_withheld_and_logged(string name, bool body)
    {
        // Every letter gives the pattern another state: a fast one is done before the clock moves on.
        string slow = string.Create(400_000, new Random(1), (letters, from) => { for (int i = 0; i < letters.Length; i++) letters[i] = from.Next(2) == 0 ? 'a' : 'b'; });
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", body ? "synthetic answer " + slow : "", "Content-Type: text/plain"));
        using var folder = new CliFolder();
        folder.Save(("one", new RequestModel
        {
            Method = "POST", BaseUrl = server.BaseUrl, Path = "/x",
            Assertions = [new() { Target = AssertTarget.BodyText, Op = AssertOp.Equals, Value = slow }]
        }));
        string log = folder.File("audit.jsonl");
        var tool = McpCommand.BuildFull(null, new HostAllowlist(["127.0.0.1"]), insecure: false, timeout: 10, includeLocalMachine: false, folder.Workspace, noAutoToken: true,
            new CliServices { WorkingDirectory = folder.File(""), LiveStatePath = folder.File("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
            TextWriter.Null, new TransportOverrides(), notifier: null, auditLog: McpAuditLog.Open(log),
            dlpPolicy: McpDlpPolicy.Create(new McpDlpOptions { RedactRegexPatterns = ["[ab]*a[ab]{20}c"], RedactWithin = TimeSpan.FromTicks(1) })).Tools.Single(t => t.Name == name);

        using var arguments = JsonDocument.Parse(name == "run_saved" ? """{"path":"one"}""" : $$"""{"method":"POST","url":"{{server.BaseUrl}}/x"}""");
        var result = tool.Handler(arguments.RootElement);

        Assert.Single(server.Requests);
        Assert.True(result.IsError);
        Assert.DoesNotContain("synthetic answer", result.Json);
        Assert.Contains("Do not repeat the call", result.Json);
        string entry = Assert.Single(Entries(log)).GetRawText();
        Assert.Contains(name, entry);
        Assert.Contains("\"redacted\":true", entry);
    }
}
