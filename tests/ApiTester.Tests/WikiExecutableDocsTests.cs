using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Self-verifying executable documentation suite:
/// <list type="number">
///   <item>Extracts every <c>certapi ...</c> CLI command example across all <c>wiki/*.md</c>,
///   <c>docs/USAGE.md</c>, and <c>docs/index.html</c> and validates every subcommand and option flag
///   against the live CLI dispatch table and parser.</item>
///   <item>Executes canonical offline and loopback handbook examples end to end on both Windows and
///   portable Linux (<c>-p:CertapiPortable=true</c>).</item>
/// </list></summary>
public sealed class WikiExecutableDocsTests
{
    private static readonly HashSet<string> GlobalSwitchFlags = new(StringComparer.Ordinal)
    {
        "--debug", "--no-config", "--trace", "--trace-verbose", "--trace-include-secrets",
        "--safe-mode", "--help", "-h", "--version", "-v"
    };

    private static readonly HashSet<string> GlobalValueFlags = new(StringComparer.Ordinal)
    {
        "--log-file", "--profile", "--config", "--trace-file", "--trace-filter"
    };

    private static readonly Dictionary<string, string> CommandFiles = new(StringComparer.Ordinal)
    {
        ["SendCommand.cs"] = "send", ["CurlCommand.cs"] = "curl", ["RunCommand.cs"] = "run", ["FuzzCommand.cs"] = "fuzz",
        ["BenchCommand.cs"] = "bench", ["SseCommand.cs"] = "sse", ["WsCommand.cs"] = "ws",
        ["CertsCommand.cs"] = "certs", ["SelfTestCommand.cs"] = "selftest", ["MockCommand.cs"] = "mock",
        ["ImportCommand.cs"] = "import", ["ExportCommand.cs"] = "export", ["TrustCommand.cs"] = "trust",
        ["ServeCommand.cs"] = "serve", ["GrpcCommand.cs"] = "grpc", ["McpCommand.cs"] = "mcp",
        ["DoctorCommand.cs"] = "doctor", ["ProxyCommand.cs"] = "proxy",
        ["ConnectionsCommand.cs"] = "connections", ["TokenCommand.cs"] = "token",
        ["ConfigCommand.cs"] = "config", ["CompletionCommand.cs"] = "completion",
        ["UpdateCommand.cs"] = "update",
        ["CallCommand.cs"] = "call", ["TlsCommand.cs"] = "tls", ["CrawlCommand.cs"] = "crawl",
        ["BrowseCommand.cs"] = "browse", ["SignalRCommand.cs"] = "signalr", ["MqttCommand.cs"] = "mqtt",
        ["CorsCommand.cs"] = "cors", ["DaemonCommand.cs"] = "daemon",
        ["PkiCommand.cs"] = "pki", ["AuditCommand.cs"] = "audit", ["TuiCommand.cs"] = "tui",
        ["GuardCommand.cs"] = "guard", ["TwinCommand.cs"] = "twin",
        ["MitmCommand.cs"] = "mitm", ["MapCommand.cs"] = "map", ["TraceCommand.cs"] = "trace", ["UiCommand.cs"] = "ui",
        ["BatchCommand.cs"] = "batch", ["InspectCommand.cs"] = "inspect", ["WorkspaceCommand.cs"] = "workspace",
        ["CassetteCommand.cs"] = "cassette", ["DiffEnvCommand.cs"] = "diff-env", ["GraphQlCommand.cs"] = "graphql", ["WikiCommand.cs"] = "wiki",
    };

    private static string? Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "wiki")) &&
                Directory.Exists(Path.Combine(dir.FullName, "src", "ApiTester.Cli")))
                return dir.FullName;
            dir = dir.Parent;
        }
        return null;
    }

    private static CliServices IsolatedServices() => new()
    {
        ListCertificates = _ => Array.Empty<CertificateInfo>(),
        FindCertificate = _ => null,
        LiveStatePath = Path.Combine(Path.GetTempPath(), $"certapi-wikidoc-{Guid.NewGuid():N}.json"),
        UserConfigPath = null,
        Environment = _ => null
    };

    [Fact]
    public void Every_certapi_command_example_in_wiki_and_docs_uses_valid_commands_and_flags()
    {
        if (Root() is not { } root) return;

        var validOptionsByCommand = BuildCommandOptionMap(root);
        Assert.NotEmpty(validOptionsByCommand);

        var targets = new List<string>();
        targets.AddRange(Directory.GetFiles(Path.Combine(root, "wiki"), "*.md").OrderBy(f => f, StringComparer.OrdinalIgnoreCase));
        string usage = Path.Combine(root, "docs", "USAGE.md");
        if (File.Exists(usage)) targets.Add(usage);
        string indexHtml = Path.Combine(root, "docs", "index.html");
        if (File.Exists(indexHtml)) targets.Add(indexHtml);

        int checkedCommands = 0;
        var failures = new List<string>();

        foreach (string file in targets)
        {
            string rel = Path.GetRelativePath(root, file).Replace('\\', '/');
            var snippets = file.EndsWith(".html", StringComparison.OrdinalIgnoreCase)
                ? ExtractHtmlCommands(File.ReadAllText(file))
                : ExtractMarkdownCommands(File.ReadAllText(file));

            foreach (var (lineNo, rawCmd) in snippets)
            {
                var tokens = TokenizeShellCommand(rawCmd);
                if (tokens.Count == 0) continue;

                // Find `certapi` or `certapi.exe` (handles pipelines like `Get-Content x | certapi batch -`)
                for (int idx = 0; idx < tokens.Count; idx++)
                {
                    string tok = tokens[idx];
                    if (!IsCertapiExecutable(tok)) continue;

                    // Collect tokens until shell separator (|, ;, &&, ||, >, 2>, >>)
                    var cmdTokens = new List<string>();
                    int j = idx + 1;
                    while (j < tokens.Count && !IsShellSeparator(tokens[j]))
                    {
                        cmdTokens.Add(tokens[j]);
                        j++;
                    }
                    idx = j;
                    if (cmdTokens.Count == 0) continue;

                    ValidateInvocation(rel, lineNo, rawCmd, cmdTokens, validOptionsByCommand, failures, ref checkedCommands);
                }
            }
        }

        Assert.True(checkedCommands >= 150, $"Expected at least 150 certapi command examples across docs, found only {checkedCommands}.");
        Assert.Empty(failures);
    }

    private static void ValidateInvocation(
        string relPath,
        int lineNo,
        string rawCmd,
        List<string> tokens,
        Dictionary<string, HashSet<string>> validOptionsByCommand,
        List<string> failures,
        ref int checkedCommands)
    {
        // Skip schematic usage syntax lines like `certapi <command> [options]` or `certapi ...`
        if (tokens.Any(t => t == "<command>" || t == "..." || t == "…" || t.StartsWith("[", StringComparison.Ordinal)))
            return;

        // Peel off leading global flags to find the command name
        string? command = null;
        var remaining = new List<string>();
        for (int i = 0; i < tokens.Count; i++)
        {
            string t = tokens[i];
            if (command is null)
            {
                if (t is "--version" or "-v" or "--help" or "-h" or "help")
                {
                    checkedCommands++;
                    return;
                }
                if (GlobalSwitchFlags.Contains(t)) continue;
                if (GlobalValueFlags.Contains(t)) { i++; continue; }
                if (t.StartsWith("--", StringComparison.Ordinal) && t.Contains('='))
                {
                    string head = t[..t.IndexOf('=')];
                    if (GlobalValueFlags.Contains(head)) continue;
                }
                if (t.StartsWith('-'))
                {
                    failures.Add($"{relPath}:{lineNo} unknown leading global flag '{t}' in: {rawCmd}");
                    return;
                }
                command = t.ToLowerInvariant();
                continue;
            }
            remaining.Add(t);
        }

        if (command is null) return;
        checkedCommands++;

        if (!validOptionsByCommand.TryGetValue(command, out var allowedFlags))
        {
            failures.Add($"{relPath}:{lineNo} unknown command '{command}' in: {rawCmd}");
            return;
        }

        // `certapi curl` intentionally accepts arbitrary native curl flags
        if (command == "curl") return;

        // Walk expanded tokens (matching Args.cs bundle & --opt=val rules)
        var expanded = new Args(remaining, command).ExpandedTokens;
        bool expectValue = false;
        foreach (string t in expanded)
        {
            if (t == "--") break;
            if (expectValue) { expectValue = false; continue; }
            if (t == "-" || !t.StartsWith('-')) continue;
            // Skip documentation placeholders like `--<flag>` or `-<x>`
            if (t.Contains('<') || t.Contains('>') || t.Contains('…')) continue;

            string flag = t;
            if (GlobalSwitchFlags.Contains(flag)) continue;
            if (GlobalValueFlags.Contains(flag)) { expectValue = true; continue; }

            if (!allowedFlags.Contains(flag))
            {
                failures.Add($"{relPath}:{lineNo} unknown flag '{flag}' for command '{command}' in: {rawCmd}");
                continue;
            }

            // Track whether this option consumes the next token (so values starting with '-' like `-d -1` don't false-positive)
            if (FlagConsumesValue(command, flag))
                expectValue = true;
        }
    }

    private static bool FlagConsumesValue(string command, string flag)
    {
        if (flag.Length == 2 && flag[0] == '-' && Args.BundleValued.Contains(flag[1]))
            return true;
        if (!flag.StartsWith("--", StringComparison.Ordinal)) return false;
        string? help = CliApp.HelpFor(command);
        if (help is null) return false;
        return Regex.IsMatch(help, @"(?<![A-Za-z0-9\-])" + Regex.Escape(flag) + @"(?:=|\s+<)");
    }

    private static Dictionary<string, HashSet<string>> BuildCommandOptionMap(string root)
    {
        static HashSet<string> ExtractCalls(string text)
        {
            var set = new HashSet<string>(StringComparer.Ordinal);
            foreach (Match call in Regex.Matches(text, @"args\.(?:Flag|FlagOrNull|Value|Values|Switch|Negated|OptionalValue|ListValue)\(([^)]*)\)"))
            {
                bool isSwitch = call.Value.StartsWith("args.Switch(", StringComparison.Ordinal) ||
                                call.Value.StartsWith("args.Negated(", StringComparison.Ordinal);
                foreach (Match lit in Regex.Matches(call.Groups[1].Value, @"""(-{1,2}[A-Za-z0-9][A-Za-z0-9.\-]*)"""))
                {
                    string opt = lit.Groups[1].Value;
                    set.Add(opt);
                    if (isSwitch && opt.StartsWith("--", StringComparison.Ordinal) && !opt.StartsWith("--no-", StringComparison.Ordinal))
                        set.Add("--no-" + opt[2..]);
                }
            }
            // Also catch Negated("--foo") where parser accepts --no-foo
            foreach (Match m in Regex.Matches(text, @"args\.Negated\(\s*""--([A-Za-z0-9\-]+)"""))
                set.Add("--no-" + m.Groups[1].Value);
            return set;
        }

        string cliDir = Path.Combine(root, "src", "ApiTester.Cli");
        string transportText = File.ReadAllText(Path.Combine(cliDir, "TransportFlags.cs"));
        int full = transportText.IndexOf("public static TransportOverrides Parse(", StringComparison.Ordinal);
        int streamHelp = transportText.IndexOf("public const string StreamHelp", StringComparison.Ordinal);
        int stream = transportText.IndexOf("public static TransportOptions ParseStreamSubset(", StringComparison.Ordinal);
        var fullTransport = ExtractCalls(transportText[full..streamHelp]);
        var streamTransport = ExtractCalls(transportText[stream..]);
        var certOpts = ExtractCalls(File.ReadAllText(Path.Combine(cliDir, "CliCert.cs")));

        var map = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (fileName, cmdName) in CommandFiles)
        {
            string path = Path.Combine(cliDir, "Commands", fileName);
            if (!File.Exists(path)) continue;
            string src = File.ReadAllText(path);
            var opts = ExtractCalls(src);
            if (src.Contains("TransportFlags.Parse(", StringComparison.Ordinal)) opts.UnionWith(fullTransport);
            if (src.Contains("ParseStreamSubset(", StringComparison.Ordinal)) opts.UnionWith(streamTransport);
            if (src.Contains("CliCert.", StringComparison.Ordinal)) opts.UnionWith(certOpts);
            // Expand curl aliases from Args.Aliases exactly as the runtime parser does.
            foreach (string existing in opts.ToList())
            {
                if (Args.Aliases.TryGetValue(existing, out var aliases))
                    opts.UnionWith(aliases);
            }
            // Global flags accepted anywhere
            opts.UnionWith(GlobalSwitchFlags);
            opts.UnionWith(GlobalValueFlags);
            map[cmdName] = opts;
        }
        // `certapi call` forwards all remaining options to `certapi send`.
        if (map.TryGetValue("call", out var callOpts) && map.TryGetValue("send", out var sendOpts))
            callOpts.UnionWith(sendOpts);
        return map;
    }

    private static List<(int LineNo, string Command)> ExtractMarkdownCommands(string markdown)
    {
        var results = new List<(int, string)>();
        string[] lines = markdown.Replace("\r\n", "\n").Split('\n');
        bool inFence = false;
        string fenceLang = "";

        for (int i = 0; i < lines.Length; i++)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.StartsWith("```", StringComparison.Ordinal))
            {
                if (!inFence)
                {
                    inFence = true;
                    fenceLang = trimmed[3..].Trim().ToLowerInvariant();
                }
                else
                {
                    inFence = false;
                    fenceLang = "";
                }
                continue;
            }
            if (!inFence) continue;
            if (fenceLang is "json" or "xml" or "yaml" or "yml" or "http" or "csharp" or "cs" or "python" or "ts" or "typescript" or "graphql" or "proto" or "text" or "txt" or "toml")
                continue;

            if (string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith('#')) continue;

            // Strip prompt prefixes (PS>, $, >)
            string line = StripPrompt(trimmed);
            if (!ContainsCertapiCall(line)) continue;

            int startLine = i + 1;
            var joined = new StringBuilder(line);
            while (EndsWithContinuation(joined) && i + 1 < lines.Length)
            {
                // Strip trailing ` or \
                joined.Length -= 1;
                joined.Append(' ');
                i++;
                string next = lines[i].Trim();
                if (next.StartsWith("```", StringComparison.Ordinal)) { inFence = false; break; }
                joined.Append(next);
            }

            results.Add((startLine, joined.ToString()));
        }

        return results;
    }

    private static List<(int LineNo, string Command)> ExtractHtmlCommands(string html)
    {
        var results = new List<(int, string)>();
        foreach (Match m in Regex.Matches(html, @"<span class=""cmdline"">([^<]+)</span>"))
        {
            string decoded = WebUtility.HtmlDecode(m.Groups[1].Value).Trim();
            string cleaned = StripPrompt(decoded);
            if (ContainsCertapiCall(cleaned))
                results.Add((1, cleaned));
        }
        return results;
    }

    private static string StripPrompt(string s)
    {
        if (s.StartsWith("PS>", StringComparison.Ordinal)) return s[3..].TrimStart();
        if (s.StartsWith("PS ", StringComparison.Ordinal) && s.IndexOf('>') is int gt and > 0 and < 40)
            return s[(gt + 1)..].TrimStart();
        if (s.StartsWith("$ ", StringComparison.Ordinal)) return s[2..].TrimStart();
        if (s.StartsWith("> ", StringComparison.Ordinal)) return s[2..].TrimStart();
        return s;
    }

    private static bool ContainsCertapiCall(string line) =>
        line.StartsWith("certapi ", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("certapi.exe ", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith("./certapi ", StringComparison.OrdinalIgnoreCase) ||
        line.StartsWith(@".\certapi.exe ", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("| certapi ", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("| certapi.exe ", StringComparison.OrdinalIgnoreCase);

    private static bool EndsWithContinuation(StringBuilder sb)
    {
        int end = sb.Length - 1;
        while (end >= 0 && char.IsWhiteSpace(sb[end])) end--;
        if (end < 0) return false;
        char c = sb[end];
        if (c == '`') { sb.Length = end + 1; return true; }
        if (c == '\\' && (end == 0 || sb[end - 1] == ' ')) { sb.Length = end + 1; return true; }
        return false;
    }

    private static bool IsCertapiExecutable(string tok)
    {
        string leaf = tok.Trim('"', '\'');
        int sep = leaf.LastIndexOfAny(['/', '\\']);
        if (sep >= 0) leaf = leaf[(sep + 1)..];
        return leaf.Equals("certapi", StringComparison.OrdinalIgnoreCase) ||
               leaf.Equals("certapi.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsShellSeparator(string tok) =>
        tok is "|" or ";" or "&&" or "||" or ">" or ">>" or "2>" or "2>&1";

    private static List<string> TokenizeShellCommand(string line)
    {
        var tokens = new List<string>();
        var cur = new StringBuilder();
        char quote = '\0';

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (quote != '\0')
            {
                if (c == '\\' && quote == '"' && i + 1 < line.Length && line[i + 1] is '"' or '\\')
                {
                    cur.Append(line[++i]);
                }
                else if (c == quote)
                {
                    quote = '\0';
                }
                else
                {
                    cur.Append(c);
                }
                continue;
            }

            if (c is '"' or '\'')
            {
                quote = c;
                continue;
            }
            if (c == '#' && cur.Length == 0)
                break; // trailing shell comment
            if (char.IsWhiteSpace(c))
            {
                if (cur.Length > 0) { tokens.Add(cur.ToString()); cur.Clear(); }
                continue;
            }
            if (c is '|' or ';')
            {
                if (cur.Length > 0) { tokens.Add(cur.ToString()); cur.Clear(); }
                if (i + 1 < line.Length && line[i + 1] == c) { tokens.Add($"{c}{c}"); i++; }
                else tokens.Add(c.ToString());
                continue;
            }
            cur.Append(c);
        }
        if (cur.Length > 0) tokens.Add(cur.ToString());
        return tokens;
    }

    // ------------------------------------------------------------------ executable loopback handbook tests

    [Fact]
    public void Handbook_example_inspect_decodes_jwt_and_spnego_offline()
    {
        // Sample unsigned JWT from offline decode workflow
        string jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLmNvcnAiLCJleHAiOjE5MDAwMDAwMDB9.sig";
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int code = CliApp.Run(["inspect", jwt, "--json"], TextReader.Null, stdout, stderr, services: IsolatedServices());
        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("\"user-42\"", stdout.ToString());

        // Exact SPNEGO/NTLM stdin example from wiki/31-Offline-Auth-Inspector-and-Cert-Health.md
        var out2 = new StringWriter();
        var err2 = new StringWriter();
        using var stdin = new StringReader("Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==");
        int code2 = CliApp.Run(["inspect", "-", "--json"], stdin, out2, err2, services: IsolatedServices());
        Assert.Equal(ExitCodes.Ok, code2);
        Assert.Contains("NTLM", out2.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Handbook_example_workspace_init_status_export_and_import_roundtrip()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"certapi-wiki-ws-{Guid.NewGuid():N}");
        string wsDir = Path.Combine(tempRoot, "api-workspace");
        string suiteFile = Path.Combine(tempRoot, "suite.json");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var svc = IsolatedServices();
            var o1 = new StringWriter();
            var e1 = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["workspace", "init", wsDir], TextReader.Null, o1, e1, services: svc));

            var o2 = new StringWriter();
            var e2 = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["workspace", "status", wsDir, "--json"], TextReader.Null, o2, e2, services: svc));
            Assert.Contains("\"gitIgnoreProtectsSecrets\": true", o2.ToString());

            var o3 = new StringWriter();
            var e3 = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["workspace", "import-dir", wsDir, "--workspace", suiteFile, "--replace"], TextReader.Null, o3, e3, services: svc));
            Assert.True(File.Exists(suiteFile));

            // Safe mode permits status, refuses init
            var o4 = new StringWriter();
            var e4 = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["--safe-mode", "workspace", "status", wsDir, "--json"], TextReader.Null, o4, e4, services: svc));
            var o5 = new StringWriter();
            var e5 = new StringWriter();
            Assert.Equal(ExitCodes.Usage, CliApp.Run(["--safe-mode", "workspace", "init", Path.Combine(tempRoot, "blocked")], TextReader.Null, o5, e5, services: svc));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Handbook_example_cassette_diff_env_doctor_html_and_safe_mode_work_against_loopback()
    {
        await using var leftMock = MockServer.Start(0, MockTlsMode.Http);
        await using var rightMock = MockServer.Start(0, MockTlsMode.Http);
        string tempRoot = Path.Combine(Path.GetTempPath(), $"certapi-wiki-lb-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var svc = IsolatedServices();
            string cassette = Path.Combine(tempRoot, "smoke.certsnap");
            string driftHtml = Path.Combine(tempRoot, "drift.html");
            string docHtml = Path.Combine(tempRoot, "doctor.html");

            // Cassette record + inspect + replay --diff
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "record", cassette, "--url", leftMock.BaseUrl + "/ok"], TextReader.Null, new StringWriter(), new StringWriter(), services: svc));
            var inspectOut = new StringWriter();
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "inspect", cassette, "--json"], TextReader.Null, inspectOut, new StringWriter(), services: svc));
            Assert.Contains("/ok", inspectOut.ToString());
            Assert.Equal(ExitCodes.Ok, CliApp.Run(["cassette", "replay", cassette, "--base-url", rightMock.BaseUrl, "--diff"], TextReader.Null, new StringWriter(), new StringWriter(), services: svc));

            // diff-env with --html-report
            Assert.Equal(ExitCodes.Ok, CliApp.Run([
                "diff-env", "--paths", "/ok",
                "--left-url", leftMock.BaseUrl,
                "--right-url", rightMock.BaseUrl,
                "--html-report", driftHtml
            ], TextReader.Null, new StringWriter(), new StringWriter(), services: svc));
            Assert.True(File.Exists(driftHtml));
            Assert.Contains("Content-Security-Policy", File.ReadAllText(driftHtml));

            // --safe-mode doctor --html-report succeeds, while --safe-mode send -X DELETE exits 2
            Assert.Equal(ExitCodes.Ok, CliApp.Run([
                "--safe-mode", "doctor", leftMock.BaseUrl + "/ok", "--html-report", docHtml
            ], TextReader.Null, new StringWriter(), new StringWriter(), services: svc));
            Assert.True(File.Exists(docHtml));
            Assert.Contains("seal", File.ReadAllText(docHtml), StringComparison.OrdinalIgnoreCase);

            Assert.Equal(ExitCodes.Usage, CliApp.Run([
                "--safe-mode", "send", leftMock.BaseUrl + "/ok", "-X", "DELETE"
            ], TextReader.Null, new StringWriter(), new StringWriter(), services: svc));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Handbook_example_graphql_query_and_safe_mode_mutation_block_work()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource();

        var loop = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    using var client = await listener.AcceptTcpClientAsync(cts.Token);
                    using var stream = client.GetStream();
                    byte[] buf = new byte[4096];
                    _ = await stream.ReadAsync(buf, cts.Token);
                    string body = "{\"data\":{\"me\":{\"id\":\"1\",\"name\":\"Ada\"}}}";
                    string resp = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}";
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(resp), cts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            var svc = IsolatedServices();
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int code = CliApp.Run([
                "--safe-mode", "graphql", "query", $"http://127.0.0.1:{port}/graphql",
                "query { me { id name } }", "--select", "data.me.name"
            ], TextReader.Null, stdout, stderr, services: svc);
            Assert.Equal(ExitCodes.Ok, code);
            Assert.Equal("Ada", stdout.ToString().Trim());

            // Mutation blocked under --safe-mode
            int mutCode = CliApp.Run([
                "--safe-mode", "graphql", "query", $"http://127.0.0.1:{port}/graphql",
                "mutation { deleteUser(id: 1) }"
            ], TextReader.Null, new StringWriter(), new StringWriter(), services: svc);
            Assert.Equal(ExitCodes.Usage, mutCode);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await loop;
        }
    }

    [Fact]
    public void Handbook_example_mcp_self_check_and_embedded_wiki_cover_all_chapters()
    {
        var chapters = EmbeddedWiki.ListChapters();
        Assert.Contains(chapters, c => c.Slug == "29-Certapi-Studio");
        Assert.Contains(chapters, c => c.Slug == "30-Security-Audit-and-HTML-Reports");
        Assert.Contains(chapters, c => c.Slug == "31-Offline-Auth-Inspector-and-Cert-Health");
        Assert.Contains(chapters, c => c.Slug == "32-Git-Workspaces-and-Cassettes");
        Assert.Contains(chapters, c => c.Slug == "33-Contract-Drift-and-GraphQL");
        Assert.Contains(chapters, c => c.Slug == "34-Local-PKI-and-Hardware-Keys");
        Assert.Contains(chapters, c => c.Slug == "35-High-Throughput-Batch-Bench-and-SDKs");

        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int code = CliApp.Run(["mcp", "--preset", "safe", "--allow", "api.corp", "--self-check"], TextReader.Null, stdout, stderr, services: IsolatedServices());
        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("[ok] embedded-wiki:", stdout.ToString());
        Assert.Contains("[ok] rpc-wiki-search:", stdout.ToString());

        // Chapter summaries must capture real prose paragraphs, not bullet continuations
        var install = chapters.Single(c => c.Slug == "02-Installation");
        Assert.DoesNotContain("Windows 11 and up-to-date", install.Summary);
        Assert.Contains("Releases", install.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Interactive_wiki_js_triage_and_builder_commands_and_generated_html_invariants_hold()
    {
        if (Root() is not { } root) return;

        var validOptionsByCommand = BuildCommandOptionMap(root);
        string wikiJsPath = Path.Combine(root, "tools", "wiki_assets", "wiki.js");
        string js = File.ReadAllText(wikiJsPath);

        // 1. Validate every Triage Tree `cmd: 'certapi ...'` entry in wiki.js against live CLI parser
        var failures = new List<string>();
        int checkedCount = 0;
        var lines = js.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            var m = Regex.Match(lines[i], @"cmd:\s*'((?:\\'|[^'])+)'");
            if (!m.Success) continue;
            string cmd = m.Groups[1].Value.Replace("\\'", "'").Replace("\\\\", "\\");
            var tokens = TokenizeShellCommand(cmd);
            if (tokens.Count == 0 || !IsCertapiExecutable(tokens[0])) continue;
            ValidateInvocation("tools/wiki_assets/wiki.js", i + 1, cmd, tokens.Skip(1).ToList(), validOptionsByCommand, failures, ref checkedCount);
        }
        Assert.True(checkedCount >= 18, $"Expected at least 18 Triage commands in wiki.js, found {checkedCount}.");
        Assert.Empty(failures);

        // Ensure stale nonexistent --pac flag is not present anywhere in wiki.js
        Assert.DoesNotContain("--pac ", js);

        // 2. Validate representative commands for every CLI Builder task (including audit with combined PEM)
        string[] builderSamples =
        [
            "certapi send https://api.corp/v1/orders --cert 'CN=My Client' --cert-file .\\client.pem --key-file .\\client.key --http3 --pretty",
            "certapi doctor https://api.corp/health --cert 'CN=My Client' --ja4 --http3 --html-report doctor-report.html",
            "certapi audit https://api.corp/v1/orders --cert-file .\\client.pem --probe-pq --sarif audit.sarif --fail-on high",
            "certapi inspect .\\client.pem --json",
            "certapi certs --health --target https://api.corp --prometheus",
            "certapi diff-env --paths /health,/v1/orders --left-url https://staging.corp --right-url https://prod.corp --fail-on breaking --junit drift.xml",
            "certapi graphql query https://api.corp/graphql 'query { me { id name } }' --cert-file .\\client.pem --key-file .\\client.key --json",
            "certapi mcp --allow api.corp --preset safe --dry-run --http 8833 --print-config codex",
            "certapi batch urls.txt -c 16 --stats --cert-file .\\client.pem --key-file .\\client.key --ndjson",
            "certapi bench https://api.corp/health -n 1000 -c 20 --warmup 2 --html-report bench-report.html",
            "certapi cassette record smoke.certsnap --url https://api.corp/health --cert-file .\\client.pem --key-file .\\client.key --json",
            "certapi workspace export-dir .\\api-workspace --json",
            "certapi --safe-mode workspace status .\\api-workspace --json"
        ];
        foreach (string sample in builderSamples)
        {
            var tokens = TokenizeShellCommand(sample);
            ValidateInvocation("builder-matrix", 1, sample, tokens.Skip(1).ToList(), validOptionsByCommand, failures, ref checkedCount);
        }
        Assert.Empty(failures);

        // 3. Verify generated HTML structural invariants (ordered list continuation & paragraph summaries)
        string ch34Html = File.ReadAllText(Path.Combine(root, "docs", "wiki", "34-Local-PKI-and-Hardware-Keys.html"));
        Assert.Contains("<ol start=\"2\">", ch34Html);
        string llmsTxt = File.ReadAllText(Path.Combine(root, "docs", "llms.txt"));
        Assert.DoesNotContain("Windows 11 and up-to-date", llmsTxt);
    }
}
