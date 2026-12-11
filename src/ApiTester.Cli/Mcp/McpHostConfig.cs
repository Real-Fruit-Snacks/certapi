using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ApiTester.Cli.Mcp;

/// <summary><c>certapi mcp --print-config &lt;host&gt;</c>: the block an MCP host's configuration file needs
/// to launch this server (or connect to its loopback Streamable HTTP endpoint when <c>--http</c> is set)
/// with the options the command line was given.</summary>
public static class McpHostConfig
{
    private sealed record HostShape(string Key, bool Typed, bool IsToml, string File);

    private static readonly Dictionary<string, HostShape> Hosts =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["claude"] = new("mcpServers", false, false, "claude_desktop_config.json (Claude Desktop) or .mcp.json (Claude Code)"),
            ["claude-desktop"] = new("mcpServers", false, false, "claude_desktop_config.json"),
            ["claude-code"] = new("mcpServers", false, false, ".mcp.json"),
            ["vscode"] = new("servers", true, false, ".vscode/mcp.json"),
            ["code"] = new("servers", true, false, ".vscode/mcp.json"),
            ["cursor"] = new("mcpServers", false, false, ".cursor/mcp.json"),
            ["windsurf"] = new("mcpServers", false, false, "~/.codeium/windsurf/mcp_config.json"),
            ["zed"] = new("context_servers", false, false, "settings.json (Zed)"),
            ["antigravity"] = new("mcpServers", false, false, "mcp_config.json"),
            ["codex"] = new("mcp_servers", false, true, "~/.codex/config.toml"),
        };

    /// <summary>Options whose value is a secret: written into a configuration file it would sit
    /// there in the clear, and usually in a synced folder.</summary>
    private static readonly string[] Secrets = ["--cert-password", "--cert-pin", "--proxy-user", "-U", "--http-token"];

    /// <summary>Options whose value is a file. An MCP host chooses the working directory, so a
    /// relative path that works here would not work there.</summary>
    private static readonly HashSet<string> PathOptions = new(StringComparer.Ordinal)
    {
        "--workspace", "--cert-file", "--key-file", "--protoset", "--ca-file", "--config",
        "--cassette", "--openapi", "--audit-log", "--record-cassette"
    };

    public static string Render(string host, IReadOnlyList<string> tokens, string? processPath, string? workingDirectory = null)
    {
        if (!Hosts.TryGetValue(host, out var shape))
            throw new CliUsageException($"--print-config '{host}': give claude, vscode, cursor, windsurf, zed, antigravity, or codex.");
        workingDirectory ??= Environment.CurrentDirectory;

        var args = new List<string> { "mcp" };
        string? httpPort = null;

        for (int i = 0; i < tokens.Count; i++)
        {
            string t = tokens[i];
            string name = t.StartsWith("--", StringComparison.Ordinal) && t.IndexOf('=') is var eq and > 2 ? t[..eq] : t;
            bool attached = name.Length != t.Length;
            if (name == "--print-config")
            {
                if (!attached) i++;
                continue;
            }
            if (Secrets.Contains(name, StringComparer.Ordinal))
                throw new CliUsageException(name switch
                {
                    "--cert-pin" => "--print-config will not write --cert-pin into a configuration file: set CERTAPI_CERT_PIN in the host's \"env\" block instead.",
                    "--cert-password" => "--print-config will not write --cert-password into a configuration file: import the certificate into the Windows store and pin it with --cert.",
                    "--http-token" => "--print-config will not write --http-token into a configuration file: set CERTAPI_MCP_TOKEN in your environment instead.",
                    _ => "--print-config will not write --proxy-user into a configuration file: the signed-in Windows user is used for an authenticating proxy without it."
                });
            if (name == "--http")
            {
                httpPort = attached ? t[(name.Length + 1)..] : (i + 1 < tokens.Count ? tokens[++i] : null);
                continue;
            }
            if (PathOptions.Contains(name))
            {
                string? value = attached ? t[(name.Length + 1)..] : i + 1 < tokens.Count ? tokens[++i] : null;
                args.Add(name);
                if (value is not null) args.Add(Path.IsPathRooted(value) ? value : Path.GetFullPath(value, workingDirectory));
                continue;
            }
            args.Add(t);
        }

        if (httpPort is not null)
        {
            if (!int.TryParse(httpPort, out int port) || port is < 1 or > 65535)
                throw new CliUsageException($"--http expects a port between 1 and 65535 when used with --print-config, got '{httpPort}'.");
            string url = $"http://127.0.0.1:{port}/mcp";
            if (shape.IsToml)
            {
                var sb = new StringBuilder();
                sb.AppendLine("[mcp_servers.certapi]");
                sb.Append("url = \"").Append(url).AppendLine("\"");
                sb.AppendLine("bearer_token_env_var = \"CERTAPI_MCP_TOKEN\"");
                return sb.ToString();
            }

            var httpServer = new JsonObject();
            if (shape.Typed) httpServer["type"] = "http";
            httpServer["url"] = url;
            httpServer["headers"] = new JsonObject
            {
                ["Authorization"] = "Bearer ${CERTAPI_MCP_TOKEN}"
            };
            var httpRoot = new JsonObject { [shape.Key] = new JsonObject { ["certapi"] = httpServer } };
            return FormatJson(httpRoot);
        }

        // Running under `dotnet certapi.dll` there is no program to name: the installed command is.
        string command = processPath is null ||
            Path.GetFileNameWithoutExtension(processPath).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            ? "certapi" : processPath;

        if (shape.IsToml)
        {
            var sb = new StringBuilder();
            sb.AppendLine("[mcp_servers.certapi]");
            sb.Append("command = ").AppendLine(TomlString(command));
            sb.Append("args = [");
            for (int i = 0; i < args.Count; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append(TomlString(args[i]));
            }
            sb.AppendLine("]");
            return sb.ToString();
        }

        var server = new JsonObject();
        if (shape.Typed) server["type"] = "stdio";
        server["command"] = command;
        server["args"] = new JsonArray(args.Select(a => (JsonNode)JsonValue.Create(a)!).ToArray());
        var root = new JsonObject { [shape.Key] = new JsonObject { ["certapi"] = server } };
        return FormatJson(root);
    }

    private static string TomlString(string value)
    {
        var sb = new StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append($"\\u{(int)c:x4}");
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }

    private static string FormatJson(JsonObject root) =>
        root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }) + Environment.NewLine;

    /// <summary>The file the block goes in, for the note printed beside it.</summary>
    public static string FileFor(string host) => Hosts.TryGetValue(host, out var s) ? s.File : "";
}
