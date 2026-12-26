using System.IO;
using System.Text.Json;

namespace ApiTester.Tests;

/// <summary>`certapi mcp --print-config`: the block starts the server that was asked for, and holds no
/// credential.</summary>
public sealed class McpPrintConfigTests
{
    private static List<string> Printed(string json) =>
        JsonDocument.Parse(json).RootElement.GetProperty("mcpServers").GetProperty("certapi").GetProperty("args")
            .EnumerateArray().Select(a => a.GetString()!).ToList();

    [Fact]
    public void The_global_options_of_the_line_are_in_it()
    {
        using var folder = new CliFolder();
        string config = folder.Write("c.json", """{"profiles":{"p":{}}}""");

        var r = folder.RunWith("", "--safe-mode", "--config", config, "--profile", "p", "mcp", "--allow", "127.0.0.1", "--print-config", "claude");

        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(["mcp", "--safe-mode", "--config", config, "--profile", "p", "--allow", "127.0.0.1"], Printed(r.Out));
    }

    /// <summary>The printed line, started as it stands, is a server in safe mode.</summary>
    [Fact]
    public void The_printed_line_starts_a_server_in_safe_mode()
    {
        using var folder = new CliFolder();
        var args = Printed(folder.RunWith("", "mcp", "--allow", "127.0.0.1", "--print-config", "claude", "--safe-mode", "--no-config").Out);

        string call = """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_request","arguments":{"method":"DELETE","url":"http://127.0.0.1:9/x"}}}""";
        string answer = folder.RunWith(call + "\n", [.. args]).Out;

        Assert.Contains("safe mode", answer, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_log_file_is_written_with_its_full_path()
    {
        using var folder = new CliFolder();
        string log = Path.GetRelativePath(Environment.CurrentDirectory, folder.File("certapi.log"));

        var r = folder.RunWith("", "mcp", "--allow", "127.0.0.1", "--no-config", "--log-file", log, "--print-config", "claude");

        Assert.Equal(["mcp", "--no-config", "--log-file", folder.File("certapi.log"), "--allow", "127.0.0.1"], Printed(r.Out));
    }

    [Theory]
    [InlineData("--proxy-header", "Proxy-Authorization: Basic c3ludGg6c3ludGg=")]
    [InlineData("--proxy-header=X-Api-Key: synthetic-value")]
    public void A_proxy_header_with_a_credential_is_refused(params string[] header)
    {
        using var folder = new CliFolder();

        var r = folder.RunWith("", ["mcp", "--allow", "127.0.0.1", "--no-config", "--proxy", "http://127.0.0.1:9", .. header, "--print-config", "claude"]);

        Assert.Equal(2, r.Code);
        Assert.Contains("--proxy-header", r.Err);
        Assert.Empty(r.Out);
        Assert.DoesNotContain("c3ludGg", r.Err);
        Assert.DoesNotContain("synthetic-value", r.Err);
    }

    [Fact]
    public void An_ordinary_proxy_header_is_written()
    {
        using var folder = new CliFolder();
        var r = folder.RunWith("", "mcp", "--allow", "127.0.0.1", "--no-config", "--proxy", "http://127.0.0.1:9", "--proxy-header", "X-Team: blue", "--print-config", "claude");
        Assert.Contains("X-Team: blue", Printed(r.Out));
    }

    /// <summary>MCP hosts keep what a server writes to stderr in log files.</summary>
    [Fact]
    public void The_start_line_shows_the_proxy_of_the_profile_without_its_password()
    {
        using var folder = new CliFolder();
        string config = folder.Write("c.json", """{"profiles":{"p":{"proxy":"http://u:synthpass@127.0.0.1:9"}}}""");
        string err = folder.RunWith("", "mcp", "--allow", "127.0.0.1", "--config", config, "--profile", "p").Err;

        Assert.Contains("127.0.0.1:9", err);
        Assert.DoesNotContain("synthpass", err);
    }

    /// <summary>With --http the client only connects, so what guards the server has to be given to the server.</summary>
    [Fact]
    public void For_a_server_over_HTTP_the_note_names_the_global_options()
    {
        using var folder = new CliFolder();
        var r = folder.RunWith("", "--safe-mode", "--no-config", "mcp", "--allow", "127.0.0.1", "--http", "8080", "--print-config", "claude");
        Assert.Contains("--safe-mode", r.Err);
        Assert.Contains("in front of mcp", r.Err);

        Assert.DoesNotContain("in front of mcp", folder.RunWith("", "mcp", "--allow", "127.0.0.1", "--http", "8080", "--print-config", "claude").Err);
    }
}
