using System.IO;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests;

public class WikiCommandTests
{
    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int code = CliApp.Run(args, stdout, stderr, services: new CliServices { UserConfigPath = null });
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public void Wiki_list_json_returns_all_embedded_chapters()
    {
        var (code, output, err) = Run("--no-config", "wiki", "list", "--json");
        Assert.Equal(ExitCodes.Ok, code);
        Assert.Empty(err);

        using var doc = JsonDocument.Parse(output);
        var root = doc.RootElement;
        Assert.True(root.GetProperty("count").GetInt32() >= 35);
        var chapters = root.GetProperty("chapters").EnumerateArray().ToList();
        Assert.Contains(chapters, c => c.GetProperty("slug").GetString() == "20-MCP-Server");
        Assert.Contains(chapters, c => c.GetProperty("slug").GetString() == "06-Certificates-and-mTLS");
    }

    [Fact]
    public void Wiki_read_supports_slug_and_chapter_number_and_rejects_unknown()
    {
        var (code, output, _) = Run("--no-config", "wiki", "read", "20", "--json");
        Assert.Equal(ExitCodes.Ok, code);
        using var doc = JsonDocument.Parse(output);
        Assert.Equal("20-MCP-Server", doc.RootElement.GetProperty("slug").GetString());
        Assert.Contains("MCP", doc.RootElement.GetProperty("markdown").GetString(), StringComparison.OrdinalIgnoreCase);

        var (missingCode, _, missingErr) = Run("--no-config", "wiki", "read", "99-Does-Not-Exist");
        Assert.Equal(ExitCodes.Data, missingCode);
        Assert.Contains("Unknown handbook chapter", missingErr);
    }

    [Fact]
    public void Wiki_search_json_finds_mtls_and_respects_limit()
    {
        var (code, output, _) = Run("--no-config", "wiki", "search", "client certificate", "--limit", "3", "--json");
        Assert.Equal(ExitCodes.Ok, code);
        using var doc = JsonDocument.Parse(output);
        var hits = doc.RootElement.GetProperty("hits").EnumerateArray().ToList();
        Assert.InRange(hits.Count, 1, 3);
        Assert.True(hits[0].GetProperty("score").GetInt32() > 0);

        var (badLimit, _, _) = Run("--no-config", "wiki", "search", "tls", "--limit", "99");
        Assert.Equal(ExitCodes.Usage, badLimit);
    }

    [Fact]
    public void Wiki_export_obsidian_rewrites_links_preserves_code_blocks_and_refuses_clobber_without_overwrite()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "certapi-wiki-export-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (code, output, err) = Run("--no-config", "wiki", "export", tempDir, "--obsidian", "--json");
            Assert.Equal(ExitCodes.Ok, code);
            Assert.Empty(err);

            using var doc = JsonDocument.Parse(output);
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("obsidian").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("filesWritten").GetInt32() >= 36);

            string mocPath = Path.Combine(tempDir, "00-MOC-Certapi-Handbook.md");
            Assert.True(File.Exists(mocPath));
            string moc = File.ReadAllText(mocPath);
            Assert.StartsWith("---\n", moc);
            Assert.Contains("[[06-Certificates-and-mTLS|", moc);

            string tocPath = Path.Combine(tempDir, "00-Table-of-Contents.md");
            Assert.True(File.Exists(tocPath));
            string toc = File.ReadAllText(tocPath);
            Assert.Contains("tags:\n  - certapi\n  - handbook\n", toc);
            Assert.Contains("[[01-Introduction\\|Introduction]]", toc);
            Assert.DoesNotContain("\r\n", toc);

            // Second export without --overwrite must refuse to clobber existing files
            var (clobberCode, _, clobberErr) = Run("--no-config", "wiki", "export", tempDir, "--obsidian");
            Assert.Equal(ExitCodes.Data, clobberCode);
            Assert.Contains("--overwrite", clobberErr);

            // Second export with --overwrite succeeds cleanly
            var (overwriteCode, _, _) = Run("--no-config", "wiki", "export", tempDir, "--obsidian", "--overwrite");
            Assert.Equal(ExitCodes.Ok, overwriteCode);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void FormatForObsidian_preserves_fenced_and_inline_code_while_rewriting_prose_links()
    {
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["06-Certificates-and-mTLS.md"] = "06-Certificates-and-mTLS",
            ["20-MCP-Server.md"] = "20-MCP-Server",
        };
        var info = new WikiChapterInfo("01-Test", "01-Test.md", "Test \"Quoted\"", 10, "Summary");
        string md = string.Join('\n', [
            "# Test",
            "See [mTLS guide](06-Certificates-and-mTLS.md#store) and [MCP](20-MCP-Server.md) and `[keep](20-MCP-Server.md)` and [ext](https://example.com/a.md).",
            "| # | Page |",
            "| 1 | [MCP Table](20-MCP-Server.md) |",
            "```markdown",
            "Do not rewrite [inside fence](20-MCP-Server.md)",
            "```",
            "After fence [MCP again](20-MCP-Server.md)."
        ]);

        string formatted = WikiCommand.FormatForObsidian(info, md, "3.2.0", known);
        Assert.Contains("title: \"Test \\\"Quoted\\\"\"", formatted);
        Assert.Contains("[[06-Certificates-and-mTLS#store|mTLS guide]]", formatted);
        Assert.Contains("[[20-MCP-Server|MCP]]", formatted);
        Assert.Contains("| 1 | [[20-MCP-Server\\|MCP Table]] |", formatted);
        Assert.Contains("`[keep](20-MCP-Server.md)`", formatted);
        Assert.Contains("[ext](https://example.com/a.md)", formatted);
        Assert.Contains("Do not rewrite [inside fence](20-MCP-Server.md)", formatted);
        Assert.Contains("After fence [[20-MCP-Server|MCP again]].", formatted);
    }

    [Fact]
    public void Wiki_search_supports_flag_shaped_query_after_double_dash()
    {
        var (code, output, err) = Run("--no-config", "wiki", "search", "--json", "--", "--safe-mode");
        Assert.Equal(ExitCodes.Ok, code);
        Assert.Empty(err);
        using var doc = JsonDocument.Parse(output);
        Assert.True(doc.RootElement.GetProperty("count").GetInt32() > 0);
    }

    [Fact]
    public void Wiki_rejects_mismatched_flags_across_subcommands()
    {
        Assert.Equal(ExitCodes.Usage, Run("--no-config", "wiki", "list", "--obsidian").Code);
        Assert.Equal(ExitCodes.Usage, Run("--no-config", "wiki", "read", "20", "--overwrite").Code);
        Assert.Equal(ExitCodes.Usage, Run("--no-config", "wiki", "search", "tls", "--obsidian").Code);
        Assert.Equal(ExitCodes.Usage, Run("--no-config", "wiki", "export", "out", "--limit", "5").Code);
    }

    [Fact]
    public void Wiki_export_refuses_direct_and_ancestor_reparse_point_directories()
    {
        string root = Path.Combine(Path.GetTempPath(), $"certapi-wiki-link-{Guid.NewGuid():N}");
        string vault = Path.Combine(root, "vault");
        string outside = Path.Combine(root, "outside");
        string junc = Path.Combine(vault, "linked-dir");
        Directory.CreateDirectory(vault);
        Directory.CreateDirectory(outside);

        try
        {
            bool created = false;
            if (OperatingSystem.IsWindows())
            {
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c mklink /J \"{junc}\" \"{outside}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                proc!.WaitForExit(5000);
                created = proc.ExitCode == 0;
            }
            else
            {
                Directory.CreateSymbolicLink(junc, outside);
                created = true;
            }

            Assert.True(created, "Expected test junction/symlink creation to succeed.");

            // Direct junction/symlink export target must be refused
            var direct = Run("--no-config", "wiki", "export", junc, "--obsidian", "--json");
            Assert.Equal(ExitCodes.Data, direct.Code);
            Assert.Empty(Directory.GetFiles(outside));

            // Non-existent subdirectory beneath a junction/symlink ancestor must also be refused
            string nested = Path.Combine(junc, "handbook");
            var ancestor = Run("--no-config", "wiki", "export", nested, "--obsidian", "--json");
            Assert.Equal(ExitCodes.Data, ancestor.Code);
            Assert.False(Directory.Exists(Path.Combine(outside, "handbook")));
        }
        finally
        {
            try
            {
                if (Directory.Exists(junc)) Directory.Delete(junc);
                if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
            }
            catch { }
        }
    }
}
