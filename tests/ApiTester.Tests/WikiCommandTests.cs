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

            // Verify real Obsidian heading anchors & inline-code link labels across all exported chapters
            string ch36 = File.ReadAllText(Path.Combine(tempDir, "36-Obsidian-Plugin.md"));
            Assert.Contains("[[02-Installation#Download (recommended)|Releases]]", ch36);
            Assert.DoesNotContain("#download-recommended", ch36);

            string tocRe = File.ReadAllText(tocPath);
            Assert.DoesNotContain("](", StripFencesAndInlineCode(tocRe));

            // Every exported chapter must have zero unrewritten internal chapter links in prose
            foreach (string file in Directory.GetFiles(tempDir, "*.md"))
            {
                string stripped = StripFencesAndInlineCode(File.ReadAllText(file));
                Assert.DoesNotMatch(@"\]\([0-9]{2}-[A-Za-z0-9_.-]+\.md(?:#[A-Za-z0-9_-]+)?\)", stripped);
            }
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private static string StripFencesAndInlineCode(string md)
    {
        var sb = new System.Text.StringBuilder(md.Length);
        bool inFence = false;
        char fenceChar = '\0';
        int fenceLen = 0;
        foreach (string line in md.Split('\n'))
        {
            string trimmed = line.TrimStart();
            if (!inFence && trimmed.Length >= 3 && (trimmed[0] == '`' || trimmed[0] == '~'))
            {
                int n = 0;
                while (n < trimmed.Length && trimmed[n] == trimmed[0]) n++;
                if (n >= 3) { inFence = true; fenceChar = trimmed[0]; fenceLen = n; continue; }
            }
            else if (inFence)
            {
                if (trimmed.Length >= fenceLen && trimmed[0] == fenceChar)
                {
                    int n = 0;
                    while (n < trimmed.Length && trimmed[n] == fenceChar) n++;
                    if (n >= fenceLen && trimmed[n..].Trim().Length == 0) inFence = false;
                }
                continue;
            }
            // Strip inline code spans (`...`) ONLY when not inside a Markdown link label `[`...`](...)`
            string cleaned = System.Text.RegularExpressions.Regex.Replace(line, @"(?<!\[)`[^`]+`(?!\]\()", "");
            sb.AppendLine(cleaned);
        }
        return sb.ToString();
    }

    [Fact]
    public void FormatForObsidian_rewrites_inline_code_labels_and_maps_gfm_anchors_to_obsidian_headings()
    {
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["23-Troubleshooting.md"] = "23-Troubleshooting",
        };
        var headings = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["23-Troubleshooting"] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["start-here-certapi-doctor"] = "Start here: certapi doctor",
            },
        };
        var info = new WikiChapterInfo("00-Test", "00-Test.md", "Test", 10, "Summary");
        string md = "Run [`certapi doctor`](23-Troubleshooting.md#start-here-certapi-doctor) and keep `[literal](23-Troubleshooting.md)`.";
        string formatted = WikiCommand.FormatForObsidian(info, md, "3.3.0", known, headings);
        Assert.Contains("[[23-Troubleshooting#Start here: certapi doctor|`certapi doctor`]]", formatted);
        Assert.Contains("`[literal](23-Troubleshooting.md)`", formatted);
    }

    [Fact]
    public void Wiki_export_overwrite_breaks_hard_links_instead_of_clobbering_outside_files()
    {
        string root = Path.Combine(Path.GetTempPath(), $"certapi-wiki-hardlink-{Guid.NewGuid():N}");
        string exportDir = Path.Combine(root, "export");
        string outsideFile = Path.Combine(root, "outside-sentinel.txt");
        string hardLink = Path.Combine(exportDir, "00-Table-of-Contents.md");
        Directory.CreateDirectory(exportDir);
        File.WriteAllText(outsideFile, "SENTINEL_UNTOUCHED_CONTENT");

        try
        {
            bool linked = false;
            if (OperatingSystem.IsWindows())
            {
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c mklink /H \"{hardLink}\" \"{outsideFile}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                proc!.WaitForExit(5000);
                linked = proc.ExitCode == 0;
            }
            else
            {
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "ln",
                    Arguments = $"\"{outsideFile}\" \"{hardLink}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                proc!.WaitForExit(5000);
                linked = proc.ExitCode == 0;
            }

            Assert.True(linked, "Expected test hard-link creation to succeed.");

            var (code, _, err) = Run("--no-config", "wiki", "export", exportDir, "--obsidian", "--overwrite", "--json");
            Assert.Equal(ExitCodes.Ok, code);
            Assert.Empty(err);
            Assert.Equal("SENTINEL_UNTOUCHED_CONTENT", File.ReadAllText(outsideFile));
            Assert.Contains("tags:\n  - certapi", File.ReadAllText(hardLink));
        }
        finally
        {
            try
            {
                if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
            }
            catch { }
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
    public async Task Wiki_export_refuses_direct_and_ancestor_reparse_point_directories()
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

            // On Windows, pointing TEMP at a junction must NOT exempt it from the reparse-point check.
            // Run in an isolated child process so parallel xUnit tests never observe a mutated TEMP.
            if (OperatingSystem.IsWindows())
            {
                string cliDll = typeof(CliApp).Assembly.Location;
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = Environment.ProcessPath is { Length: > 0 } ep && ep.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase)
                        ? ep
                        : "dotnet",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                psi.ArgumentList.Add(cliDll);
                psi.ArgumentList.Add("--no-config");
                psi.ArgumentList.Add("wiki");
                psi.ArgumentList.Add("export");
                psi.ArgumentList.Add(junc);
                psi.ArgumentList.Add("--obsidian");
                psi.ArgumentList.Add("--json");
                psi.Environment["TEMP"] = junc;
                psi.Environment["TMP"] = junc;
                using var child = System.Diagnostics.Process.Start(psi)!;
                var stdoutTask = child.StandardOutput.ReadToEndAsync();
                var stderrTask = child.StandardError.ReadToEndAsync();
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                await child.WaitForExitAsync(cts.Token);
                _ = await stdoutTask;
                string childErr = await stderrTask;
                Assert.Equal(ExitCodes.Data, child.ExitCode);
                Assert.Contains("symlink or junction", childErr, StringComparison.OrdinalIgnoreCase);
                Assert.Empty(Directory.GetFiles(outside));
            }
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

    [Fact]
    public void Export_markdown_refuses_nested_junction_directory_inside_export_root()
    {
        string root = Path.Combine(Path.GetTempPath(), $"certapi-md-junc-{Guid.NewGuid():N}");
        string vault = Path.Combine(root, "vault");
        string collections = Path.Combine(vault, "certapi-collections");
        string outside = Path.Combine(root, "outside");
        string nestedLink = Path.Combine(collections, "environments");
        string wsFile = Path.Combine(root, "workspace.json");
        Directory.CreateDirectory(collections);
        Directory.CreateDirectory(outside);

        var state = new AppState();
        state.Environments.Add(new ApiEnvironment { Name = "Staging" });
        state.SaveTo(wsFile);

        try
        {
            bool created = false;
            if (OperatingSystem.IsWindows())
            {
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c mklink /J \"{nestedLink}\" \"{outside}\"",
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
                Directory.CreateSymbolicLink(nestedLink, outside);
                created = true;
            }
            Assert.True(created, "Expected nested junction/symlink creation to succeed.");

            var (code, _, err) = Run("--no-config", "export", "markdown", "-o", vault, "--into", "certapi-collections", "--workspace", wsFile);
            Assert.Equal(ExitCodes.Data, code);
            Assert.Contains("symlink or junction", err, StringComparison.OrdinalIgnoreCase);
            Assert.Empty(Directory.GetFiles(outside));
        }
        finally
        {
            try
            {
                if (Directory.Exists(nestedLink)) Directory.Delete(nestedLink);
                if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
            }
            catch { }
        }
    }

    [Fact]
    public void WriteFileAtomically_refuses_destination_conflict_without_overwrite_and_leaves_no_temp_files()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"certapi-wiki-atomic-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string target = Path.Combine(dir, "00-MOC-Certapi-Handbook.md");
            File.WriteAllText(target, "SENTINEL_EXISTING");

            var ex = Assert.Throws<CliDataException>(() =>
                WikiCommand.WriteFileAtomically(dir, "00-MOC-Certapi-Handbook.md", "REPLACED", overwrite: false));
            Assert.Contains("--overwrite", ex.Message);
            Assert.Equal("SENTINEL_EXISTING", File.ReadAllText(target));
            Assert.Empty(Directory.GetFiles(dir, ".certapi-wiki-*.tmp"));

            WikiCommand.WriteFileAtomically(dir, "00-MOC-Certapi-Handbook.md", "REPLACED", overwrite: true);
            Assert.Equal("REPLACED", File.ReadAllText(target));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Export_markdown_breaks_hard_links_instead_of_clobbering_outside_files()
    {
        string root = Path.Combine(Path.GetTempPath(), $"certapi-md-hardlink-{Guid.NewGuid():N}");
        string vault = Path.Combine(root, "vault");
        string envDir = Path.Combine(vault, "certapi-collections", "environments");
        string outsideFile = Path.Combine(root, "outside-sentinel.txt");
        string hardLink = Path.Combine(envDir, "Staging.md");
        string wsFile = Path.Combine(root, "workspace.json");
        Directory.CreateDirectory(envDir);
        File.WriteAllText(outsideFile, "OUTSIDE_MD_SENTINEL");

        var state = new AppState();
        state.Environments.Add(new ApiEnvironment { Name = "Staging" });
        state.SaveTo(wsFile);

        try
        {
            bool linked = false;
            if (OperatingSystem.IsWindows())
            {
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c mklink /H \"{hardLink}\" \"{outsideFile}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                proc!.WaitForExit(5000);
                linked = proc.ExitCode == 0;
            }
            else
            {
                using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "ln",
                    Arguments = $"\"{outsideFile}\" \"{hardLink}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                proc!.WaitForExit(5000);
                linked = proc.ExitCode == 0;
            }
            Assert.True(linked, "Expected test hard-link creation to succeed.");

            var (code, _, _) = Run("--no-config", "export", "markdown", "-o", vault, "--into", "certapi-collections", "--workspace", wsFile);
            Assert.Equal(ExitCodes.Ok, code);
            Assert.Equal("OUTSIDE_MD_SENTINEL", File.ReadAllText(outsideFile));
            Assert.Contains("Staging", File.ReadAllText(hardLink));
            Assert.Empty(Directory.GetFiles(envDir, ".certapi-md-*.tmp"));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }
}
