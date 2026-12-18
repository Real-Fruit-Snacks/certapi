using System.Text;
using System.Text.RegularExpressions;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi wiki</c> — browse, search, and export the offline embedded handbook
/// compiled into the binary (with optional Obsidian <c>[[wikilink]]</c> + YAML frontmatter
/// formatting).</summary>
public static partial class WikiCommand
{
    public const string Help = """
        Usage: certapi wiki list [--json]
               certapi wiki read <slug> [--json]
               certapi wiki search <query> [--limit <n>] [--json]
               certapi wiki export <dir> [--obsidian] [--overwrite] [--json]

        Browse, search, or export the offline handbook chapters compiled into certapi.
        Runs 100% locally with zero network access.

        Subcommands:
          list                List every embedded handbook chapter (slug, title, summary)
          read <slug>         Print one chapter by slug, filename, or chapter number (e.g. 20)
          search <query>      Full-text search across every embedded handbook chapter
          export <dir>        Write every chapter as UTF-8 Markdown into <dir>

        Options:
          --limit <n>         Maximum search hits to return (1–25, default 10; for search)
          --obsidian          Format exported chapters for Obsidian vaults: YAML frontmatter,
                              [[wikilink]] cross-links, and 00-MOC-Certapi-Handbook.md (for export)
          --overwrite         Allow export to overwrite existing chapter files in <dir>
          --json              Emit structured JSON instead of plain text

        Global: --debug and --log-file <path> work here too.

        Examples:
          certapi wiki list
          certapi wiki read 06-Certificates-and-mTLS
          certapi wiki search "client certificate" --limit 5 --json
          certapi wiki export ./certapi-handbook --obsidian --overwrite
        """;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        bool json = args.Flag("--json");
        bool obsidian = args.Flag("--obsidian");
        bool overwrite = args.Flag("--overwrite");
        string? limitRaw = args.Value("--limit");

        var pos = args.Positionals();
        if (pos.Count == 0)
            throw new CliUsageException(Help);

        string sub = pos[0].ToLowerInvariant();
        return sub switch
        {
            "list" => RunList(pos, json, obsidian, overwrite, limitRaw, stdout),
            "read" => RunRead(pos, json, obsidian, overwrite, limitRaw, stdout),
            "search" => RunSearch(pos, json, obsidian, overwrite, limitRaw, stdout),
            "export" => RunExport(pos, json, obsidian, overwrite, limitRaw, stdout),
            _ => throw new CliUsageException($"Unknown wiki subcommand '{pos[0]}'.\n\n{Help}")
        };
    }

    private static int RunList(
        IReadOnlyList<string> pos, bool json, bool obsidian, bool overwrite, string? limitRaw, TextWriter stdout)
    {
        if (obsidian || overwrite || limitRaw is not null)
            throw new CliUsageException("--obsidian, --overwrite, and --limit are not valid with 'certapi wiki list'.");
        if (pos.Count != 1)
            throw new CliUsageException("Usage: certapi wiki list [--json]");

        var chapters = EmbeddedWiki.ListChapters();
        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("version", CliApp.ProductVersion);
                w.WriteNumber("count", chapters.Count);
                w.WriteStartArray("chapters");
                foreach (var ch in chapters)
                {
                    w.WriteStartObject();
                    w.WriteString("slug", ch.Slug);
                    w.WriteString("fileName", ch.FileName);
                    w.WriteString("title", ch.Title);
                    w.WriteNumber("byteLength", ch.ByteLength);
                    w.WriteString("summary", ch.Summary);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }));
            return ExitCodes.Ok;
        }

        stdout.WriteLine($"[i] {chapters.Count} embedded handbook chapters (certapi {CliApp.ProductVersion})");
        foreach (var ch in chapters)
            stdout.WriteLine($"  {ch.Slug,-44} {ch.Title}");
        return ExitCodes.Ok;
    }

    private static int RunRead(
        IReadOnlyList<string> pos, bool json, bool obsidian, bool overwrite, string? limitRaw, TextWriter stdout)
    {
        if (obsidian || overwrite || limitRaw is not null)
            throw new CliUsageException("--obsidian, --overwrite, and --limit are not valid with 'certapi wiki read'.");
        if (pos.Count != 2)
            throw new CliUsageException("Usage: certapi wiki read <slug> [--json]");

        string slug = pos[1];
        if (!EmbeddedWiki.TryGetChapter(slug, out var info, out var markdown))
            throw new CliDataException($"Unknown handbook chapter '{slug}'. Run 'certapi wiki list' to see available chapters.");

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("version", CliApp.ProductVersion);
                w.WriteString("slug", info.Slug);
                w.WriteString("fileName", info.FileName);
                w.WriteString("title", info.Title);
                w.WriteNumber("byteLength", info.ByteLength);
                w.WriteString("summary", info.Summary);
                w.WriteString("markdown", markdown);
                w.WriteEndObject();
            }));
            return ExitCodes.Ok;
        }

        stdout.Write(markdown);
        if (!markdown.EndsWith('\n')) stdout.WriteLine();
        return ExitCodes.Ok;
    }

    private static int RunSearch(
        IReadOnlyList<string> pos, bool json, bool obsidian, bool overwrite, string? limitRaw, TextWriter stdout)
    {
        if (obsidian || overwrite)
            throw new CliUsageException("--obsidian and --overwrite are only valid with 'certapi wiki export'.");
        if (pos.Count < 2)
            throw new CliUsageException("Usage: certapi wiki search <query> [--limit <n>] [--json]");

        int limit = 10;
        if (limitRaw is not null)
        {
            if (!int.TryParse(limitRaw, out limit) || limit < 1 || limit > 25)
                throw new CliUsageException($"--limit must be an integer between 1 and 25, got '{limitRaw}'.");
        }

        string query = string.Join(" ", pos.Skip(1)).Trim();
        if (string.IsNullOrWhiteSpace(query))
            throw new CliUsageException("Search query cannot be empty.");

        var hits = EmbeddedWiki.Search(query, limit);
        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("version", CliApp.ProductVersion);
                w.WriteString("query", query);
                w.WriteNumber("count", hits.Count);
                w.WriteStartArray("hits");
                foreach (var hit in hits)
                {
                    w.WriteStartObject();
                    w.WriteString("slug", hit.Slug);
                    w.WriteString("uri", hit.Uri);
                    w.WriteString("title", hit.Title);
                    w.WriteString("section", hit.Section);
                    w.WriteString("snippet", hit.Snippet);
                    w.WriteNumber("score", hit.Score);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }));
            return ExitCodes.Ok;
        }

        if (hits.Count == 0)
        {
            stdout.WriteLine($"[i] No handbook chapters matched '{query}'.");
            return ExitCodes.Ok;
        }

        stdout.WriteLine($"[ok] {hits.Count} handbook match(es) for '{query}':");
        foreach (var hit in hits)
        {
            stdout.WriteLine($"  {hit.Slug} — {hit.Title} ({hit.Section}) [score {hit.Score}]");
            if (!string.IsNullOrWhiteSpace(hit.Snippet))
                stdout.WriteLine($"    {hit.Snippet}");
        }
        return ExitCodes.Ok;
    }

    private static int RunExport(
        IReadOnlyList<string> pos, bool json, bool obsidian, bool overwrite, string? limitRaw, TextWriter stdout)
    {
        if (limitRaw is not null)
            throw new CliUsageException("--limit is only valid with 'certapi wiki search'.");
        if (pos.Count != 2 || string.IsNullOrWhiteSpace(pos[1]))
            throw new CliUsageException("Usage: certapi wiki export <dir> [--obsidian] [--overwrite] [--json]");

        string targetDir;
        try
        {
            targetDir = Path.GetFullPath(pos[1].Trim());
        }
        catch (Exception ex)
        {
            throw new CliUsageException($"Invalid export directory '{pos[1]}': {ex.Message}");
        }

        var chapters = EmbeddedWiki.ListChapters();
        var knownSlugs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var ch in chapters)
            knownSlugs[ch.FileName] = ch.Slug;

        var planned = new List<(string FileName, string Content)>(chapters.Count + 1);
        foreach (var ch in chapters)
        {
            if (!EmbeddedWiki.TryGetChapter(ch.Slug, out _, out var md))
                continue;
            string body = obsidian
                ? FormatForObsidian(ch, md, CliApp.ProductVersion, knownSlugs)
                : NormalizeLf(md);
            planned.Add((ch.FileName, body));
        }

        if (obsidian)
        {
            planned.Add(("00-MOC-Certapi-Handbook.md", BuildObsidianMoc(chapters, CliApp.ProductVersion)));
        }

        string dirPrefix = targetDir.EndsWith(Path.DirectorySeparatorChar)
            ? targetDir
            : targetDir + Path.DirectorySeparatorChar;

        AssertNoReparsePointAncestors(targetDir);

        var existing = new List<string>();
        foreach (var (fileName, _) in planned)
        {
            string fullPath = Path.GetFullPath(Path.Combine(targetDir, fileName));
            if (!fullPath.StartsWith(dirPrefix, StringComparison.OrdinalIgnoreCase))
                throw new CliDataException($"Refusing to write outside export directory: '{fileName}'.");
            if (IsReparsePointOrLink(fullPath))
                throw new CliDataException($"Refusing to overwrite symlink or reparse point '{fileName}'.");
            if (File.Exists(fullPath))
            {
                existing.Add(fileName);
            }
        }

        if (existing.Count > 0 && !overwrite)
        {
            throw new CliDataException(
                $"Export directory '{targetDir}' already contains {existing.Count} handbook file(s) " +
                $"(for example {existing[0]}). Re-run with --overwrite to replace them.");
        }

        Directory.CreateDirectory(targetDir);
        var written = new List<string>(planned.Count);
        foreach (var (fileName, content) in planned)
        {
            string fullPath = Path.GetFullPath(Path.Combine(targetDir, fileName));
            File.WriteAllText(fullPath, content, Utf8NoBom);
            written.Add(fileName);
        }

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteBoolean("ok", true);
                w.WriteString("version", CliApp.ProductVersion);
                w.WriteString("directory", targetDir);
                w.WriteBoolean("obsidian", obsidian);
                w.WriteNumber("filesWritten", written.Count);
                CliJson.WriteStringArray(w, "files", written);
                w.WriteEndObject();
            }));
            return ExitCodes.Ok;
        }

        string modeLabel = obsidian ? "Obsidian vault format" : "Markdown";
        stdout.WriteLine($"[ok] Exported {written.Count} handbook files ({modeLabel}) to {targetDir}");
        return ExitCodes.Ok;
    }

    internal static string FormatForObsidian(
        WikiChapterInfo info, string markdown, string version, IReadOnlyDictionary<string, string> knownSlugs)
    {
        var sb = new StringBuilder(markdown.Length + 256);
        sb.Append("---\n");
        sb.Append("title: ").Append(QuoteYaml(info.Title)).Append('\n');
        sb.Append("slug: ").Append(QuoteYaml(info.Slug)).Append('\n');
        sb.Append("certapi_version: ").Append(QuoteYaml(version)).Append('\n');
        sb.Append("tags:\n");
        sb.Append("  - certapi\n");
        sb.Append("  - handbook\n");
        sb.Append("---\n\n");

        string normalized = NormalizeLf(markdown);
        string[] lines = normalized.Split('\n');
        bool inFence = false;
        char fenceChar = '\0';
        int fenceLen = 0;

        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string trimmed = line.TrimStart();
            if (!inFence)
            {
                if (TryParseFenceStart(trimmed, out char fc, out int fl))
                {
                    inFence = true;
                    fenceChar = fc;
                    fenceLen = fl;
                    sb.Append(line);
                }
                else
                {
                    sb.Append(RewriteLineLinks(line, knownSlugs));
                }
            }
            else
            {
                sb.Append(line);
                if (IsFenceEnd(trimmed, fenceChar, fenceLen))
                    inFence = false;
            }
            if (i < lines.Length - 1) sb.Append('\n');
        }

        string result = sb.ToString();
        return result.EndsWith('\n') ? result : result + "\n";
    }

    private static string BuildObsidianMoc(IReadOnlyList<WikiChapterInfo> chapters, string version)
    {
        var sb = new StringBuilder(4096);
        sb.Append("---\n");
        sb.Append("title: \"CertAPI Offline Handbook — Map of Content\"\n");
        sb.Append("slug: \"00-MOC-Certapi-Handbook\"\n");
        sb.Append("certapi_version: ").Append(QuoteYaml(version)).Append('\n');
        sb.Append("tags:\n");
        sb.Append("  - certapi\n");
        sb.Append("  - handbook\n");
        sb.Append("  - moc\n");
        sb.Append("---\n\n");
        sb.Append("# CertAPI Offline Handbook (v").Append(version).Append(")\n\n");
        sb.Append("Exported locally from `certapi wiki export --obsidian`. Every link below resolves offline inside your Obsidian vault.\n\n");
        sb.Append("## Chapters\n\n");
        foreach (var ch in chapters)
        {
            if (ch.Slug.Equals("README", StringComparison.OrdinalIgnoreCase)) continue;
            string safeTitle = ch.Title.Replace("|", "\\|", StringComparison.Ordinal);
            sb.Append("- [[").Append(ch.Slug).Append('|').Append(safeTitle).Append("]]");
            if (!string.IsNullOrWhiteSpace(ch.Summary))
                sb.Append(" — ").Append(ch.Summary);
            sb.Append('\n');
        }
        return sb.ToString();
    }

    private static string RewriteLineLinks(string line, IReadOnlyDictionary<string, string> knownSlugs)
    {
        if (!line.Contains(".md", StringComparison.OrdinalIgnoreCase)) return line;
        bool inTableRow = line.TrimStart().StartsWith('|');

        // Preserve inline code spans (`...`) verbatim while rewriting links outside them.
        var sb = new StringBuilder(line.Length);
        int i = 0;
        while (i < line.Length)
        {
            if (line[i] == '`')
            {
                int tickCount = 0;
                int start = i;
                while (i < line.Length && line[i] == '`') { tickCount++; i++; }
                string delim = new string('`', tickCount);
                int close = line.IndexOf(delim, i, StringComparison.Ordinal);
                if (close >= 0)
                {
                    sb.Append(line, start, (close + tickCount) - start);
                    i = close + tickCount;
                }
                else
                {
                    sb.Append(line, start, line.Length - start);
                    break;
                }
                continue;
            }

            int nextTick = line.IndexOf('`', i);
            string segment = nextTick >= 0 ? line[i..nextTick] : line[i..];
            sb.Append(RewriteMarkdownLinks(segment, knownSlugs, inTableRow));
            if (nextTick < 0) break;
            i = nextTick;
        }
        return sb.ToString();
    }

    private static string RewriteMarkdownLinks(
        string segment, IReadOnlyDictionary<string, string> knownSlugs, bool inTableRow)
    {
        return MarkdownChapterLinkRegex().Replace(segment, match =>
        {
            string label = match.Groups[1].Value;
            string file = match.Groups[2].Value;
            string anchor = match.Groups[3].Value; // includes leading '#' or empty
            if (!knownSlugs.TryGetValue(file, out string? slug))
                return match.Value;

            string target = string.IsNullOrEmpty(anchor) ? slug : slug + anchor;
            string escapedLabel = label.Replace("|", "\\|", StringComparison.Ordinal);
            string sep = inTableRow ? "\\|" : "|";
            return $"[[{target}{sep}{escapedLabel}]]";
        });
    }

    private static void AssertNoReparsePointAncestors(string targetDir)
    {
        string normalizedTemp = Path.GetFullPath(Path.GetTempPath())
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string? cur = Path.GetFullPath(targetDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string? root = Path.GetPathRoot(cur)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        while (!string.IsNullOrEmpty(cur) && !string.Equals(cur, root, cmp))
        {
            // Do not reject OS-level system temp root symlinks (e.g. macOS /var -> /private/var),
            // while still checking every subdirectory inside temp and every vault directory.
            bool isTempPrefix = string.Equals(cur, normalizedTemp, cmp)
                || normalizedTemp.StartsWith(cur + Path.DirectorySeparatorChar, cmp);
            if (!isTempPrefix && IsReparsePointOrLink(cur))
            {
                throw new CliDataException($"Refusing to export into symlink or junction directory '{cur}'.");
            }
            cur = Path.GetDirectoryName(cur);
        }
    }

    private static bool IsReparsePointOrLink(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0) return true;
            var fi = new FileInfo(path);
            return fi.LinkTarget is not null;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception ex)
        {
            throw new CliDataException($"Unable to inspect export target '{path}': {ex.Message}");
        }
    }

    private static bool TryParseFenceStart(string trimmed, out char fenceChar, out int fenceLen)
    {
        fenceChar = '\0';
        fenceLen = 0;
        if (trimmed.Length < 3) return false;
        char c = trimmed[0];
        if (c != '`' && c != '~') return false;
        int count = 0;
        while (count < trimmed.Length && trimmed[count] == c) count++;
        if (count < 3) return false;
        fenceChar = c;
        fenceLen = count;
        return true;
    }

    private static bool IsFenceEnd(string trimmed, char fenceChar, int fenceLen)
    {
        if (trimmed.Length < fenceLen || trimmed[0] != fenceChar) return false;
        int count = 0;
        while (count < trimmed.Length && trimmed[count] == fenceChar) count++;
        return count >= fenceLen && trimmed[count..].Trim().Length == 0;
    }

    private static string NormalizeLf(string text)
    {
        string normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\r", "\n", StringComparison.Ordinal);
        return normalized.EndsWith('\n') ? normalized : normalized + "\n";
    }

    private static string QuoteYaml(string value)
    {
        string escaped = value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal)
            .Replace("\n", " ", StringComparison.Ordinal);
        return "\"" + escaped + "\"";
    }

    [GeneratedRegex(@"(?<!!)\[([^\]]+)\]\(([A-Za-z0-9_.-]+\.md)(#[A-Za-z0-9_-]+)?\)")]
    private static partial Regex MarkdownChapterLinkRegex();
}
