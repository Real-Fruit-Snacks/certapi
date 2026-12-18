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
        var chapterBodies = new List<(WikiChapterInfo Info, string Markdown)>(chapters.Count);
        foreach (var ch in chapters)
        {
            knownSlugs[ch.FileName] = ch.Slug;
            if (EmbeddedWiki.TryGetChapter(ch.Slug, out _, out var md))
                chapterBodies.Add((ch, md));
        }

        var headingMap = obsidian ? BuildHeadingAnchorMap(chapterBodies) : null;

        var planned = new List<(string FileName, string Content)>(chapterBodies.Count + 1);
        foreach (var (ch, md) in chapterBodies)
        {
            string body = obsidian
                ? FormatForObsidian(ch, md, CliApp.ProductVersion, knownSlugs, headingMap)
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
            WriteFileAtomically(targetDir, fileName, content, overwrite);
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
        WikiChapterInfo info,
        string markdown,
        string version,
        IReadOnlyDictionary<string, string> knownSlugs,
        IReadOnlyDictionary<string, Dictionary<string, string>>? headingMap = null)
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

        var proseBuf = new StringBuilder();
        void FlushProse()
        {
            if (proseBuf.Length == 0) return;
            sb.Append(RewriteProseLinks(proseBuf.ToString(), knownSlugs, headingMap));
            proseBuf.Clear();
        }

        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string trimmed = line.TrimStart();
            if (!inFence)
            {
                if (TryParseFenceStart(trimmed, out char fc, out int fl))
                {
                    FlushProse();
                    inFence = true;
                    fenceChar = fc;
                    fenceLen = fl;
                    sb.Append(line);
                    if (i < lines.Length - 1) sb.Append('\n');
                }
                else
                {
                    proseBuf.Append(line);
                    if (i < lines.Length - 1) proseBuf.Append('\n');
                }
            }
            else
            {
                sb.Append(line);
                if (i < lines.Length - 1) sb.Append('\n');
                if (IsFenceEnd(trimmed, fenceChar, fenceLen))
                    inFence = false;
            }
        }
        FlushProse();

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

    internal static Dictionary<string, Dictionary<string, string>> BuildHeadingAnchorMap(
        IEnumerable<(WikiChapterInfo Info, string Markdown)> chapters)
    {
        var map = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (info, md) in chapters)
        {
            var chapterAnchors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var seenCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            string[] lines = NormalizeLf(md).Split('\n');
            bool inFence = false;
            char fenceChar = '\0';
            int fenceLen = 0;

            foreach (string line in lines)
            {
                string trimmed = line.TrimStart();
                if (!inFence)
                {
                    if (TryParseFenceStart(trimmed, out char fc, out int fl))
                    {
                        inFence = true;
                        fenceChar = fc;
                        fenceLen = fl;
                        continue;
                    }
                    if (trimmed.StartsWith('#'))
                    {
                        int hashes = 0;
                        while (hashes < trimmed.Length && trimmed[hashes] == '#') hashes++;
                        if (hashes is >= 1 and <= 6 && hashes < trimmed.Length && trimmed[hashes] == ' ')
                        {
                            string rawHeading = trimmed[(hashes + 1)..].Trim().TrimEnd('#').Trim();
                            string obsidianHeading = CleanHeadingForObsidian(rawHeading);
                            string gfmSlug = SlugifyHeading(rawHeading);
                            if (!string.IsNullOrEmpty(gfmSlug) && !string.IsNullOrEmpty(obsidianHeading))
                            {
                                string uniqueSlug = gfmSlug;
                                if (seenCounts.TryGetValue(gfmSlug, out int count))
                                {
                                    seenCounts[gfmSlug] = count + 1;
                                    uniqueSlug = $"{gfmSlug}-{count}";
                                }
                                else
                                {
                                    seenCounts[gfmSlug] = 1;
                                }
                                chapterAnchors.TryAdd(uniqueSlug, obsidianHeading);
                                string collapsed = CollapseHyphensRegex().Replace(uniqueSlug, "-");
                                chapterAnchors.TryAdd(collapsed, obsidianHeading);
                            }
                        }
                    }
                }
                else if (IsFenceEnd(trimmed, fenceChar, fenceLen))
                {
                    inFence = false;
                }
            }

            map[info.Slug] = chapterAnchors;
        }
        return map;
    }

    private static string CleanHeadingForObsidian(string rawHeading)
    {
        // Strip inline markdown formatting that Obsidian removes when matching heading links
        string s = rawHeading
            .Replace("`", "", StringComparison.Ordinal)
            .Replace("**", "", StringComparison.Ordinal)
            .Replace("__", "", StringComparison.Ordinal)
            .Replace("|", " ", StringComparison.Ordinal)
            .Replace("[", "", StringComparison.Ordinal)
            .Replace("]", "", StringComparison.Ordinal)
            .Replace("#", "", StringComparison.Ordinal)
            .Trim();
        return MultiSpaceRegex().Replace(s, " ");
    }

    private static string SlugifyHeading(string rawHeading)
    {
        var sb = new StringBuilder(rawHeading.Length);
        foreach (char c in rawHeading.ToLowerInvariant())
        {
            if (char.IsLetterOrDigit(c) || c == '-' || c == '_')
                sb.Append(c);
            else if (c == ' ')
                sb.Append('-');
        }
        return sb.ToString();
    }

    private static string RewriteProseLinks(
        string text,
        IReadOnlyDictionary<string, string> knownSlugs,
        IReadOnlyDictionary<string, Dictionary<string, string>>? headingMap = null)
    {
        if (!text.Contains(".md", StringComparison.OrdinalIgnoreCase)) return text;

        // Single-pass scanner across non-fenced prose: skips standalone inline code spans (`...`)
        // verbatim while rewriting single-line, multiline, and inline-code-labeled chapter links.
        var sb = new StringBuilder(text.Length);
        int i = 0;
        while (i < text.Length)
        {
            if (text[i] == '`')
            {
                int tickCount = 0;
                int start = i;
                while (i < text.Length && text[i] == '`') { tickCount++; i++; }
                string delim = new string('`', tickCount);
                int paraEnd = text.IndexOf("\n\n", i, StringComparison.Ordinal);
                int searchLimit = paraEnd >= 0 ? paraEnd : text.Length;
                int close = text.IndexOf(delim, i, searchLimit - i, StringComparison.Ordinal);
                if (close >= 0)
                {
                    sb.Append(text, start, (close + tickCount) - start);
                    i = close + tickCount;
                }
                else
                {
                    sb.Append(text, start, tickCount);
                }
                continue;
            }

            if (text[i] == '[' && (i == 0 || text[i - 1] != '!'))
            {
                var match = MarkdownChapterLinkAtRegex().Match(text, i);
                if (match.Success && match.Index == i && knownSlugs.TryGetValue(match.Groups[2].Value, out string? slug))
                {
                    string rawLabel = match.Groups[1].Value;
                    string label = rawLabel.Contains('\n', StringComparison.Ordinal)
                        ? MultiSpaceRegex().Replace(rawLabel.Replace('\n', ' '), " ").Trim()
                        : rawLabel;
                    string anchor = match.Groups[3].Value; // includes leading '#' or empty
                    string target = slug;
                    if (!string.IsNullOrEmpty(anchor))
                    {
                        string anchorSlug = anchor[1..];
                        if (headingMap is not null
                            && headingMap.TryGetValue(slug, out var anchors)
                            && (anchors.TryGetValue(anchorSlug, out var realHeading)
                                || anchors.TryGetValue(CollapseHyphensRegex().Replace(anchorSlug, "-"), out realHeading)))
                        {
                            target = $"{slug}#{realHeading}";
                        }
                        else
                        {
                            target = slug + anchor;
                        }
                    }
                    int lineStart = text.LastIndexOf('\n', Math.Max(0, i - 1));
                    int p = lineStart + 1;
                    while (p < text.Length && (text[p] == ' ' || text[p] == '\t')) p++;
                    bool inTableRow = p < text.Length && text[p] == '|';
                    string escapedLabel = label.Replace("|", "\\|", StringComparison.Ordinal);
                    string sep = inTableRow ? "\\|" : "|";
                    sb.Append($"[[{target}{sep}{escapedLabel}]]");
                    i += match.Length;
                    continue;
                }
            }

            sb.Append(text[i]);
            i++;
        }
        return sb.ToString();
    }

    internal static void WriteFileAtomically(string targetDir, string fileName, string content, bool overwrite)
    {
        string fullPath = Path.GetFullPath(Path.Combine(targetDir, fileName));
        // Write to a sibling temp file and atomically move into place so pre-existing hard links
        // are unlinked rather than overwritten in place, and `--overwrite` is enforced atomically.
        string tmpPath = Path.Combine(targetDir, $".certapi-wiki-{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tmpPath, content, Utf8NoBom);
            if (IsReparsePointOrLink(fullPath))
                throw new CliDataException($"Refusing to overwrite symlink or reparse point '{fileName}'.");
            File.Move(tmpPath, fullPath, overwrite: overwrite);
        }
        catch (IOException) when (!overwrite && File.Exists(fullPath))
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            throw new CliDataException(
                $"Export target '{fileName}' already exists. Re-run with --overwrite to replace it.");
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            throw;
        }
    }

    internal static void AssertNoReparsePointAncestors(string targetDir)
    {
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string? cur = Path.GetFullPath(targetDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string? root = Path.GetPathRoot(cur)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        while (!string.IsNullOrEmpty(cur) && !string.Equals(cur, root, cmp))
        {
            // On macOS/Unix, only exempt immutable OS-root symlinks (/var, /tmp, /private) — never a Windows TEMP junction.
            bool isOsRootSymlink = !OperatingSystem.IsWindows()
                && (string.Equals(cur, "/var", StringComparison.Ordinal)
                    || string.Equals(cur, "/tmp", StringComparison.Ordinal)
                    || string.Equals(cur, "/private", StringComparison.Ordinal));
            if (!isOsRootSymlink && IsReparsePointOrLink(cur))
            {
                throw new CliDataException($"Refusing to export into symlink or junction directory '{cur}'.");
            }
            cur = Path.GetDirectoryName(cur);
        }
    }

    internal static bool IsReparsePointOrLink(string path)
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

    [GeneratedRegex(@"\G\[([^\]]+)\]\(([A-Za-z0-9_.-]+\.md)(#[A-Za-z0-9_-]+)?\)")]
    private static partial Regex MarkdownChapterLinkAtRegex();

    [GeneratedRegex(@"-{2,}")]
    private static partial Regex CollapseHyphensRegex();

    [GeneratedRegex(@"\s{2,}")]
    private static partial Regex MultiSpaceRegex();
}
