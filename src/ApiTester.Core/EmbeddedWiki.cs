using System.Text;

namespace ApiTester.Core;

public sealed record WikiChapterInfo(
    string Slug,
    string FileName,
    string Title,
    int ByteLength,
    string Summary);

public sealed record WikiSearchHit(
    string Slug,
    string Uri,
    string Title,
    string Section,
    string Snippet,
    int Score);

/// <summary>Offline embedded copy of the <c>wiki/*.md</c> handbook compiled into
/// <c>ApiTester.Core</c> as manifest resources. Fully Native AOT compatible with zero runtime
/// reflection over user types and zero disk or network access.</summary>
public static class EmbeddedWiki
{
    private const string ResourcePrefix = "ApiTester.Core.Wiki.";

    private sealed record LoadedChapter(WikiChapterInfo Info, string Markdown, SectionSlice[] Sections);
    private sealed record SectionSlice(string Heading, string Body);

    private static readonly Lazy<IReadOnlyList<LoadedChapter>> ChaptersLazy = new(LoadAll);
    private static readonly Lazy<Dictionary<string, LoadedChapter>> BySlugLazy = new(() =>
    {
        var map = new Dictionary<string, LoadedChapter>(StringComparer.OrdinalIgnoreCase);
        foreach (var ch in ChaptersLazy.Value)
        {
            map[ch.Info.Slug] = ch;
            map[ch.Info.FileName] = ch;
        }
        return map;
    });

    /// <summary>All embedded handbook chapters in natural reading order (<c>README</c>,
    /// <c>00-Table-of-Contents</c>, <c>01-...</c>, ...).</summary>
    public static IReadOnlyList<WikiChapterInfo> ListChapters() =>
        ChaptersLazy.Value.Select(c => c.Info).ToList();

    /// <summary>Looks up a chapter by slug (for example <c>20-MCP-Server</c>, <c>20-MCP-Server.md</c>,
    /// <c>README</c>, or <c>index</c>).</summary>
    public static bool TryGetChapter(string? slug, out WikiChapterInfo info, out string markdown)
    {
        info = null!;
        markdown = "";
        if (string.IsNullOrWhiteSpace(slug)) return false;

        string trimmed = slug.Trim();
        if (trimmed.Length > 128) return false;
        foreach (char c in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
                return false;
        }
        if (trimmed.Contains("..", StringComparison.Ordinal)) return false;

        if (trimmed.Equals("index", StringComparison.OrdinalIgnoreCase))
            trimmed = "00-Table-of-Contents";

        if (BySlugLazy.Value.TryGetValue(trimmed, out var hit))
        {
            info = hit.Info;
            markdown = hit.Markdown;
            return true;
        }

        // Allow matching by leading chapter number (e.g. "20" -> "20-MCP-Server")
        if (trimmed.Length <= 3 && trimmed.All(char.IsAsciiDigit))
        {
            string prefix = trimmed.PadLeft(2, '0') + "-";
            var byNum = ChaptersLazy.Value.FirstOrDefault(c =>
                c.Info.Slug.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
            if (byNum is not null)
            {
                info = byNum.Info;
                markdown = byNum.Markdown;
                return true;
            }
        }

        return false;
    }

    /// <summary>Offline full-text search across every embedded handbook chapter, ranking title,
    /// heading, flag/code, and body matches.</summary>
    public static IReadOnlyList<WikiSearchHit> Search(string query, int limit = 10)
    {
        if (string.IsNullOrWhiteSpace(query)) return Array.Empty<WikiSearchHit>();
        limit = Math.Clamp(limit, 1, 25);

        string trimmed = query.Trim();
        var terms = SplitTerms(trimmed);
        if (terms.Count == 0) return Array.Empty<WikiSearchHit>();

        var hits = new List<WikiSearchHit>();
        foreach (var ch in ChaptersLazy.Value)
        {
            int titleScore = ScoreText(ch.Info.Title, trimmed, terms, weight: 8);
            int slugScore = ScoreText(ch.Info.Slug, trimmed, terms, weight: 6);

            int bestSectionScore = 0;
            string bestHeading = ch.Info.Title;
            string bestSnippet = ch.Info.Summary;
            int totalSectionScore = 0;

            foreach (var sec in ch.Sections)
            {
                int hScore = ScoreText(sec.Heading, trimmed, terms, weight: 5);
                int bScore = ScoreText(sec.Body, trimmed, terms, weight: 1);
                int combined = hScore + bScore;
                if (combined <= 0) continue;

                totalSectionScore += Math.Min(combined, 12);
                if (combined > bestSectionScore)
                {
                    bestSectionScore = combined;
                    bestHeading = sec.Heading.Length > 0 ? sec.Heading : ch.Info.Title;
                    bestSnippet = ExtractSnippet(sec.Body.Length > 0 ? sec.Body : sec.Heading, trimmed, terms);
                }
            }

            int total = titleScore + slugScore + bestSectionScore + Math.Min(totalSectionScore / 3, 20);
            if (total <= 0) continue;

            // Bonus when every query term appears somewhere in the chapter
            if (terms.Count > 1 && terms.All(t => ch.Markdown.Contains(t, StringComparison.OrdinalIgnoreCase)))
                total += 12;

            hits.Add(new WikiSearchHit(
                Slug: ch.Info.Slug,
                Uri: "certapi://wiki/" + ch.Info.Slug,
                Title: ch.Info.Title,
                Section: bestHeading,
                Snippet: bestSnippet,
                Score: total));
        }

        hits.Sort((a, b) =>
        {
            int cmp = b.Score.CompareTo(a.Score);
            return cmp != 0 ? cmp : string.Compare(a.Slug, b.Slug, StringComparison.OrdinalIgnoreCase);
        });
        return hits.Count > limit ? hits.GetRange(0, limit) : hits;
    }

    private static IReadOnlyList<LoadedChapter> LoadAll()
    {
        var asm = typeof(EmbeddedWiki).Assembly;
        var list = new List<LoadedChapter>();

        foreach (string resName in asm.GetManifestResourceNames())
        {
            if (!resName.StartsWith(ResourcePrefix, StringComparison.Ordinal) ||
                !resName.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
                continue;

            string fileName = resName[ResourcePrefix.Length..];
            string slug = fileName[..^3];

            using var stream = asm.GetManifestResourceStream(resName);
            if (stream is null) continue;
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            string markdown = reader.ReadToEnd().Replace("\r\n", "\n");
            int byteLen = Encoding.UTF8.GetByteCount(markdown);

            ParseChapterMeta(slug, markdown, out string title, out string summary, out var sections);
            var info = new WikiChapterInfo(slug, fileName, title, byteLen, summary);
            list.Add(new LoadedChapter(info, markdown, sections));
        }

        list.Sort((a, b) => CompareSlugs(a.Info.Slug, b.Info.Slug));
        return list;
    }

    private static int CompareSlugs(string a, string b)
    {
        int orderA = SlugOrder(a);
        int orderB = SlugOrder(b);
        int cmp = orderA.CompareTo(orderB);
        return cmp != 0 ? cmp : string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static int SlugOrder(string slug)
    {
        if (slug.Equals("README", StringComparison.OrdinalIgnoreCase)) return -2;
        int dash = slug.IndexOf('-');
        if (dash > 0 && int.TryParse(slug[..dash], out int n)) return n;
        return 10_000;
    }

    private static void ParseChapterMeta(
        string slug, string markdown, out string title, out string summary, out SectionSlice[] sections)
    {
        title = slug;
        summary = "";
        var sectionList = new List<SectionSlice>();
        string currentHeading = "";
        var currentBody = new StringBuilder();
        bool inCodeFence = false;

        var summaryLines = new List<string>();
        bool collectingSummary = false;
        bool summaryDone = false;
        bool inList = false;

        foreach (string rawLine in markdown.Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.StartsWith("```", StringComparison.Ordinal))
            {
                inCodeFence = !inCodeFence;
                if (collectingSummary) summaryDone = true;
                inList = false;
                currentBody.AppendLine(rawLine);
                continue;
            }

            if (!inCodeFence && trimmed.StartsWith("# ", StringComparison.Ordinal) && title == slug)
            {
                title = trimmed[2..].Trim();
                currentHeading = title;
                inList = false;
                continue;
            }

            if (!inCodeFence && (trimmed.StartsWith("## ", StringComparison.Ordinal) ||
                                 trimmed.StartsWith("### ", StringComparison.Ordinal)))
            {
                if (collectingSummary) summaryDone = true;
                inList = false;
                if (currentHeading.Length > 0 || currentBody.Length > 0)
                    sectionList.Add(new SectionSlice(currentHeading, currentBody.ToString().Trim()));
                currentHeading = trimmed.TrimStart('#').Trim();
                currentBody.Clear();
                continue;
            }

            if (!inCodeFence && !summaryDone)
            {
                if (trimmed.Length == 0)
                {
                    if (collectingSummary) summaryDone = true;
                    inList = false;
                }
                else if (trimmed.StartsWith("- ", StringComparison.Ordinal) ||
                         trimmed.StartsWith("* ", StringComparison.Ordinal) ||
                         IsNumberedListItem(trimmed))
                {
                    if (collectingSummary) summaryDone = true;
                    inList = true;
                }
                else if (inList && (rawLine.StartsWith("  ", StringComparison.Ordinal) || rawLine.StartsWith('\t')))
                {
                    // Skip indented continuation lines of a preceding list item.
                }
                else if (!trimmed.StartsWith('#') && !trimmed.StartsWith('>') &&
                         !trimmed.StartsWith('|') && !trimmed.StartsWith("---") && !trimmed.StartsWith('!'))
                {
                    inList = false;
                    collectingSummary = true;
                    summaryLines.Add(trimmed);
                }
                else if (collectingSummary)
                {
                    summaryDone = true;
                }
            }

            currentBody.AppendLine(rawLine);
        }

        if (summaryLines.Count > 0)
        {
            summary = TruncateWordBoundary(StripInlineMarkdown(CollapseWhitespace(string.Join(" ", summaryLines))), 180);
        }

        if (currentHeading.Length > 0 || currentBody.Length > 0)
            sectionList.Add(new SectionSlice(currentHeading, currentBody.ToString().Trim()));

        sections = sectionList.ToArray();
    }

    private static List<string> SplitTerms(string query)
    {
        var terms = new List<string>();
        var current = new StringBuilder();
        foreach (char c in query)
        {
            if (char.IsWhiteSpace(c))
            {
                if (current.Length > 0)
                {
                    terms.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(c);
            }
        }
        if (current.Length > 0) terms.Add(current.ToString());
        return terms;
    }

    private static int ScoreText(string text, string fullQuery, List<string> terms, int weight)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        int score = 0;
        if (text.Contains(fullQuery, StringComparison.OrdinalIgnoreCase))
            score += weight * 4;

        foreach (string term in terms)
        {
            if (term.Length == 0) continue;
            int idx = 0;
            int count = 0;
            while (count < 5 && (idx = text.IndexOf(term, idx, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                count++;
                idx += term.Length;
            }
            score += count * weight;
        }
        return score;
    }

    private static string ExtractSnippet(string text, string fullQuery, List<string> terms)
    {
        string flat = CollapseWhitespace(text);
        if (flat.Length <= 220) return flat;

        int pos = flat.IndexOf(fullQuery, StringComparison.OrdinalIgnoreCase);
        if (pos < 0)
        {
            foreach (string term in terms)
            {
                pos = flat.IndexOf(term, StringComparison.OrdinalIgnoreCase);
                if (pos >= 0) break;
            }
        }
        if (pos < 0) pos = 0;

        int start = Math.Max(0, pos - 70);
        int len = Math.Min(220, flat.Length - start);
        string slice = flat.Substring(start, len).Trim();
        if (start > 0) slice = "..." + slice;
        if (start + len < flat.Length) slice += "...";
        return slice;
    }

    private static bool IsNumberedListItem(string trimmed)
    {
        int i = 0;
        while (i < trimmed.Length && char.IsDigit(trimmed[i])) i++;
        return i > 0 && i + 1 < trimmed.Length && trimmed[i] == '.' && char.IsWhiteSpace(trimmed[i + 1]);
    }

    private static string StripInlineMarkdown(string input)
    {
        string s = System.Text.RegularExpressions.Regex.Replace(input, @"`([^`]*)`", "$1");
        s = System.Text.RegularExpressions.Regex.Replace(s, @"\[([^\]]+)\]\([^)]+\)", "$1");
        s = s.Replace("**", "", StringComparison.Ordinal).Replace("__", "", StringComparison.Ordinal)
             .Replace("*", "", StringComparison.Ordinal).Replace("~~", "", StringComparison.Ordinal);
        return CollapseWhitespace(s);
    }

    private static string TruncateWordBoundary(string input, int maxLen)
    {
        if (input.Length <= maxLen) return input;
        int cut = input.LastIndexOf(' ', Math.Min(maxLen - 3, input.Length - 1));
        if (cut < maxLen / 2) cut = maxLen - 3;
        return input[..cut].TrimEnd(',', ';', ':', '-') + "...";
    }

    private static string CollapseWhitespace(string input)
    {
        var sb = new StringBuilder(input.Length);
        bool prevSpace = false;
        foreach (char c in input)
        {
            if (char.IsWhiteSpace(c))
            {
                if (!prevSpace) sb.Append(' ');
                prevSpace = true;
            }
            else
            {
                sb.Append(c);
                prevSpace = false;
            }
        }
        return sb.ToString().Trim();
    }
}
