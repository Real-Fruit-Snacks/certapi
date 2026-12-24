using System.Text;

namespace ApiTester.Core;

/// <summary>One <c>-F</c> value read the way curl reads it: <c>name=text</c>, <c>name=@file</c> (an
/// upload) or <c>name=&lt;file</c> (the file's contents as the field's value), each with
/// <c>;type=</c> and <c>;filename=</c> behind it. A value or file name that holds a <c>;</c> is written
/// in double quotes, with <c>\"</c> and <c>\\</c> inside them.</summary>
internal sealed class CurlForm
{
    public string Name { get; private init; } = "";

    /// <summary>The field's text, or the path of its file when <see cref="IsFile"/>.</summary>
    public string Value { get; private set; } = "";
    public bool IsFile { get; private init; }
    public string? ContentType { get; private set; }

    /// <summary>The name the part is sent under. Null: the file's own name (or none, for a text field);
    /// "" for the contents of a file, which are sent without one.</summary>
    public string? FileName { get; private set; }

    /// <summary>What was written after a <c>;</c> and is neither a type nor a file name. curl leaves it out
    /// of the value and says so.</summary>
    public string? Skipped { get; private set; }

    /// <param name="literal"><c>--form-string</c>: everything after the <c>=</c> is the value.</param>
    /// <exception cref="FormatException">The text is no form field, or one curl has and certapi does not.</exception>
    public static CurlForm Parse(string raw, bool literal)
    {
        int eq = raw.IndexOf('=');
        if (eq <= 0) throw new FormatException($"-F expects name=value or name=@file, got '{raw}'.");
        string name = raw[..eq], value = raw[(eq + 1)..];
        if (literal) return new CurlForm { Name = name, Value = value };
        if (value.StartsWith('('))
            throw new FormatException($"-F '{raw}': a group of parts, name=( … ), is not supported.");

        char source = value.Length > 0 && value[0] is '@' or '<' ? value[0] : '\0';
        var form = new CurlForm { Name = name, IsFile = source != '\0' };
        int at = form.IsFile ? 1 : 0;
        form.Value = Word(value, ref at, stopAtComma: source == '@');
        if (at < value.Length && value[at] == ',')
            throw new FormatException($"-F '{raw}': several files in one field are not supported. Give each its own -F, or quote a file name that has a comma in it.");
        form.ReadOptions(value, at, raw);
        if (source == '<') form.FileName = "";
        else if (form.IsFile) form.ContentType ??= TypeOf(form.FileName ?? form.Value);
        return form;
    }

    /// <summary>Reads what follows the value: <c>;type=</c>, whose own parameters may follow it
    /// (<c>;type=text/csv;charset=utf-8</c>), and <c>;filename=</c>, in any order.</summary>
    private void ReadOptions(string s, int at, string raw)
    {
        bool inType = false;
        while (at < s.Length)
        {
            for (at++; at < s.Length && s[at] is ' ' or '\t';) at++;   // past the ';'
            if (!inType && Starts(s, at, "type="))
            {
                at += "type=".Length;
                ContentType = Segment(s, ref at);
                if (!System.Net.Http.Headers.MediaTypeHeaderValue.TryParse(ContentType, out _))
                    throw new FormatException($"-F '{raw}': '{ContentType}' is not a content type.");
                inType = true;
            }
            else if (Starts(s, at, "filename="))
            {
                at += "filename=".Length;
                FileName = Word(s, ref at, stopAtComma: false);
                inType = false;
            }
            else if (Starts(s, at, "headers=") || Starts(s, at, "encoder="))
            {
                throw new FormatException($"-F '{raw}': {s[at..(at + "headers".Length)]}= is not supported.");
            }
            else if (Segment(s, ref at) is { Length: > 0 } other)
            {
                if (inType) ContentType += "; " + other;
                else Skipped = Skipped is null ? other : Skipped + "; " + other;
            }
        }
    }

    /// <summary><c>;type=</c> and <c>;filename=</c> behind the path of a <c>name=@file</c>, for a reader
    /// that has taken the path itself.</summary>
    public static CurlForm FileOptions(string options, string raw)
    {
        var form = new CurlForm { IsFile = true };
        form.ReadOptions(options, 0, raw);
        return form;
    }

    private static bool Starts(string s, int at, string word) =>
        string.Compare(s, at, word, 0, word.Length, StringComparison.OrdinalIgnoreCase) == 0;

    private static string Segment(string s, ref int at)
    {
        int end = s.IndexOf(';', at);
        if (end < 0) end = s.Length;
        string segment = s[at..end].Trim();
        at = end;
        return segment;
    }

    /// <summary>A quoted word, or everything up to the next <c>;</c> without the spaces around it.</summary>
    private static string Word(string s, ref int at, bool stopAtComma)
    {
        while (at < s.Length && s[at] is ' ' or '\t') at++;
        if (at < s.Length && s[at] == '"')
        {
            var sb = new StringBuilder();
            for (int i = at + 1; i < s.Length; i++)
            {
                if (s[i] == '\\' && i + 1 < s.Length && s[i + 1] is '\\' or '"') sb.Append(s[++i]);
                else if (s[i] != '"') sb.Append(s[i]);
                else
                {
                    for (at = i + 1; at < s.Length && s[at] != ';' && !(stopAtComma && s[at] == ',');) at++;
                    return sb.ToString();
                }
            }
            // No closing quote: the quote is part of the text.
        }
        int end = at;
        while (end < s.Length && s[end] != ';' && !(stopAtComma && s[end] == ',')) end++;
        string word = s[at..end].TrimEnd();
        at = end;
        return word;
    }

    /// <summary>The type curl gives an uploaded file by its name when the command names none.</summary>
    private static string TypeOf(string fileName) => Path.GetExtension(fileName).ToLowerInvariant() switch
    {
        ".gif" => "image/gif",
        ".jpg" or ".jpeg" => "image/jpeg",
        ".png" => "image/png",
        ".svg" => "image/svg+xml",
        ".txt" => "text/plain",
        ".htm" or ".html" => "text/html",
        ".pdf" => "application/pdf",
        ".xml" => "application/xml",
        _ => "application/octet-stream"
    };
}
