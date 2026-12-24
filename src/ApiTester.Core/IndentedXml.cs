using System.Text;
using System.Xml;

namespace ApiTester.Core;

/// <summary>Writes indented XML text: what XmlWriter writes with Indent on, byte for byte, for the
/// little certapi needs (JUnit reports and pretty-printed responses). XmlWriter and LINQ to XML
/// together were most of 1 MB of the released exe.</summary>
internal sealed class IndentedXml(TextWriter output)
{
    private enum At { DocumentStart, InStartTag, AfterMarkup }

    private readonly Stack<(string Name, bool ParentMixed)> _open = new();
    private At _at = At.DocumentStart;
    private bool _mixed;     // text in this element or one around it: nothing below is indented
    private bool _empty;     // nothing written since the start tag closed

    public IndentedXml Declaration()
    {
        output.Write("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
        _at = At.AfterMarkup;
        return this;
    }

    public IndentedXml Start(string name)
    {
        BeforeMarkup();
        output.Write('<');
        output.Write(name);
        _open.Push((name, _mixed));
        _at = At.InStartTag;
        return this;
    }

    public IndentedXml Attribute(string name, string value)
    {
        output.Write(' ');
        output.Write(name);
        output.Write("=\"");
        int from = 0;
        for (int i = 0; i < value.Length; i++)
        {
            string? escaped = value[i] switch
            {
                '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;",
                '\t' => "&#x9;", '\n' => "&#xA;", '\r' => "&#xD;", _ => null
            };
            if (escaped is null) continue;
            output.Write(value.AsSpan(from, i - from));
            output.Write(escaped);
            from = i + 1;
        }
        output.Write(value.AsSpan(from));
        output.Write('"');
        return this;
    }

    public IndentedXml Attribute(string name, int value) => Attribute(name, value.ToString(System.Globalization.CultureInfo.InvariantCulture));

    public IndentedXml Text(string value)
    {
        if (value.Length == 0) return this;
        CloseStartTag();
        _mixed = true;
        _empty = false;
        Lines(value, escape: true);
        return this;
    }

    public void CData(string value) { CloseStartTag(); _mixed = true; _empty = false; Wrapped("<![CDATA[", value, "]]>"); }

    public void Comment(string value) { BeforeMarkup(); Wrapped("<!--", value, "-->"); _at = At.AfterMarkup; }

    public void Instruction(string target, string value) { BeforeMarkup(); Wrapped("<?" + target + (value.Length > 0 ? " " : ""), value, "?>"); _at = At.AfterMarkup; }

    /// <summary>Ends the open element: <c>&lt;a /&gt;</c> when nothing was written in it, unless
    /// <paramref name="full"/> asks for <c>&lt;a&gt;&lt;/a&gt;</c>.</summary>
    public IndentedXml End(bool full = false)
    {
        var (name, parentMixed) = _open.Pop();
        if (_at == At.InStartTag && !full) output.Write(" />");
        else
        {
            CloseStartTag();
            if (!_mixed && !_empty) Indent();
            output.Write("</");
            output.Write(name);
            output.Write('>');
        }
        _mixed = parentMixed;
        _empty = false;
        _at = At.AfterMarkup;
        return this;
    }

    private void BeforeMarkup()
    {
        CloseStartTag();
        if (!_mixed && _at != At.DocumentStart) Indent();
        _empty = false;
    }

    private void CloseStartTag()
    {
        if (_at != At.InStartTag) return;
        output.Write('>');
        _at = At.AfterMarkup;
        _empty = true;
    }

    private void Indent()
    {
        output.Write(Environment.NewLine);
        for (int i = 0; i < _open.Count; i++) output.Write("  ");
    }

    private void Wrapped(string open, string value, string close)
    {
        output.Write(open);
        Lines(value, escape: false);
        output.Write(close);
    }

    /// <summary>Every kind of line end becomes the platform's.</summary>
    private void Lines(string value, bool escape)
    {
        int from = 0;
        for (int i = 0; i < value.Length; i++)
        {
            string? replaced = value[i] switch
            {
                '\n' => Environment.NewLine,
                '\r' => Environment.NewLine,
                '&' when escape => "&amp;",
                '<' when escape => "&lt;",
                '>' when escape => "&gt;",
                _ => null
            };
            if (replaced is null) continue;
            output.Write(value.AsSpan(from, i - from));
            output.Write(replaced);
            if (value[i] == '\r' && i + 1 < value.Length && value[i + 1] == '\n') i++;
            from = i + 1;
        }
        output.Write(value.AsSpan(from));
    }

    /// <summary>Drops what XML 1.0 cannot carry at all, even escaped: most control characters.</summary>
    public static string Clean(string s)
    {
        var sb = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { sb.Append(c).Append(s[++i]); continue; }
            if (XmlConvert.IsXmlChar(c)) sb.Append(c);
        }
        return sb.ToString();
    }

    /// <summary>Copies everything <paramref name="reader"/> has left, except the XML declaration.
    /// The reader skips insignificant white space. Returns whether there was an element.</summary>
    public bool Copy(XmlReader reader)
    {
        bool hasElement = false;
        while (reader.Read())
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    hasElement = true;
                    bool empty = reader.IsEmptyElement;
                    Start(reader.Name);
                    while (reader.MoveToNextAttribute()) Attribute(reader.Name, reader.Value);
                    reader.MoveToElement();
                    if (empty) End();
                    break;
                case XmlNodeType.EndElement: End(full: true); break;
                case XmlNodeType.Text or XmlNodeType.SignificantWhitespace: Text(reader.Value); break;
                case XmlNodeType.CDATA: CData(reader.Value); break;
                case XmlNodeType.Comment: Comment(reader.Value); break;
                case XmlNodeType.ProcessingInstruction: Instruction(reader.Name, reader.Value); break;
            }
        }
        return hasElement;
    }
}
