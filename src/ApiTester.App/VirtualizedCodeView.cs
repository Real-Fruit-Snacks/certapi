using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using ApiTester.Core;

namespace ApiTester.App;

/// <summary>Virtualized viewport renderer backed by <see cref="Utf8LineIndex"/> that draws only
/// the visible lines via <see cref="DrawingContext"/> with per-line JSON syntax highlighting,
/// keeping multi-megabyte responses smooth with minimal RAM.</summary>
public sealed class VirtualizedCodeView : FrameworkElement, IScrollInfo
{
    private static readonly Typeface Mono = new(new FontFamily("pack://application:,,,/ApiTester.App;component/Fonts/#Azeret Mono, Cascadia Mono, Consolas"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);
    private const double FontSizePx = 12.5;
    private const double LineHeight = 18.0;
    private const double GutterWidth = 54.0;
    private const double PadX = 8.0;

    private Utf8LineIndex? _index;
    private readonly System.Collections.Generic.Dictionary<int, string> _longLineCache = new();
    private BodyKind _kind = BodyKind.Text;
    private int _highlightLine = -1;
    private int _highlightCol = -1;
    private int _highlightLen;
    private double _verticalOffset;
    private double _horizontalOffset;
    private double _charWidth = 6.875;
    private Size _viewport;

    public bool CanHorizontallyScroll { get; set; } = true;
    public bool CanVerticallyScroll { get; set; } = true;
    public ScrollViewer? ScrollOwner { get; set; }

    public double ExtentWidth => (_index?.MaxLineChars ?? 0) * _charWidth + GutterWidth + PadX * 2;
    public double ExtentHeight => Math.Max(1, _index?.LineCount ?? 0) * LineHeight + 12;
    public double ViewportWidth => _viewport.Width;
    public double ViewportHeight => _viewport.Height;
    public double HorizontalOffset => _horizontalOffset;
    public double VerticalOffset => _verticalOffset;

    public Utf8LineIndex? LineIndex => _index;

    public VirtualizedCodeView()
    {
        Focusable = true;
        ClipToBounds = true;
    }

    public void SetContent(Utf8LineIndex index, BodyKind kind)
    {
        _index = index;
        _longLineCache.Clear();
        _kind = kind;
        _highlightLine = -1;
        _highlightCol = -1;
        _highlightLen = 0;
        _verticalOffset = 0;
        _horizontalOffset = 0;
        ScrollOwner?.InvalidateScrollInfo();
        InvalidateVisual();
    }

    public void Clear()
    {
        _index = null;
        _longLineCache.Clear();
        _highlightLine = -1;
        _highlightCol = -1;
        _highlightLen = 0;
        _verticalOffset = 0;
        _horizontalOffset = 0;
        ScrollOwner?.InvalidateScrollInfo();
        InvalidateVisual();
    }

    public void RefreshTheme() => InvalidateVisual();

    public void HighlightMatch(int line, int col, int length)
    {
        _highlightLine = line;
        _highlightCol = col;
        _highlightLen = length;
        double targetY = Math.Max(0, line * LineHeight - _viewport.Height * 0.35);
        SetVerticalOffset(targetY);

        double codeViewportW = Math.Max(0, _viewport.Width - GutterWidth - PadX * 2);
        double matchStartX = col * _charWidth;
        double matchEndX = (col + Math.Max(1, length)) * _charWidth;
        if (codeViewportW > 0 && (matchStartX < _horizontalOffset || matchEndX > _horizontalOffset + codeViewportW))
        {
            double targetX = Math.Max(0, matchStartX - codeViewportW * 0.25);
            SetHorizontalOffset(targetX);
        }
        InvalidateVisual();
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 400 : availableSize.Width,
            double.IsInfinity(availableSize.Height) ? 300 : availableSize.Height);

    protected override Size ArrangeOverride(Size finalSize)
    {
        if (_viewport != finalSize)
        {
            _viewport = finalSize;
            ClampOffsets();
            ScrollOwner?.InvalidateScrollInfo();
        }
        return finalSize;
    }

    private double MeasureCharWidth(double dpi)
    {
        var ft = new FormattedText("MMMMMMMMMM", CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            Mono, FontSizePx, Brushes.Black, dpi);
        double measured = ft.WidthIncludingTrailingWhitespace / 10.0;
        if (measured > 1.0 && Math.Abs(measured - _charWidth) > 0.01)
            _charWidth = measured;
        return _charWidth;
    }

    private string GetFullLineCached(int line)
    {
        if (_longLineCache.TryGetValue(line, out var cached))
            return cached;
        string decoded = _index!.GetFullLine(line);
        if (decoded.Length >= 4096)
        {
            if (_longLineCache.Count >= 4) _longLineCache.Clear();
            _longLineCache[line] = decoded;
        }
        return decoded;
    }

    protected override void OnRender(DrawingContext dc)
    {
        bool light = string.Equals((Application.Current as App)?.CurrentTheme, "Light", StringComparison.OrdinalIgnoreCase);
        var bg = TryBrush("Bg.Panel", light ? Brushes.White : Brushes.Black);
        var gutterBg = TryBrush("Bg.Window", light ? Brushes.WhiteSmoke : Brushes.Black);
        var gutterFg = TryBrush("Text.Muted", Brushes.Gray);
        var matchBrush = light
            ? new SolidColorBrush(Color.FromArgb(90, 255, 180, 0))
            : new SolidColorBrush(Color.FromArgb(100, 255, 160, 0));
        matchBrush.Freeze();

        dc.DrawRectangle(bg, null, new Rect(0, 0, ActualWidth, ActualHeight));
        dc.DrawRectangle(gutterBg, null, new Rect(0, 0, GutterWidth, ActualHeight));

        if (_index is null || _index.LineCount == 0) return;

        double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        double cw = MeasureCharWidth(dpi);
        int firstLine = Math.Max(0, (int)(_verticalOffset / LineHeight));
        int visibleLines = (int)Math.Ceiling(ActualHeight / LineHeight) + 2;
        int lastLine = Math.Min(_index.LineCount - 1, firstLine + visibleLines);

        // First draw line numbers in the unclipped gutter.
        for (int line = firstLine; line <= lastLine; line++)
        {
            double y = line * LineHeight - _verticalOffset + 4;
            var lineNo = new FormattedText((line + 1).ToString(CultureInfo.InvariantCulture),
                CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Mono, 11.0, gutterFg, dpi);
            dc.DrawText(lineNo, new Point(Math.Max(4, GutterWidth - lineNo.Width - 8), y + 1));
        }

        // Clip code text and match highlights strictly to the code pane so horizontal scrolling
        // never paints over the line-number gutter.
        double codeWidth = Math.Max(0, ActualWidth - GutterWidth);
        if (codeWidth <= 0) return;
        dc.PushClip(new RectangleGeometry(new Rect(GutterWidth, 0, codeWidth, ActualHeight)));
        try
        {
            int visibleCols = Math.Max(64, (int)Math.Ceiling(codeWidth / cw) + 16);
            int firstCol = Math.Max(0, (int)Math.Floor((_horizontalOffset - PadX) / cw) - 8);

            for (int line = firstLine; line <= lastLine; line++)
            {
                double y = line * LineHeight - _verticalOffset + 4;
                string fullLine = GetFullLineCached(line);
                if (fullLine.Length == 0) continue;

                if (line == _highlightLine && _highlightCol >= 0 && _highlightLen > 0)
                {
                    double hx = GutterWidth + PadX + _highlightCol * cw - _horizontalOffset;
                    dc.DrawRectangle(matchBrush, null, new Rect(hx, y, Math.Max(cw, _highlightLen * cw), LineHeight));
                }

                // Slice to the visible horizontal window so very long single-line JSON payloads stay
                // fast while remaining fully readable when scrolled horizontally.
                int sliceStart = Math.Min(firstCol, fullLine.Length);
                if (sliceStart > 0 && sliceStart < fullLine.Length && char.IsLowSurrogate(fullLine[sliceStart]))
                    sliceStart--;
                int sliceLen = Math.Min(visibleCols + 16, fullLine.Length - sliceStart);
                if (sliceLen <= 0) continue;
                if (sliceStart + sliceLen < fullLine.Length && char.IsHighSurrogate(fullLine[sliceStart + sliceLen - 1]))
                    sliceLen++;
                string text = sliceStart == 0 && sliceLen == fullLine.Length
                    ? fullLine
                    : fullLine.Substring(sliceStart, sliceLen);

                double x = GutterWidth + PadX + sliceStart * cw - _horizontalOffset;
                if (_kind == BodyKind.Json && sliceStart <= 65_536)
                {
                    var (startInString, firstCharEscaped) = sliceStart > 0
                        ? GetJsonStringStateAt(fullLine, sliceStart)
                        : (false, false);
                    DrawJsonLine(dc, text, x, y, dpi, light, startInString, firstCharEscaped);
                }
                else
                {
                    var def = light ? LightDefault : DarkDefault;
                    var ft = new FormattedText(text, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Mono, FontSizePx, def, dpi);
                    dc.DrawText(ft, new Point(x, y));
                }
            }
        }
        finally
        {
            dc.Pop();
        }
    }

    private static Brush TryBrush(string key, Brush fallback) =>
        Application.Current?.TryFindResource(key) as Brush ?? fallback;

    private static SolidColorBrush Freeze(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }

    private static readonly SolidColorBrush DarkKey = Freeze("#74B8E8");
    private static readonly SolidColorBrush DarkStr = Freeze("#3DDC97");
    private static readonly SolidColorBrush DarkNum = Freeze("#FFC247");
    private static readonly SolidColorBrush DarkLit = Freeze("#FF9254");
    private static readonly SolidColorBrush DarkPunct = Freeze("#979DAC");
    private static readonly SolidColorBrush DarkDefault = Freeze("#D6D8E0");

    private static readonly SolidColorBrush LightKey = Freeze("#164669");
    private static readonly SolidColorBrush LightStr = Freeze("#127247");
    private static readonly SolidColorBrush LightNum = Freeze("#885800");
    private static readonly SolidColorBrush LightLit = Freeze("#AD3D0A");
    private static readonly SolidColorBrush LightPunct = Freeze("#596371");
    private static readonly SolidColorBrush LightDefault = Freeze("#252A34");

    private static (bool InString, bool FirstCharEscaped) GetJsonStringStateAt(string s, int offset)
    {
        bool inStr = false;
        int i = 0;
        while (i < offset)
        {
            char c = s[i];
            if (inStr)
            {
                if (c == '\\')
                {
                    if (i + 1 == offset) return (true, true);
                    i += 2;
                    continue;
                }
                if (c == '"') inStr = false;
            }
            else if (c == '"')
            {
                inStr = true;
            }
            i++;
        }
        return (inStr, false);
    }

    private static void DrawJsonLine(DrawingContext dc, string s, double x, double y, double dpi, bool light,
        bool startInString = false, bool firstCharEscaped = false)
    {
        var keyB = light ? LightKey : DarkKey;
        var strB = light ? LightStr : DarkStr;
        var numB = light ? LightNum : DarkNum;
        var litB = light ? LightLit : DarkLit;
        var punctB = light ? LightPunct : DarkPunct;
        var defB = light ? LightDefault : DarkDefault;

        var ft = new FormattedText(s, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Mono, FontSizePx, defB, dpi);
        int i = 0, n = s.Length;
        if (startInString && n > 0)
        {
            if (firstCharEscaped) i = 1;
            while (i < n)
            {
                if (s[i] == '\\') { i = Math.Min(n, i + 2); continue; }
                if (s[i] == '"') { i++; break; }
                i++;
            }
            int j = i;
            while (j < n && char.IsWhiteSpace(s[j])) j++;
            bool isKey = j < n && s[j] == ':';
            ft.SetForegroundBrush(isKey ? keyB : strB, 0, i);
        }
        while (i < n)
        {
            char c = s[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c == '"')
            {
                int start = i++;
                while (i < n)
                {
                    if (s[i] == '\\') { i = Math.Min(n, i + 2); continue; }
                    if (s[i] == '"') { i++; break; }
                    i++;
                }
                int j = i;
                while (j < n && char.IsWhiteSpace(s[j])) j++;
                bool isKey = j < n && s[j] == ':';
                ft.SetForegroundBrush(isKey ? keyB : strB, start, i - start);
            }
            else if (c is '{' or '}' or '[' or ']' or ':' or ',')
            {
                int start = i++;
                while (i < n && s[i] is '{' or '}' or '[' or ']' or ':' or ',') i++;
                ft.SetForegroundBrush(punctB, start, i - start);
            }
            else if ((uint)(c - '0') <= 9 || (c == '-' && i + 1 < n && (uint)(s[i + 1] - '0') <= 9))
            {
                int start = i++;
                while (i < n && ((uint)(s[i] - '0') <= 9 || s[i] is '.' or 'e' or 'E' or '+' or '-')) i++;
                ft.SetForegroundBrush(numB, start, i - start);
            }
            else if ((c == 't' && i + 4 <= n && s.AsSpan(i, 4).SequenceEqual("true")) ||
                     (c == 'f' && i + 5 <= n && s.AsSpan(i, 5).SequenceEqual("false")) ||
                     (c == 'n' && i + 4 <= n && s.AsSpan(i, 4).SequenceEqual("null")))
            {
                int len = c == 'f' ? 5 : 4;
                ft.SetForegroundBrush(litB, i, len);
                i += len;
            }
            else i++;
        }
        dc.DrawText(ft, new Point(x, y));
    }

    protected override void OnMouseDown(MouseButtonEventArgs e)
    {
        base.OnMouseDown(e);
        Focus();
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Key == Key.C && (Keyboard.Modifiers & ModifierKeys.Control) != 0 && _index is not null)
        {
            try
            {
                // Copy the highlighted line when a search match is active, otherwise copy the buffer (up to 50k lines).
                string payload = _highlightLine >= 0 && _highlightLine < _index.LineCount
                    ? _index.GetFullLine(_highlightLine)
                    : _index.GetRange(0, Math.Min(_index.LineCount - 1, 50_000));
                Clipboard.SetText(payload);
            }
            catch (ExternalException) { /* clipboard temporarily locked by another process */ }
            e.Handled = true;
        }
        else if (e.Key == Key.PageDown) { PageDown(); e.Handled = true; }
        else if (e.Key == Key.PageUp) { PageUp(); e.Handled = true; }
        else if (e.Key == Key.Home && (Keyboard.Modifiers & ModifierKeys.Control) != 0) { SetVerticalOffset(0); e.Handled = true; }
        else if (e.Key == Key.End && (Keyboard.Modifiers & ModifierKeys.Control) != 0) { SetVerticalOffset(ExtentHeight); e.Handled = true; }
    }

    private void ClampOffsets()
    {
        _verticalOffset = Math.Clamp(_verticalOffset, 0, Math.Max(0, ExtentHeight - ViewportHeight));
        _horizontalOffset = Math.Clamp(_horizontalOffset, 0, Math.Max(0, ExtentWidth - ViewportWidth));
    }

    public void LineUp() => SetVerticalOffset(_verticalOffset - LineHeight);
    public void LineDown() => SetVerticalOffset(_verticalOffset + LineHeight);
    public void LineLeft() => SetHorizontalOffset(_horizontalOffset - _charWidth * 4);
    public void LineRight() => SetHorizontalOffset(_horizontalOffset + _charWidth * 4);
    public void PageUp() => SetVerticalOffset(_verticalOffset - Math.Max(LineHeight, ViewportHeight - LineHeight));
    public void PageDown() => SetVerticalOffset(_verticalOffset + Math.Max(LineHeight, ViewportHeight - LineHeight));
    public void PageLeft() => SetHorizontalOffset(_horizontalOffset - Math.Max(_charWidth, ViewportWidth * 0.8));
    public void PageRight() => SetHorizontalOffset(_horizontalOffset + Math.Max(_charWidth, ViewportWidth * 0.8));
    public void MouseWheelUp() => SetVerticalOffset(_verticalOffset - LineHeight * 3);
    public void MouseWheelDown() => SetVerticalOffset(_verticalOffset + LineHeight * 3);
    public void MouseWheelLeft() => SetHorizontalOffset(_horizontalOffset - _charWidth * 6);
    public void MouseWheelRight() => SetHorizontalOffset(_horizontalOffset + _charWidth * 6);

    public void SetHorizontalOffset(double offset)
    {
        double clamped = Math.Clamp(offset, 0, Math.Max(0, ExtentWidth - ViewportWidth));
        if (Math.Abs(clamped - _horizontalOffset) < 0.01) return;
        _horizontalOffset = clamped;
        ScrollOwner?.InvalidateScrollInfo();
        InvalidateVisual();
    }

    public void SetVerticalOffset(double offset)
    {
        double clamped = Math.Clamp(offset, 0, Math.Max(0, ExtentHeight - ViewportHeight));
        if (Math.Abs(clamped - _verticalOffset) < 0.01) return;
        _verticalOffset = clamped;
        ScrollOwner?.InvalidateScrollInfo();
        InvalidateVisual();
    }

    public Rect MakeVisible(Visual visual, Rect rectangle) => rectangle;
}
