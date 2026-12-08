using System;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using ApiTester.Core;

namespace ApiTester.App;

/// <summary>Virtualized viewport renderer backed by <see cref="Utf8LineIndex"/> that draws only
/// the visible lines via <see cref="DrawingContext"/> with per-line JSON/XML syntax highlighting,
/// keeping multi-megabyte responses smooth at 120 FPS with minimal RAM.</summary>
public sealed class VirtualizedCodeView : FrameworkElement, IScrollInfo
{
    private static readonly Typeface Mono = new(new FontFamily("Consolas"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);
    private const double FontSizePx = 12.5;
    private const double LineHeight = 18.0;
    private const double CharWidth = 7.2;
    private const double GutterWidth = 54.0;
    private const double PadX = 8.0;

    private Utf8LineIndex? _index;
    private BodyKind _kind = BodyKind.Text;
    private int _highlightLine = -1;
    private int _highlightCol = -1;
    private int _highlightLen;
    private double _verticalOffset;
    private double _horizontalOffset;
    private Size _viewport;

    public bool CanHorizontallyScroll { get; set; } = true;
    public bool CanVerticallyScroll { get; set; } = true;
    public ScrollViewer? ScrollOwner { get; set; }

    public double ExtentWidth => (_index?.MaxLineChars ?? 0) * CharWidth + GutterWidth + PadX * 2;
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
        _highlightLine = -1;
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
        int firstLine = Math.Max(0, (int)(_verticalOffset / LineHeight));
        int visibleLines = (int)Math.Ceiling(ActualHeight / LineHeight) + 2;
        int lastLine = Math.Min(_index.LineCount - 1, firstLine + visibleLines);

        for (int line = firstLine; line <= lastLine; line++)
        {
            double y = line * LineHeight - _verticalOffset + 4;
            var lineNo = new FormattedText((line + 1).ToString(CultureInfo.InvariantCulture),
                CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Mono, 11.0, gutterFg, dpi);
            dc.DrawText(lineNo, new Point(Math.Max(4, GutterWidth - lineNo.Width - 8), y + 1));

            string text = _index.GetLine(line, maxChars: 2048);
            if (text.Length == 0) continue;

            if (line == _highlightLine && _highlightCol >= 0 && _highlightLen > 0)
            {
                double hx = GutterWidth + PadX + _highlightCol * CharWidth - _horizontalOffset;
                dc.DrawRectangle(matchBrush, null, new Rect(hx, y, Math.Max(CharWidth, _highlightLen * CharWidth), LineHeight));
            }

            double x = GutterWidth + PadX - _horizontalOffset;
            if (_kind == BodyKind.Json)
                DrawJsonLine(dc, text, x, y, dpi, light);
            else
            {
                var def = light ? LightDefault : DarkDefault;
                var ft = new FormattedText(text, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Mono, FontSizePx, def, dpi);
                dc.DrawText(ft, new Point(x, y));
            }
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

    private static readonly SolidColorBrush DarkKey = Freeze("#5CB8FF");
    private static readonly SolidColorBrush DarkStr = Freeze("#3DDC97");
    private static readonly SolidColorBrush DarkNum = Freeze("#FFC247");
    private static readonly SolidColorBrush DarkLit = Freeze("#B78CFF");
    private static readonly SolidColorBrush DarkPunct = Freeze("#5E636D");
    private static readonly SolidColorBrush DarkDefault = Freeze("#C4C3BE");

    private static readonly SolidColorBrush LightKey = Freeze("#0B5FA5");
    private static readonly SolidColorBrush LightStr = Freeze("#167A4E");
    private static readonly SolidColorBrush LightNum = Freeze("#9A6700");
    private static readonly SolidColorBrush LightLit = Freeze("#6D3BD1");
    private static readonly SolidColorBrush LightPunct = Freeze("#8E929B");
    private static readonly SolidColorBrush LightDefault = Freeze("#3A3C42");

    private static void DrawJsonLine(DrawingContext dc, string s, double x, double y, double dpi, bool light)
    {
        var keyB = light ? LightKey : DarkKey;
        var strB = light ? LightStr : DarkStr;
        var numB = light ? LightNum : DarkNum;
        var litB = light ? LightLit : DarkLit;
        var punctB = light ? LightPunct : DarkPunct;
        var defB = light ? LightDefault : DarkDefault;

        var ft = new FormattedText(s, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Mono, FontSizePx, defB, dpi);
        int i = 0, n = s.Length;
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
            Clipboard.SetText(_index.GetRange(0, Math.Min(_index.LineCount - 1, 50_000)));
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
    public void LineLeft() => SetHorizontalOffset(_horizontalOffset - CharWidth * 4);
    public void LineRight() => SetHorizontalOffset(_horizontalOffset + CharWidth * 4);
    public void PageUp() => SetVerticalOffset(_verticalOffset - Math.Max(LineHeight, ViewportHeight - LineHeight));
    public void PageDown() => SetVerticalOffset(_verticalOffset + Math.Max(LineHeight, ViewportHeight - LineHeight));
    public void PageLeft() => SetHorizontalOffset(_horizontalOffset - Math.Max(CharWidth, ViewportWidth * 0.8));
    public void PageRight() => SetHorizontalOffset(_horizontalOffset + Math.Max(CharWidth, ViewportWidth * 0.8));
    public void MouseWheelUp() => SetVerticalOffset(_verticalOffset - LineHeight * 3);
    public void MouseWheelDown() => SetVerticalOffset(_verticalOffset + LineHeight * 3);
    public void MouseWheelLeft() => SetHorizontalOffset(_horizontalOffset - CharWidth * 6);
    public void MouseWheelRight() => SetHorizontalOffset(_horizontalOffset + CharWidth * 6);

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
