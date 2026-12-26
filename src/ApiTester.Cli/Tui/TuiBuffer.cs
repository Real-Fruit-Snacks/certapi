using System.Globalization;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Tui;

/// <summary>Zero-dependency VT100/ANSI double-buffered terminal cell grid and diff renderer
/// styled with the Cyclorama Dawn palette (Steel &amp; Beacon Orange). Produces minimal ANSI escape
/// sequences per frame and is 100% Native-AOT compatible.</summary>
public sealed class TuiBuffer
{
    public const string Reset = "\x1b[0m";
    public const string BgBase = "\x1b[48;2;18;20;24m";
    public const string BgPanel = "\x1b[48;2;26;29;36m";
    public const string BgAccent = "\x1b[48;2;232;93;26m";
    public const string FgText = "\x1b[38;2;232;234;237m";
    public const string FgMuted = "\x1b[38;2;154;160;166m";
    public const string FgAccent = "\x1b[38;2;242;122;46m";
    public const string FgGreen = "\x1b[38;2;61;220;151m";
    public const string FgRed = "\x1b[38;2;255;107;107m";
    public const string FgAmber = "\x1b[38;2;255;194;71m";
    public const string Bold = "\x1b[1m";

    private readonly struct Cell(char ch, string style) : IEquatable<Cell>
    {
        public readonly char Ch = ch;
        public readonly string Style = style;
        public bool Equals(Cell other) => Ch == other.Ch && string.Equals(Style, other.Style, StringComparison.Ordinal);
        public override bool Equals(object? obj) => obj is Cell c && Equals(c);
        public override int GetHashCode() => HashCode.Combine(Ch, Style);
    }

    public int Width { get; private set; }
    public int Height { get; private set; }

    private Cell[] _front;
    private Cell[] _back;
    private bool _firstFrame = true;

    public TuiBuffer(int width, int height)
    {
        Width = Math.Max(40, width);
        Height = Math.Max(12, height);
        _front = new Cell[Width * Height];
        _back = new Cell[Width * Height];
        Clear();
    }

    public void Resize(int width, int height)
    {
        int w = Math.Max(40, width);
        int h = Math.Max(12, height);
        if (w == Width && h == Height) return;
        Width = w;
        Height = h;
        _front = new Cell[Width * Height];
        _back = new Cell[Width * Height];
        _firstFrame = true;
        Clear();
    }

    public void Clear(string style = BgBase + FgText)
    {
        var blank = new Cell(' ', style);
        Array.Fill(_back, blank);
    }

    public void Write(int x, int y, string text, string style = BgBase + FgText)
    {
        if (y < 0 || y >= Height || string.IsNullOrEmpty(text)) return;
        int col = x;
        for (int i = 0; i < text.Length; i++)
        {
            if (col >= Width) break;
            char c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++; // render non-BMP surrogate pair as a single cell without splitting
                c = '?';
            }
            if (col >= 0)
            {
                char safe = c is '\r' or '\n' or '\t' ? ' ' : (char.IsControl(c) || char.IsSurrogate(c) ? ' ' : c);
                _back[y * Width + col] = new Cell(safe, style);
            }
            col++;
        }
    }

    public void FillLine(int y, string style)
    {
        if (y < 0 || y >= Height) return;
        int row = y * Width;
        var blank = new Cell(' ', style);
        for (int x = 0; x < Width; x++) _back[row + x] = blank;
    }

    public void DrawBox(int x, int y, int w, int h, string title, string borderStyle = BgPanel + FgMuted, string titleStyle = BgPanel + FgAccent + Bold)
    {
        if (w < 4 || h < 3) return;
        for (int row = y; row < y + h && row < Height; row++)
            for (int col = x; col < x + w && col < Width; col++)
                if (row >= 0 && col >= 0)
                    _back[row * Width + col] = new Cell(' ', BgPanel + FgText);

        Write(x, y, "+" + new string('-', w - 2) + "+", borderStyle);
        Write(x, y + h - 1, "+" + new string('-', w - 2) + "+", borderStyle);
        for (int r = y + 1; r < y + h - 1; r++)
        {
            Write(x, r, "|", borderStyle);
            Write(x + w - 1, r, "|", borderStyle);
        }
        if (!string.IsNullOrEmpty(title))
        {
            string label = " " + title + " ";
            if (label.Length > w - 4) label = label[..(w - 4)];
            Write(x + 2, y, label, titleStyle);
        }
    }

    /// <summary>Computes the minimal ANSI diff from the previous frame and swaps buffers.</summary>
    public string FlushDiff(bool forceFull = false)
    {
        var sb = new StringBuilder(Width * Height);
        bool full = forceFull || _firstFrame;
        if (full) sb.Append("\x1b[H");

        for (int y = 0; y < Height; y++)
        {
            int rowStart = y * Width;
            bool rowDirty = full;
            if (!rowDirty)
            {
                for (int x = 0; x < Width; x++)
                {
                    if (!_front[rowStart + x].Equals(_back[rowStart + x])) { rowDirty = true; break; }
                }
            }
            if (!rowDirty) continue;

            sb.Append("\x1b[").Append(y + 1).Append(";1H");
            string currentStyle = "";
            for (int x = 0; x < Width; x++)
            {
                var cell = _back[rowStart + x];
                if (!string.Equals(cell.Style, currentStyle, StringComparison.Ordinal))
                {
                    sb.Append(Reset).Append(cell.Style);
                    currentStyle = cell.Style;
                }
                sb.Append(cell.Ch);
                _front[rowStart + x] = cell;
            }
        }
        sb.Append(Reset);
        _firstFrame = false;
        return sb.ToString();
    }

    /// <summary>Renders plain text lines (without ANSI codes) for headless assertions and non-TTY snapshots.</summary>
    public string RenderPlainText()
    {
        var sb = new StringBuilder((Width + 2) * Height);
        for (int y = 0; y < Height; y++)
        {
            int row = y * Width;
            for (int x = 0; x < Width; x++) sb.Append(_back[row + x].Ch);
            sb.AppendLine();
        }
        return sb.ToString();
    }
}

/// <summary>Headless-testable state machine for <c>certapi tui</c>: manages split request composer,
/// Pretty/Raw/Headers/Diagnostics response tabs, fuzzy Ctrl+K cert/collection picker, and scrolling.</summary>
public sealed class TuiWorkbench
{
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = "https://localhost:5001/health";
    public List<KeyValuePair<string, string>> RequestHeaders { get; set; } = new();
    public string? RequestBody { get; set; }
    public string? RequestContentType { get; set; }
    public string? SelectedCertLabel { get; set; }
    public string? SelectedCertThumbprint { get; set; }
    /// <summary>The saved request that was picked: it is sent as `certapi run` sends it, with its
    /// variables, sign-in, certificate and transport. Null for the address the workbench began with.</summary>
    public RequestModel? Saved { get; private set; }
    // The certificate chosen for the session, while the one of a saved request stands in for it.
    private (string? Label, string? Thumbprint) _sessionCert;
    private bool _certOfRequest;
    public int ActiveTab { get; set; } // 0=Pretty, 1=Raw, 2=Headers, 3=Diagnostics
    public int ScrollOffset { get; set; }
    public bool PickerOpen { get; set; }
    public string PickerQuery { get; set; } = "";
    public int PickerIndex { get; set; }
    public int PickerScrollOffset { get; set; }
    public string StatusMessage { get; set; } = "Ready  (Enter: send · Ctrl+K: picker · 1-4: tabs · j/k: scroll · q: quit)";
    public ApiResponse? LastResponse { get; set; }
    public List<(string Kind, string Label, string Value)> PickerItems { get; } = new();
    public Dictionary<string, RequestModel> SavedRequests { get; } = new(StringComparer.Ordinal);

    private string[] _cachedLines = Array.Empty<string>();

    public IReadOnlyList<(string Kind, string Label, string Value)> FilteredPickerItems()
    {
        if (string.IsNullOrWhiteSpace(PickerQuery)) return PickerItems;
        return PickerItems.Where(i =>
            i.Label.Contains(PickerQuery, StringComparison.OrdinalIgnoreCase) ||
            i.Value.Contains(PickerQuery, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    public void SetResponse(ApiResponse resp)
    {
        LastResponse = resp;
        ScrollOffset = 0;
        StatusMessage = resp.Error is { } err
            ? $"ERR {err.Kind}: {err.Message}"
            : $"HTTP {resp.StatusCode} {resp.ReasonPhrase} · {resp.Elapsed.TotalMilliseconds:F1} ms · {resp.BodyLength} bytes";
        RebuildViewLines();
    }

    public void SwitchTab(int tab)
    {
        ActiveTab = Math.Clamp(tab, 0, 3);
        ScrollOffset = 0;
        RebuildViewLines();
    }

    public void Scroll(int delta)
    {
        ScrollOffset = Math.Clamp(ScrollOffset + delta, 0, Math.Max(0, _cachedLines.Length - 1));
    }

    /// <summary>Processes one keyboard command; returns true if a live Send was requested,
    /// false otherwise. Sets <paramref name="shouldQuit"/> on quit.</summary>
    public bool HandleKey(ConsoleKeyInfo key, out bool shouldQuit)
    {
        shouldQuit = false;
        if (PickerOpen)
        {
            if (key.Key == ConsoleKey.Escape)
            {
                PickerOpen = false;
                PickerQuery = "";
                PickerIndex = 0;
                return false;
            }
            if (key.Key == ConsoleKey.Enter)
            {
                var items = FilteredPickerItems();
                if (items.Count > 0)
                {
                    var chosen = items[Math.Clamp(PickerIndex, 0, items.Count - 1)];
                    if (chosen.Kind == "cert")
                    {
                        SelectedCertLabel = chosen.Label;
                        SelectedCertThumbprint = chosen.Value;
                        _certOfRequest = false;
                        StatusMessage = $"Selected cert: {chosen.Label}";
                    }
                    else if (chosen.Kind == "req")
                    {
                        if (SavedRequests.TryGetValue(chosen.Label, out var saved))
                        {
                            Method = string.IsNullOrWhiteSpace(saved.Method) ? "GET" : FolderWorkspace.InCapitals(saved.Method);
                            Url = saved.EffectiveUrl();
                            RequestHeaders = saved.Headers.Where(h => h.Enabled).Select(h => new KeyValuePair<string, string>(h.Name, h.Value)).ToList();
                            RequestBody = string.IsNullOrEmpty(saved.Body) ? null : saved.Body;
                            RequestContentType = saved.ContentType;
                            Saved = saved;
                            UseCertificateOf(saved);
                        }
                        else
                        {
                            Url = chosen.Value;
                        }
                        StatusMessage = $"Loaded request: {chosen.Label}";
                    }
                }
                PickerOpen = false;
                PickerQuery = "";
                PickerScrollOffset = 0;
                return false;
            }
            var filtered = FilteredPickerItems();
            if (key.Key == ConsoleKey.DownArrow) { PickerIndex = filtered.Count == 0 ? 0 : Math.Min(filtered.Count - 1, PickerIndex + 1); return false; }
            if (key.Key == ConsoleKey.UpArrow) { PickerIndex = Math.Max(0, PickerIndex - 1); return false; }
            if (key.Key == ConsoleKey.Backspace && PickerQuery.Length > 0)
            {
                PickerQuery = PickerQuery[..^1];
                PickerIndex = 0;
                PickerScrollOffset = 0;
                return false;
            }
            if (!char.IsControl(key.KeyChar))
            {
                PickerQuery += key.KeyChar;
                PickerIndex = 0;
                PickerScrollOffset = 0;
            }
            return false;
        }

        if ((key.Modifiers & ConsoleModifiers.Control) != 0 && key.Key == ConsoleKey.K)
        {
            PickerOpen = true;
            PickerQuery = "";
            PickerIndex = 0;
            PickerScrollOffset = 0;
            return false;
        }
        if ((key.Modifiers & ConsoleModifiers.Control) != 0 && key.Key == ConsoleKey.C)
        {
            shouldQuit = true;
            return false;
        }
        if (key.KeyChar is 'q' or 'Q')
        {
            shouldQuit = true;
            return false;
        }
        if (key.Key == ConsoleKey.Enter || ((key.Modifiers & ConsoleModifiers.Control) != 0 && key.Key == ConsoleKey.R))
            return true;

        switch (key.KeyChar)
        {
            case '1': SwitchTab(0); break;
            case '2': SwitchTab(1); break;
            case '3': SwitchTab(2); break;
            case '4': SwitchTab(3); break;
            case 'j': Scroll(1); break;
            case 'k': Scroll(-1); break;
        }
        if (key.Key == ConsoleKey.DownArrow) Scroll(1);
        else if (key.Key == ConsoleKey.UpArrow) Scroll(-1);
        else if (key.Key == ConsoleKey.PageDown) Scroll(10);
        else if (key.Key == ConsoleKey.PageUp) Scroll(-10);
        return false;
    }

    /// <summary>Selects the certificate a saved request names, and the session's own again for one that
    /// names none.</summary>
    private void UseCertificateOf(RequestModel saved)
    {
        if (!_certOfRequest) _sessionCert = (SelectedCertLabel, SelectedCertThumbprint);
        _certOfRequest = !string.IsNullOrEmpty(saved.CertThumbprint);
        (SelectedCertLabel, SelectedCertThumbprint) = _certOfRequest
            ? (PickerItems.Find(i => i.Kind == "cert" && i.Value.Equals(saved.CertThumbprint, StringComparison.OrdinalIgnoreCase)).Label ?? saved.CertThumbprint, saved.CertThumbprint)
            : _sessionCert;
    }

    public void Render(TuiBuffer buf)
    {
        buf.Clear();
        int w = buf.Width;
        int h = buf.Height;

        // Top header bar
        buf.FillLine(0, TuiBuffer.BgAccent + TuiBuffer.FgText + TuiBuffer.Bold);
        buf.Write(1, 0, "CERTAPI TUI WORKBENCH", TuiBuffer.BgAccent + TuiBuffer.FgText + TuiBuffer.Bold);
        string certTag = SelectedCertLabel is not null ? $"Cert: {SelectedCertLabel}" : "Cert: (none)";
        if (certTag.Length > w - 26) certTag = certTag[..Math.Max(0, w - 26)];
        buf.Write(Math.Max(24, w - certTag.Length - 1), 0, certTag, TuiBuffer.BgAccent + TuiBuffer.FgText);

        // Request bar box (rows 1..3)
        buf.DrawBox(0, 1, w, 3, "Request");
        buf.Write(2, 2, Method.PadRight(7), TuiBuffer.BgPanel + TuiBuffer.FgAccent + TuiBuffer.Bold);
        string displayUrl = Url.Length > Math.Max(1, w - 12) ? Url[..Math.Max(1, w - 13)] + "~" : Url;
        buf.Write(10, 2, displayUrl, TuiBuffer.BgPanel + TuiBuffer.FgText);

        // Response pane (rows 4..h-2)
        int respHeight = Math.Max(4, h - 5);
        string[] tabNames = { "[1] Pretty", "[2] Raw", "[3] Headers", "[4] Diagnostics" };
        buf.DrawBox(0, 4, w, respHeight, "Response");
        int tx = 2;
        for (int i = 0; i < tabNames.Length; i++)
        {
            string st = i == ActiveTab ? (TuiBuffer.BgPanel + TuiBuffer.FgAccent + TuiBuffer.Bold) : (TuiBuffer.BgPanel + TuiBuffer.FgMuted);
            buf.Write(tx, 5, tabNames[i], st);
            tx += tabNames[i].Length + 2;
        }

        int contentRows = Math.Max(1, respHeight - 3);
        if (_cachedLines.Length == 0)
        {
            buf.Write(2, 6, "Press Enter to send request, or Ctrl+K to pick a certificate or saved endpoint.", TuiBuffer.BgPanel + TuiBuffer.FgMuted);
        }
        else
        {
            for (int r = 0; r < contentRows; r++)
            {
                int idx = ScrollOffset + r;
                if (idx >= _cachedLines.Length) break;
                string line = _cachedLines[idx];
                if (line.Length > w - 4) line = line[..(w - 4)];
                buf.Write(2, 6 + r, line, TuiBuffer.BgPanel + TuiBuffer.FgText);
            }
        }

        // Fuzzy Ctrl+K modal overlay with viewport scrolling
        if (PickerOpen)
        {
            int pw = Math.Min(w - 6, 72);
            int ph = Math.Min(h - 4, 14);
            int px = (w - pw) / 2;
            int py = (h - ph) / 2;
            buf.DrawBox(px, py, pw, ph, "Quick Picker (Ctrl+K)");
            string qText = "> " + PickerQuery;
            if (qText.Length > pw - 4) qText = qText[..(pw - 4)];
            buf.Write(px + 2, py + 1, qText, TuiBuffer.BgPanel + TuiBuffer.FgAccent);
            var items = FilteredPickerItems();
            int maxVis = Math.Max(1, ph - 3);
            if (items.Count > 0)
            {
                PickerIndex = Math.Clamp(PickerIndex, 0, items.Count - 1);
                if (PickerIndex < PickerScrollOffset) PickerScrollOffset = PickerIndex;
                else if (PickerIndex >= PickerScrollOffset + maxVis) PickerScrollOffset = PickerIndex - maxVis + 1;
                PickerScrollOffset = Math.Clamp(PickerScrollOffset, 0, Math.Max(0, items.Count - maxVis));
            }
            else
            {
                PickerIndex = 0;
                PickerScrollOffset = 0;
            }
            for (int row = 0; row < Math.Min(maxVis, items.Count - PickerScrollOffset); row++)
            {
                int idx = PickerScrollOffset + row;
                bool sel = idx == PickerIndex;
                string rowStyle = sel ? (TuiBuffer.BgAccent + TuiBuffer.FgText + TuiBuffer.Bold) : (TuiBuffer.BgPanel + TuiBuffer.FgText);
                string text = $"[{items[idx].Kind}] {items[idx].Label}";
                if (text.Length > pw - 4) text = text[..(pw - 4)];
                buf.Write(px + 2, py + 2 + row, text.PadRight(pw - 4), rowStyle);
            }
        }

        // Footer status bar
        buf.FillLine(h - 1, TuiBuffer.BgPanel + TuiBuffer.FgMuted);
        string statusColor = LastResponse?.Error is not null ? TuiBuffer.FgRed
            : LastResponse is { IsSuccess: true } ? TuiBuffer.FgGreen
            : TuiBuffer.FgMuted;
        buf.Write(1, h - 1, StatusMessage, TuiBuffer.BgPanel + statusColor);
    }

    private void RebuildViewLines()
    {
        if (LastResponse is null) { _cachedLines = Array.Empty<string>(); return; }
        string text = ActiveTab switch
        {
            0 => LastResponse.Error is { } e ? $"{e.Kind}: {e.Message}" : FormatPrettyBody(LastResponse.Body),
            1 => Encoding.UTF8.GetString(LastResponse.Body),
            2 => string.Join('\n', LastResponse.Headers.Select(h => $"{h.Key}: {h.Value}")),
            _ => FormatDiagnostics(LastResponse)
        };
        _cachedLines = text.Replace("\r\n", "\n").Split('\n');
    }

    private static string FormatPrettyBody(byte[] body)
    {
        if (body.Length == 0) return "(empty body)";
        string raw = Encoding.UTF8.GetString(body);
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(raw);
            using var ms = new MemoryStream();
            using (var w = new System.Text.Json.Utf8JsonWriter(ms, new System.Text.Json.JsonWriterOptions { Indented = true }))
                doc.WriteTo(w);
            return Encoding.UTF8.GetString(ms.ToArray());
        }
        catch { return raw; }
    }

    private static string FormatDiagnostics(ApiResponse resp)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Status:    {resp.StatusCode?.ToString(CultureInfo.InvariantCulture) ?? "ERR"} {resp.ReasonPhrase}");
        sb.AppendLine($"Elapsed:   {resp.Elapsed.TotalMilliseconds:F1} ms");
        sb.AppendLine($"BodySize:  {resp.BodyLength} bytes");
        sb.AppendLine($"Attempts:  {resp.Attempts}");
        if (resp.Connection is { } c)
        {
            sb.AppendLine($"TLS:       {c.TlsProtocol ?? "none"} ({c.CipherSuite ?? "-"})");
            sb.AppendLine($"ClientCert:{(c.ClientCertificateSent ? " sent" : " not sent")} {c.ClientCertificateSubject ?? ""}");
            sb.AppendLine($"ServerCert:{c.ServerCertificateSubject ?? "-"}");
        }
        if (resp.Error is { } e)
            sb.AppendLine($"Error:     {e.Kind} — {e.Message}");
        return sb.ToString();
    }
}
