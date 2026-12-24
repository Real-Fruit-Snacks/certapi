namespace ApiTester.Cli;

/// <summary>What is typed at a console, up to a line that starts with Ctrl+Z. Windows ends the input there
/// for a program that reads bytes, and leaves it to one that reads characters.</summary>
internal sealed class TypedText(TextReader console) : TextReader
{
    private const char CtrlZ = '\x1A';
    private string _line = "";
    private int _at;
    private bool _ended;

    private bool HasMore()
    {
        if (_at < _line.Length) return true;
        if (_ended) return false;
        string? line = console.ReadLine();
        _ended = line is null or [CtrlZ, ..];
        _line = _ended ? "" : line + Environment.NewLine;
        _at = 0;
        return !_ended;
    }

    public override int Peek() => HasMore() ? _line[_at] : -1;
    public override int Read() => HasMore() ? _line[_at++] : -1;

    public override int Read(char[] buffer, int index, int count)
    {
        if (count == 0 || !HasMore()) return 0;
        int n = Math.Min(count, _line.Length - _at);
        _line.CopyTo(_at, buffer, index, n);
        _at += n;
        return n;
    }

    public override string? ReadLine()
    {
        if (!HasMore()) return null;
        string line = _line[_at..^Environment.NewLine.Length];
        _at = _line.Length;
        return line;
    }
}
