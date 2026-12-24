using System.Text;

namespace ApiTester.Cli;

/// <summary>Takes the bytes of a UTF-8 text and writes them to a console as characters. A character whose
/// bytes come in two writes is written once it is whole.</summary>
internal sealed class Utf8TextStream(TextWriter console) : Stream
{
    private readonly Decoder _decoder = Encoding.UTF8.GetDecoder();

    public override void Write(ReadOnlySpan<byte> bytes)
    {
        var chars = new char[Math.Min(bytes.Length, 4096) + 2];
        while (bytes.Length > 0)
        {
            int take = Math.Min(bytes.Length, 4096);
            int written = _decoder.GetChars(bytes[..take], chars, flush: false);
            console.Write(chars, 0, written);
            bytes = bytes[take..];
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Flush() => console.Flush();

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
