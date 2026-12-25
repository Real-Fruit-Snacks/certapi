using System.Net;
using System.Net.Http;

namespace ApiTester.Core;

/// <summary>Reads the close codes 1012 (service restart), 1013 (try again later) and 1014 (bad gateway)
/// that a server sends. .NET takes them for a protocol error and drops the connection, so a planned
/// restart would look like a broken line. The frame is passed on to it as 1001 (going away), and the
/// code that came is kept here.</summary>
internal sealed class WebSocketCloseCode(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    /// <summary>The code .NET would not have taken, or null when none came.</summary>
    public int? Refused { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var response = await base.SendAsync(request, ct);
        // 101 on HTTP/1.1, 200 to an extended CONNECT on HTTP/2.
        if (response.StatusCode == HttpStatusCode.SwitchingProtocols || (response.Version.Major == 2 && response.IsSuccessStatusCode))
            response.Content = new Upgraded(response.Content, new Frames(await response.Content.ReadAsStreamAsync(ct), this));
        return response;
    }

    private sealed class Upgraded(HttpContent content, Stream stream) : HttpContent
    {
        protected override Stream CreateContentReadStream(CancellationToken ct) => stream;
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);
        protected override Task SerializeToStreamAsync(Stream target, TransportContext? context) => stream.CopyToAsync(target);
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
        protected override void Dispose(bool disposing) { if (disposing) content.Dispose(); base.Dispose(disposing); }
    }

    /// <summary>The connection, followed frame by frame as it is read.</summary>
    private sealed class Frames(Stream line, WebSocketCloseCode owner) : Stream
    {
        // What the next byte is: the first or second of a frame's head, one of its longer length, or payload.
        private enum Next { Opcode, Length, Extended, Payload }
        private Next _next;
        private int _opcode, _extended, _seen, _high;
        private ulong _left;

        private void Follow(Span<byte> read)
        {
            for (int i = 0; i < read.Length;)
                switch (_next)
                {
                    case Next.Opcode:
                        _opcode = read[i++] & 0x0F;
                        _next = Next.Length;
                        break;
                    case Next.Length:
                        int length = read[i++] & 0x7F;
                        _extended = length switch { 126 => 2, 127 => 8, _ => 0 };
                        _left = _extended > 0 ? 0 : (ulong)length;
                        _seen = 0;
                        _next = _extended > 0 ? Next.Extended : _left > 0 ? Next.Payload : Next.Opcode;
                        break;
                    case Next.Extended:
                        _left = _left << 8 | read[i++];
                        if (--_extended == 0) _next = _left > 0 ? Next.Payload : Next.Opcode;
                        break;
                    default:
                        if (_opcode == 8 && _seen < 2)
                        {
                            if (_seen++ == 0) _high = read[i];
                            else if ((_high << 8 | read[i]) is >= 1012 and <= 1014 and var code)
                            {
                                owner.Refused = code;
                                read[i] = 1001 & 0xFF;   // the same first byte
                            }
                            i++;
                            _left--;
                        }
                        else
                        {
                            int here = (int)Math.Min(_left, (ulong)(read.Length - i));
                            i += here;
                            _left -= (ulong)here;
                        }
                        if (_left == 0) _next = Next.Opcode;
                        break;
                }
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            int n = await line.ReadAsync(buffer, ct);
            Follow(buffer.Span[..n]);
            return n;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = line.Read(buffer, offset, count);
            Follow(buffer.AsSpan(offset, n));
            return n;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => line.WriteAsync(buffer, ct);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => line.WriteAsync(buffer, offset, count, ct);
        public override void Write(byte[] buffer, int offset, int count) => line.Write(buffer, offset, count);
        public override Task FlushAsync(CancellationToken ct) => line.FlushAsync(ct);
        public override void Flush() => line.Flush();
        public override bool CanRead => line.CanRead;
        public override bool CanWrite => line.CanWrite;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) line.Dispose(); base.Dispose(disposing); }
    }
}
