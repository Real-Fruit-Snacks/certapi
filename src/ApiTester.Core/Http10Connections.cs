using System.Net;
using System.Net.Http;
using System.Text;

namespace ApiTester.Core;

/// <summary>An HTTP/1.0 server closes the connection after its response unless it says
/// <c>Connection: keep-alive</c> (RFC 9112, section 9.3). The HTTP stack does not know that rule and
/// gives the connection to the next request, which then fails or not depending on who is faster.
/// So such a response gets the <c>Connection: close</c> line it means, before the stack reads it.</summary>
internal static class Http10Connections
{
    /// <summary>How the added line is written. The stack takes it in any case; in this one it can be
    /// told from a line the server sent.</summary>
    private const string Added = "cLoSe";

    /// <summary>Installs this on a handler, after a filter the handler already has.</summary>
    /// <param name="failDropped"><see cref="TransportOptions.FailDropped"/>.</param>
    public static void Install(SocketsHttpHandler handler, bool failDropped = false)
    {
        var before = handler.PlaintextStreamFilter;
        handler.PlaintextStreamFilter = async (context, ct) =>
        {
            var stream = before is null ? context.PlaintextStream : await before(context, ct).ConfigureAwait(false);
            // A proxy's answer to CONNECT is no response of the server's: the tunnel begins after it.
            return context.NegotiatedHttpVersion.Major == 1 && context.InitialRequestMessage.Method != HttpMethod.Connect
                ? new ResponseStream(stream, failDropped) : stream;
        };
    }

    /// <summary>Whether this is the line added here, which no output should show.</summary>
    public static bool IsAdded(string name, string value) =>
        value == Added && name.Equals("Connection", StringComparison.OrdinalIgnoreCase);

    /// <summary>Looks at the first bytes of a connection's first response. Everything passes straight
    /// through from there on, unless they say HTTP/1.0.</summary>
    private sealed class ResponseStream(Stream inner, bool failDropped) : Stream
    {
        private const int MaxHead = 64 * 1024;

        private enum State { Expecting, Waiting, Passing }

        private volatile State _state = State.Expecting;
        // The start of a response, held back until its header lines are complete.
        private byte[]? _held;
        private int _heldAt, _heldEnd;

        // A request was written, and nothing has come back since.
        private volatile bool _unanswered;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) =>
            failDropped ? ReadAnswerAsync(buffer, ct) : ReadOnAsync(buffer, ct);

        private ValueTask<int> ReadOnAsync(Memory<byte> buffer, CancellationToken ct) =>
            _state == State.Passing && _held is null ? inner.ReadAsync(buffer, ct) : ReadHeadAsync(buffer, ct);

        /// <summary>The stack takes an IOException, or an end, before the first byte of an answer as leave to
        /// send the request again. Any other exception goes to the caller.</summary>
        private async ValueTask<int> ReadAnswerAsync(Memory<byte> buffer, CancellationToken ct)
        {
            int read;
            try { read = await ReadOnAsync(buffer, ct).ConfigureAwait(false); }
            catch (IOException ex) when (_unanswered) { throw new HttpRequestException(HttpRequestError.ResponseEnded, ex.Message, ex); }
            if (read > 0) _unanswered = false;
            else if (_unanswered && buffer.Length > 0)
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "The server closed the connection without an answer.");
            return read;
        }

        private async ValueTask<int> ReadHeadAsync(Memory<byte> buffer, CancellationToken ct)
        {
            if (_held is null)
            {
                int read = await inner.ReadAsync(buffer, ct).ConfigureAwait(false);
                // A kept connection is read before the next request is written, to notice its end: what
                // counts is whether one was by the time bytes arrived.
                if (read == 0 || _state != State.Expecting) return read;
                if (!MayBeHttp10(buffer.Span[..read]))
                {
                    _state = State.Passing;
                    return read;
                }
                await HoldHeadAsync(buffer[..read], ct).ConfigureAwait(false);
            }
            int count = Math.Min(buffer.Length, _heldEnd - _heldAt);
            _held.AsMemory(_heldAt, count).CopyTo(buffer);
            _heldAt += count;
            if (_heldAt == _heldEnd) _held = null;
            return count;
        }

        /// <summary>Reads on until the header lines are complete, and adds the line where it is missing.</summary>
        private async ValueTask HoldHeadAsync(ReadOnlyMemory<byte> start, CancellationToken ct)
        {
            var held = new byte[Math.Max(4096, start.Length + Line.Length)];
            start.CopyTo(held);
            int length = start.Length, head;
            while ((head = HeadLength(held.AsSpan(0, length))) < 0 && MayBeHttp10(held.AsSpan(0, length)) && length < MaxHead)
            {
                if (held.Length - length <= Line.Length) Array.Resize(ref held, held.Length * 2);
                int read = await inner.ReadAsync(held.AsMemory(length, held.Length - length - Line.Length), ct).ConfigureAwait(false);
                if (read == 0) break;
                length += read;
            }

            _state = State.Passing;
            if (head >= 0 && MayBeHttp10(held.AsSpan(0, length)))
            {
                string lines = Encoding.Latin1.GetString(held, 0, head);
                if (Says(lines, "keep-alive")) _state = State.Waiting;
                else if (!Says(lines, "close"))
                {
                    int second = held.AsSpan(0, length).IndexOf((byte)'\n') + 1;
                    if (held.Length - length < Line.Length) Array.Resize(ref held, length + Line.Length);
                    held.AsSpan(second, length - second).CopyTo(held.AsSpan(second + Line.Length));
                    Line.CopyTo(held.AsSpan(second));
                    length += Line.Length;
                }
            }
            (_held, _heldAt, _heldEnd) = (held, 0, length);
        }

        private static ReadOnlySpan<byte> Line => "Connection: cLoSe\r\n"u8;

        private static bool MayBeHttp10(ReadOnlySpan<byte> start) =>
            start[..Math.Min(start.Length, 8)].SequenceEqual("HTTP/1.0"u8[..Math.Min(start.Length, 8)]);

        private static int HeadLength(ReadOnlySpan<byte> bytes)
        {
            int crlf = bytes.IndexOf("\n\r\n"u8), lf = bytes.IndexOf("\n\n"u8);
            return crlf < 0 ? lf : lf < 0 ? crlf : Math.Min(crlf, lf);
        }

        /// <summary>Whether a Connection line, or the Proxy-Connection older proxies send, has the word.</summary>
        private static bool Says(string lines, string word)
        {
            foreach (var line in lines.Split('\n'))
            {
                int colon = line.IndexOf(':');
                if (colon < 0 || line[..colon].Trim().ToLowerInvariant() is not ("connection" or "proxy-connection")) continue;
                foreach (var item in line[(colon + 1)..].Split(','))
                    if (item.Trim().Equals(word, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            // On a connection an HTTP/1.0 server keeps, any response can be the last. The rest of a
            // request's body is no new request: its response may be on the way already.
            if ((failDropped || _state == State.Waiting) && StartsRequest(buffer.Span))
            {
                _unanswered = true;
                if (_state == State.Waiting) _state = State.Expecting;
            }
            return inner.WriteAsync(buffer, ct);
        }

        private static bool StartsRequest(ReadOnlySpan<byte> bytes) =>
            bytes.IndexOf((byte)'\n') is > 0 and var end && bytes[..end].EndsWith(" HTTP/1.1\r"u8);

        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken ct) =>
            _state == State.Passing && _held is null && !_unanswered ? inner.CopyToAsync(destination, bufferSize, ct) : base.CopyToAsync(destination, bufferSize, ct);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();
        public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
