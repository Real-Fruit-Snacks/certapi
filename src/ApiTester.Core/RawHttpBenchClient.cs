using System.Buffers;
using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>Zero-allocation-per-request pooled HTTP/1.1 bench worker over raw <see cref="Socket"/>
/// and <see cref="SslStream"/> (with full Windows certificate-store mTLS support). Pre-encodes the
/// request once and drains responses into a rented <see cref="ArrayPool{T}"/> buffer without
/// allocating <see cref="System.Net.Http.HttpRequestMessage"/> or header dictionaries per hit.</summary>
internal sealed class RawHttpBenchWorker : IDisposable
{
    private readonly Uri _uri;
    private readonly byte[] _wireRequest;
    private readonly X509Certificate2? _cert;
    private readonly TransportOptions _transport;
    private readonly Func<X509Certificate2?, bool>? _trust;
    private readonly bool _isHead;
    private readonly byte[] _buf = ArrayPool<byte>.Shared.Rent(65_536);

    private TcpClient? _tcp;
    private Stream? _stream;
    private int _bufPos;
    private int _bufLen;

    public static bool CanHandle(ApiRequest request, TransportOptions transport)
    {
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        if (request.Parts is { Count: > 0 } || request.RequestBodyFilePath is not null) return false;
        if (request.WindowsAuth is not null || request.AwsSigV4 is not null || request.Hmac is not null) return false;
        if (transport.FollowRedirects) return false;
        if (ApiClient.ProxyWillBeUsed(request.Url, transport)) return false;
        if (transport.Version is HttpVersionMode.Http2 or HttpVersionMode.Http3) return false;
        if (transport.UnixSocket is not null || transport.NamedPipe is not null) return false;
        if (transport.ConnectTo is { Count: > 0 } || transport.Resolve is { Count: > 0 }) return false;
        if (transport.LocalAddress is not null || transport.PinnedPublicKeys is { Count: > 0 }) return false;
        if (transport.ExtraRoots is { Count: > 0 } || transport.Revocation != RevocationMode.None) return false;
        if (transport.Retries > 0) return false;
        return true;
    }

    public RawHttpBenchWorker(ApiRequest request, X509Certificate2? cert, TransportOptions transport, Func<X509Certificate2?, bool>? trust)
    {
        _uri = new Uri(request.Url);
        _cert = cert;
        _transport = transport;
        _trust = trust;
        _isHead = request.Method == System.Net.Http.HttpMethod.Head;
        _wireRequest = BuildWireRequest(_uri, request);
    }

    private static byte[] BuildWireRequest(Uri uri, ApiRequest request)
    {
        byte[] bodyBytes = request.BodyBytes
            ?? (request.Body is not null ? Encoding.UTF8.GetBytes(request.Body) : Array.Empty<byte>());
        var sb = new StringBuilder(512);
        sb.Append(request.Method.Method).Append(' ').Append(uri.PathAndQuery).Append(" HTTP/1.1\r\n");
        bool hasHost = false, hasConn = false, hasContentType = false, hasContentLength = false;
        foreach (var h in request.Headers)
        {
            if (h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            else if (h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase)) hasConn = true;
            else if (h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) hasContentType = true;
            else if (h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) hasContentLength = true;
            sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        }
        if (!hasHost)
        {
            sb.Append("Host: ").Append(uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}").Append("\r\n");
        }
        if (!hasConn) sb.Append("Connection: keep-alive\r\n");
        if (bodyBytes.Length > 0)
        {
            if (!hasContentType && !string.IsNullOrEmpty(request.ContentType))
                sb.Append("Content-Type: ").Append(request.ContentType).Append("\r\n");
            if (!hasContentLength)
                sb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
        }
        else if (request.Method == System.Net.Http.HttpMethod.Post || request.Method == System.Net.Http.HttpMethod.Put)
        {
            if (!hasContentLength) sb.Append("Content-Length: 0\r\n");
        }
        sb.Append("\r\n");
        byte[] head = Encoding.ASCII.GetBytes(sb.ToString());
        if (bodyBytes.Length == 0) return head;
        byte[] full = new byte[head.Length + bodyBytes.Length];
        Buffer.BlockCopy(head, 0, full, 0, head.Length);
        Buffer.BlockCopy(bodyBytes, 0, full, head.Length, bodyBytes.Length);
        return full;
    }

    public async ValueTask<(double Ms, int? Status, string? ErrorKind, bool Ok, bool Closed)?> SendOnceAsync(CancellationToken ct)
    {
        long started = Stopwatch.GetTimestamp();
        for (int attempt = 0; attempt < 2; attempt++)
        {
            bool reused = _stream is not null;
            try
            {
                if (_stream is null) await ConnectAsync(ct).ConfigureAwait(false);
                await _stream!.WriteAsync(_wireRequest, ct).ConfigureAwait(false);
                var (status, closed) = await ReadResponseAsync(ct).ConfigureAwait(false);
                if (closed) CloseConnection();
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                return (ms, status, null, status is >= 200 and < 400, closed);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                CloseConnection();
                return null;
            }
            catch (Exception ex)
            {
                CloseConnection();
                if (reused && attempt == 0 && ex is IOException or SocketException)
                    continue; // stale keep-alive socket closed by server; reconnect once
                double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                return (ms, null, ex.GetType().Name, false, false);
            }
        }
        return (Stopwatch.GetElapsedTime(started).TotalMilliseconds, null, "IOException", false, false);
    }

    private async Task ConnectAsync(CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync(_uri.Host, _uri.Port, ct).ConfigureAwait(false);
            Stream stream = tcp.GetStream();
            if (_uri.Scheme == "https")
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false,
                    userCertificateValidationCallback: (_, cert, _, errors) =>
                    {
                        if (_transport.IgnoreServerCertificateErrors || errors == SslPolicyErrors.None) return true;
                        if (_trust is not null && cert is not null)
                        {
                            using var x2 = new X509Certificate2(cert);
                            return _trust(x2);
                        }
                        return false;
                    });
                var authOpts = new SslClientAuthenticationOptions
                {
                    TargetHost = string.IsNullOrWhiteSpace(_transport.Sni) ? _uri.Host : _transport.Sni,
                    EnabledSslProtocols = _transport.MinTls == TlsFloor.Tls13
                        ? SslProtocols.Tls13
                        : SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };
                if (_cert is not null)
                    authOpts.ClientCertificates = new X509CertificateCollection { _cert };
                await ssl.AuthenticateAsClientAsync(authOpts, ct).ConfigureAwait(false);
                stream = ssl;
            }
            _tcp = tcp;
            _stream = stream;
            _bufPos = 0;
            _bufLen = 0;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private async ValueTask<(int Status, bool Closed)> ReadResponseAsync(CancellationToken ct)
    {
        // Locate end of HTTP response headers (\r\n\r\n).
        int headerEnd = -1;
        while (true)
        {
            headerEnd = IndexOfHeaderEnd(_buf.AsSpan(_bufPos, _bufLen - _bufPos));
            if (headerEnd >= 0) break;
            if (_bufPos > 0)
            {
                int rem = _bufLen - _bufPos;
                if (rem > 0) Buffer.BlockCopy(_buf, _bufPos, _buf, 0, rem);
                _bufPos = 0;
                _bufLen = rem;
            }
            if (_bufLen == _buf.Length) throw new IOException("Response header exceeded 64 KB buffer");
            int n = await _stream!.ReadAsync(_buf.AsMemory(_bufLen), ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("Connection closed before response headers");
            _bufLen += n;
        }

        var headSpan = _buf.AsSpan(_bufPos, headerEnd);
        int status = ParseStatusCode(headSpan);
        ParseFraming(headSpan, out long contentLength, out bool chunked, out bool closed);
        _bufPos += headerEnd + 4;

        bool noBody = _isHead || status is (>= 100 and < 200) or 204 or 304;
        if (!noBody)
        {
            if (chunked)
                await DrainChunkedAsync(ct).ConfigureAwait(false);
            else if (contentLength >= 0)
                await DrainFixedAsync(contentLength, ct).ConfigureAwait(false);
            else
            {
                // No Content-Length and not chunked: drain until EOF.
                while (await FillAsync(ct).ConfigureAwait(false) > 0) _bufPos = _bufLen;
                closed = true;
            }
        }
        return (status, closed);
    }

    private async ValueTask DrainFixedAsync(long remaining, CancellationToken ct)
    {
        while (remaining > 0)
        {
            int avail = _bufLen - _bufPos;
            if (avail > 0)
            {
                int take = (int)Math.Min(avail, remaining);
                _bufPos += take;
                remaining -= take;
                continue;
            }
            int read = await FillAsync(ct).ConfigureAwait(false);
            if (read == 0) throw new IOException("Unexpected EOF draining fixed body");
        }
    }

    private async ValueTask DrainChunkedAsync(CancellationToken ct)
    {
        while (true)
        {
            long size = await ReadChunkSizeAsync(ct).ConfigureAwait(false);
            if (size == 0)
            {
                // Drain trailing headers until empty line (\r\n).
                while (true)
                {
                    int lineLen = await SkipLineAsync(ct).ConfigureAwait(false);
                    if (lineLen == 0) return;
                }
            }
            await DrainFixedAsync(size + 2, ct).ConfigureAwait(false); // payload + trailing \r\n
        }
    }

    private async ValueTask<long> ReadChunkSizeAsync(CancellationToken ct)
    {
        long size = 0;
        bool inExt = false;
        while (true)
        {
            if (_bufPos >= _bufLen && await FillAsync(ct).ConfigureAwait(false) == 0)
                throw new IOException("Unexpected EOF in chunk size");
            byte b = _buf[_bufPos++];
            if (b == '\n') return size;
            if (b == '\r') continue;
            if (b == ';') { inExt = true; continue; }
            if (inExt) continue;
            int hex = b switch
            {
                >= (byte)'0' and <= (byte)'9' => b - '0',
                >= (byte)'a' and <= (byte)'f' => b - 'a' + 10,
                >= (byte)'A' and <= (byte)'F' => b - 'A' + 10,
                _ => -1
            };
            if (hex >= 0) size = (size << 4) | (uint)hex;
        }
    }

    private async ValueTask<int> SkipLineAsync(CancellationToken ct)
    {
        int count = 0;
        while (true)
        {
            if (_bufPos >= _bufLen && await FillAsync(ct).ConfigureAwait(false) == 0)
                throw new IOException("Unexpected EOF in chunk trailer");
            byte b = _buf[_bufPos++];
            if (b == '\n') return count;
            if (b != '\r') count++;
        }
    }

    private async ValueTask<int> FillAsync(CancellationToken ct)
    {
        _bufPos = 0;
        _bufLen = await _stream!.ReadAsync(_buf.AsMemory(), ct).ConfigureAwait(false);
        return _bufLen;
    }

    private static int IndexOfHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
            if (span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
                return i;
        return -1;
    }

    private static int ParseStatusCode(ReadOnlySpan<byte> head)
    {
        int sp = head.IndexOf((byte)' ');
        if (sp < 0 || sp + 4 > head.Length) return 0;
        return (head[sp + 1] - '0') * 100 + (head[sp + 2] - '0') * 10 + (head[sp + 3] - '0');
    }

    private static void ParseFraming(ReadOnlySpan<byte> head, out long contentLength, out bool chunked, out bool closed)
    {
        contentLength = -1;
        chunked = false;
        closed = false;
        int pos = head.IndexOf((byte)'\n');
        if (pos < 0) return;
        pos++;
        while (pos < head.Length)
        {
            int nl = head.Slice(pos).IndexOf((byte)'\n');
            var line = nl < 0 ? head.Slice(pos) : head.Slice(pos, nl);
            pos = nl < 0 ? head.Length : pos + nl + 1;
            if (line.Length > 0 && line[^1] == '\r') line = line[..^1];
            int colon = line.IndexOf((byte)':');
            if (colon <= 0) continue;
            var name = line[..colon];
            var val = line[(colon + 1)..];
            while (val.Length > 0 && (val[0] == ' ' || val[0] == '\t')) val = val[1..];
            if (AsciiEquals(name, "Content-Length"u8))
            {
                long cl = 0;
                foreach (byte c in val) if (c is >= (byte)'0' and <= (byte)'9') cl = cl * 10 + (c - '0');
                contentLength = cl;
            }
            else if (AsciiEquals(name, "Transfer-Encoding"u8) && AsciiContains(val, "chunked"u8))
            {
                chunked = true;
            }
            else if (AsciiEquals(name, "Connection"u8) && AsciiContains(val, "close"u8))
            {
                closed = true;
            }
        }
    }

    private static bool AsciiEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++)
            if ((a[i] | 0x20) != (b[i] | 0x20)) return false;
        return true;
    }

    private static bool AsciiContains(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
            if (AsciiEquals(haystack.Slice(i, needle.Length), needle)) return true;
        return false;
    }

    private void CloseConnection()
    {
        try { _stream?.Dispose(); } catch { }
        try { _tcp?.Dispose(); } catch { }
        _stream = null;
        _tcp = null;
        _bufPos = 0;
        _bufLen = 0;
    }

    public void Dispose()
    {
        CloseConnection();
        ArrayPool<byte>.Shared.Return(_buf);
    }
}
