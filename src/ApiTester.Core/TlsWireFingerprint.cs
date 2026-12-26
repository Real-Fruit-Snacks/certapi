using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace ApiTester.Core;

/// <summary>TLS ClientHello/ServerHello wire fingerprint summary: JA3, JA4, JA4S, offered/selected
/// versions, ALPN, and corroborated corporate middlebox inspection indicators.</summary>
public sealed record TlsFingerprintInfo
{
    public string? Ja3 { get; init; }
    public string? Ja3Raw { get; init; }
    public string? Ja4 { get; init; }
    public string? Ja4S { get; init; }
    public string? ServerSelectedCipher { get; init; }
    public string? ServerSelectedVersion { get; init; }
    public string? ServerSelectedAlpn { get; init; }
    public bool MiddleboxSuspected { get; init; }
    public string? MiddleboxConfidence { get; init; }
    public IReadOnlyList<string> MiddleboxReasons { get; init; } = Array.Empty<string>();
}

/// <summary>Result of an active raw TCP TLS 1.3 Post-Quantum (<c>X25519MLKEM768</c> / <c>0x11ec</c>)
/// key-exchange probe.</summary>
public sealed record PostQuantumProbeResult
{
    public bool Probed { get; init; }
    public bool Supported { get; init; }
    public bool ViaHelloRetryRequest { get; init; }
    public string? SelectedGroup { get; init; }
    public string? ServerJa4S { get; init; }
    public string? Detail { get; init; }
}

/// <summary>Passive TLS handshake record capture wrapper plus JA3/JA4/JA4S calculators, active raw
/// TCP TLS 1.3 <c>X25519MLKEM768</c> (<c>0x11ec</c>) probe, and corroborated middlebox heuristics.</summary>
public static class TlsWireFingerprint
{
    public const ushort GroupX25519MLKEM768 = 0x11ec;
    public const ushort GroupX25519 = 0x001d;
    public const ushort GroupSecp256r1 = 0x0017;

    private static readonly string[] KnownMiddleboxVendors =
    [
        "zscaler", "netskope", "palo alto", "blue coat", "bluecoat", "symantec web security",
        "fortinet", "fortigate", "checkpoint", "check point", "cisco umbrella", "sophos",
        "mcafee web gateway", "forcepoint", "barracuda", "iboss", "menlo security",
        "cloudflare gateway", "fiddler", "mitmproxy", "charles proxy", "portswigger", "burp suite", "certapi mitm"
    ];

    private static ReadOnlySpan<byte> HelloRetryRequestRandom =>
    [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
    ];

    /// <summary>Passive wrapper placed beneath <see cref="System.Net.Security.SslStream"/> (after
    /// any STARTTLS plaintext upgrade) to capture the first outbound ClientHello and first inbound
    /// ServerHello without altering any bytes on the wire.</summary>
    public sealed class CapturingStream : Stream
    {
        private const int MaxCaptureBytes = 16 * 1024;
        private readonly Stream _inner;
        private readonly MemoryStream _outbound = new();
        private readonly MemoryStream _inbound = new();
        private bool _captureOutbound = true;
        private bool _captureInbound = true;

        public CapturingStream(Stream inner) => _inner = inner;

        public byte[] OutboundBytes => _outbound.ToArray();
        public byte[] InboundBytes => _inbound.ToArray();

        public void StopCapturing()
        {
            _captureOutbound = false;
            _captureInbound = false;
        }

        private void RecordOutbound(ReadOnlySpan<byte> buffer)
        {
            if (!_captureOutbound || buffer.Length == 0) return;
            int room = MaxCaptureBytes - (int)_outbound.Length;
            if (room <= 0) { _captureOutbound = false; return; }
            _outbound.Write(buffer[..Math.Min(room, buffer.Length)]);
            if (_outbound.Length >= MaxCaptureBytes) _captureOutbound = false;
        }

        private void RecordInbound(ReadOnlySpan<byte> buffer)
        {
            if (!_captureInbound || buffer.Length == 0) return;
            int room = MaxCaptureBytes - (int)_inbound.Length;
            if (room <= 0) { _captureInbound = false; return; }
            _inbound.Write(buffer[..Math.Min(room, buffer.Length)]);
            if (_inbound.Length >= MaxCaptureBytes) _captureInbound = false;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = _inner.Read(buffer, offset, count);
            if (n > 0) RecordInbound(buffer.AsSpan(offset, n));
            return n;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            int n = await _inner.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (n > 0) RecordInbound(buffer.Span[..n]);
            return n;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
            ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

        public override void Write(byte[] buffer, int offset, int count)
        {
            RecordOutbound(buffer.AsSpan(offset, count));
            _inner.Write(buffer, offset, count);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            RecordOutbound(buffer.Span);
            return _inner.WriteAsync(buffer, ct);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
            WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();

        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);
        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _outbound.Dispose();
                _inbound.Dispose();
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            _outbound.Dispose();
            _inbound.Dispose();
            await _inner.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }
    }

    public static bool IsGrease(ushort v) => (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff));

    /// <summary>Extracts a reassembled TLS handshake message (e.g. ClientHello=1, ServerHello=2)
    /// from captured raw TLS record bytes. Stops at ChangeCipherSpec (0x14), Alert (0x15), or
    /// ApplicationData (0x17) so encrypted TLS 1.2 records are never concatenated; the ChangeCipherSpec a
    /// TLS 1.3 server sends right after a HelloRetryRequest (RFC 8446 appendix D.4) changes nothing. When searching
    /// for <c>ServerHello</c> (0x02) in a passive capture that underwent a TLS 1.3 HelloRetryRequest,
    /// prefers the final non-HRR ServerHello if present.</summary>
    public static bool TryExtractHandshakeMessage(ReadOnlySpan<byte> records, byte wantedHandshakeType, out byte[] messageBody)
    {
        messageBody = Array.Empty<byte>();
        using var hsStream = new MemoryStream();
        int pos = 0;
        while (pos + 5 <= records.Length)
        {
            byte contentType = records[pos];
            ushort recLen = BinaryPrimitives.ReadUInt16BigEndian(records.Slice(pos + 3, 2));
            pos += 5;
            if (pos + recLen > records.Length)
            {
                if (contentType == 0x16) hsStream.Write(records[pos..]);
                break;
            }
            if (contentType == 0x16)
                hsStream.Write(records.Slice(pos, recLen));
            else if (contentType is 0x15 or 0x17 || (contentType == 0x14 && !IsHelloRetryRequest(hsStream.GetBuffer().AsSpan(0, (int)hsStream.Length))))
                break;
            pos += recLen;
        }

        var hs = hsStream.ToArray().AsSpan();
        int hpos = 0;
        byte[]? fallbackHrr = null;
        while (hpos + 4 <= hs.Length)
        {
            byte htype = hs[hpos];
            int hlen = (hs[hpos + 1] << 16) | (hs[hpos + 2] << 8) | hs[hpos + 3];
            hpos += 4;
            if (hpos + hlen > hs.Length) break;
            if (htype == wantedHandshakeType)
            {
                var body = hs.Slice(hpos, hlen);
                if (wantedHandshakeType == 0x02 && body.Length >= 34 && body.Slice(2, 32).SequenceEqual(HelloRetryRequestRandom))
                {
                    fallbackHrr ??= body.ToArray();
                    hpos += hlen;
                    continue;
                }
                messageBody = body.ToArray();
                return true;
            }
            hpos += hlen;
        }
        if (fallbackHrr is not null)
        {
            messageBody = fallbackHrr;
            return true;
        }
        return false;
    }

    /// <summary>Whether the handshake so far is one HelloRetryRequest and nothing else.</summary>
    private static bool IsHelloRetryRequest(ReadOnlySpan<byte> handshake) =>
        handshake.Length >= 38 && handshake[0] == 0x02 && handshake.Slice(6, 32).SequenceEqual(HelloRetryRequestRandom) &&
        handshake.Length == 4 + ((handshake[1] << 16) | (handshake[2] << 8) | handshake[3]);

    public static TlsFingerprintInfo? ComputeFromCaptured(
        ReadOnlySpan<byte> outboundRecords,
        ReadOnlySpan<byte> inboundRecords,
        IReadOnlyList<TlsCertificateInfo>? chain = null,
        bool serverTrusted = true,
        string? trustProblem = null,
        IReadOnlyList<string>? offeredAlpn = null)
    {
        string? ja3 = null, ja3Raw = null, ja4 = null, ja4s = null, selCipher = null, selVersion = null, selAlpn = null;

        if (TryExtractHandshakeMessage(outboundRecords, 0x01, out var chBody))
            ParseClientHello(chBody, out ja3, out ja3Raw, out ja4);

        if (TryExtractHandshakeMessage(inboundRecords, 0x02, out var shBody))
            ParseServerHello(shBody, out ja4s, out selCipher, out selVersion, out selAlpn, out _, out _);

        if (ja3 is null && ja4 is null && ja4s is null) return null;

        var (suspected, confidence, reasons) = DetectMiddlebox(chain, serverTrusted, trustProblem, offeredAlpn, selAlpn, selVersion);
        return new TlsFingerprintInfo
        {
            Ja3 = ja3,
            Ja3Raw = ja3Raw,
            Ja4 = ja4,
            Ja4S = ja4s,
            ServerSelectedCipher = selCipher,
            ServerSelectedVersion = selVersion,
            ServerSelectedAlpn = selAlpn,
            MiddleboxSuspected = suspected,
            MiddleboxConfidence = confidence,
            MiddleboxReasons = reasons
        };
    }

    public static bool ParseClientHello(ReadOnlySpan<byte> body, out string? ja3, out string? ja3Raw, out string? ja4)
    {
        ja3 = null; ja3Raw = null; ja4 = null;
        if (body.Length < 38) return false;
        ushort legacyVersion = BinaryPrimitives.ReadUInt16BigEndian(body[..2]);
        int pos = 34; // version(2) + random(32)
        if (pos >= body.Length) return false;
        int sidLen = body[pos++];
        if (pos + sidLen + 2 > body.Length) return false;
        pos += sidLen;

        int cipherLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
        pos += 2;
        if (pos + cipherLen > body.Length || (cipherLen & 1) != 0) return false;
        var ciphers = new List<ushort>();
        for (int i = 0; i < cipherLen; i += 2)
        {
            ushort c = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos + i, 2));
            if (!IsGrease(c)) ciphers.Add(c);
        }
        pos += cipherLen;

        if (pos >= body.Length) return false;
        int compLen = body[pos++];
        if (pos + compLen > body.Length) return false;
        pos += compLen;

        var extensions = new List<ushort>();
        var groups = new List<ushort>();
        var ecFormats = new List<byte>();
        var sigAlgs = new List<ushort>();
        bool hasSni = false;
        byte[]? firstAlpnBytes = null;
        ushort maxSupportedVersion = legacyVersion;

        if (pos + 2 <= body.Length)
        {
            int extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
            pos += 2;
            int extEnd = Math.Min(body.Length, pos + extTotalLen);
            while (pos + 4 <= extEnd)
            {
                ushort extType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
                int extLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos + 2, 2));
                pos += 4;
                if (pos + extLen > extEnd) break;
                var extData = body.Slice(pos, extLen);
                pos += extLen;

                if (!IsGrease(extType)) extensions.Add(extType);

                switch (extType)
                {
                    case 0x0000: // SNI
                        if (extData.Length >= 5) hasSni = true;
                        break;
                    case 0x000a: // supported_groups
                        if (extData.Length >= 2)
                        {
                            int glen = BinaryPrimitives.ReadUInt16BigEndian(extData[..2]);
                            for (int i = 2; i + 1 < Math.Min(extData.Length, 2 + glen); i += 2)
                            {
                                ushort g = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(i, 2));
                                if (!IsGrease(g)) groups.Add(g);
                            }
                        }
                        break;
                    case 0x000b: // ec_point_formats
                        if (extData.Length >= 1)
                        {
                            int flen = extData[0];
                            for (int i = 1; i < Math.Min(extData.Length, 1 + flen); i++)
                                ecFormats.Add(extData[i]);
                        }
                        break;
                    case 0x000d: // signature_algorithms
                        if (extData.Length >= 2)
                        {
                            int slen = BinaryPrimitives.ReadUInt16BigEndian(extData[..2]);
                            for (int i = 2; i + 1 < Math.Min(extData.Length, 2 + slen); i += 2)
                            {
                                ushort alg = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(i, 2));
                                if (!IsGrease(alg)) sigAlgs.Add(alg);
                            }
                        }
                        break;
                    case 0x0010: // ALPN
                        if (extData.Length >= 3)
                        {
                            int alen = extData[2];
                            if (3 + alen <= extData.Length && alen > 0)
                                firstAlpnBytes = extData.Slice(3, alen).ToArray();
                        }
                        break;
                    case 0x002b: // supported_versions
                        if (extData.Length >= 3)
                        {
                            int vlen = extData[0];
                            ushort bestKnown = 0;
                            ushort bestAny = 0;
                            for (int i = 1; i + 1 < Math.Min(extData.Length, 1 + vlen); i += 2)
                            {
                                ushort v = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(i, 2));
                                if (IsGrease(v)) continue;
                                if (v is >= 0x0300 and <= 0x0304 && v > bestKnown) bestKnown = v;
                                else if (v > bestAny) bestAny = v;
                            }
                            if (bestKnown > 0) maxSupportedVersion = bestKnown;
                            else if (bestAny > 0) maxSupportedVersion = bestAny;
                        }
                        break;
                }
            }
        }

        // JA3: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats (decimal, hyphen-separated).
        ja3Raw = string.Join(",",
            legacyVersion.ToString(),
            string.Join("-", ciphers),
            string.Join("-", extensions),
            string.Join("-", groups),
            string.Join("-", ecFormats));
        ja3 = Convert.ToHexString(MD5.HashData(Encoding.ASCII.GetBytes(ja3Raw))).ToLowerInvariant();

        // JA4 (FoxIO spec): t<ver><d|i><cCnt:02><eCnt:02><alpn>_<cHash12>_<eHash12>
        string verCode = Ja4VersionCode(maxSupportedVersion);
        char sniCode = hasSni ? 'd' : 'i';
        int cCnt = Math.Min(99, ciphers.Count);
        int eCnt = Math.Min(99, extensions.Count);
        string alpnCode = AlpnPair(firstAlpnBytes);

        var sortedCiphers = ciphers.OrderBy(c => c).Select(c => c.ToString("x4")).ToList();
        string cHash = sortedCiphers.Count == 0
            ? "000000000000"
            : Sha256Prefix12(string.Join(",", sortedCiphers));

        var sortedExts = extensions
            .Where(e => e != 0x0000 && e != 0x0010)
            .OrderBy(e => e)
            .Select(e => e.ToString("x4"))
            .ToList();
        string extSigInput = string.Join(",", sortedExts);
        if (sigAlgs.Count > 0)
            extSigInput += "_" + string.Join(",", sigAlgs.Select(s => s.ToString("x4")));
        string eHash = extSigInput.Length == 0 ? "000000000000" : Sha256Prefix12(extSigInput);

        ja4 = $"t{verCode}{sniCode}{cCnt:D2}{eCnt:D2}{alpnCode}_{cHash}_{eHash}";
        return true;
    }

    public static bool ParseServerHello(
        ReadOnlySpan<byte> body,
        out string? ja4s,
        out string? selectedCipherHex,
        out string? selectedVersionName,
        out string? selectedAlpn,
        out ushort? selectedKeyShareGroup,
        out bool isHelloRetryRequest)
    {
        ja4s = null; selectedCipherHex = null; selectedVersionName = null;
        selectedAlpn = null; selectedKeyShareGroup = null; isHelloRetryRequest = false;
        if (body.Length < 38) return false;

        ushort legacyVersion = BinaryPrimitives.ReadUInt16BigEndian(body[..2]);
        // RFC 8446 §4.1.3 HelloRetryRequest sentinel random.
        isHelloRetryRequest = body.Slice(2, 32).SequenceEqual(HelloRetryRequestRandom);

        int pos = 34;
        int sidLen = body[pos++];
        if (pos + sidLen + 3 > body.Length) return false;
        pos += sidLen;

        ushort cipher = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
        selectedCipherHex = $"0x{cipher:x4}";
        pos += 3; // cipher(2) + compression(1)

        var extensions = new List<ushort>();
        ushort negotiatedVersion = legacyVersion;
        byte[]? selectedAlpnBytes = null;
        if (pos + 2 <= body.Length)
        {
            int extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
            pos += 2;
            int extEnd = Math.Min(body.Length, pos + extTotalLen);
            while (pos + 4 <= extEnd)
            {
                ushort extType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
                int extLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos + 2, 2));
                pos += 4;
                if (pos + extLen > extEnd) break;
                var extData = body.Slice(pos, extLen);
                pos += extLen;

                extensions.Add(extType);
                if (extType == 0x002b && extData.Length >= 2)
                    negotiatedVersion = BinaryPrimitives.ReadUInt16BigEndian(extData[..2]);
                else if (extType == 0x0010 && extData.Length >= 3)
                {
                    int alen = extData[2];
                    if (3 + alen <= extData.Length && alen > 0)
                    {
                        selectedAlpnBytes = extData.Slice(3, alen).ToArray();
                        selectedAlpn = Encoding.ASCII.GetString(selectedAlpnBytes);
                    }
                }
                else if (extType == 0x0033 && extData.Length >= 2)
                {
                    selectedKeyShareGroup = BinaryPrimitives.ReadUInt16BigEndian(extData[..2]);
                }
            }
        }

        selectedVersionName = negotiatedVersion switch
        {
            0x0304 => "TLS 1.3",
            0x0303 => "TLS 1.2",
            0x0302 => "TLS 1.1",
            0x0301 => "TLS 1.0",
            _ => $"0x{negotiatedVersion:x4}"
        };

        string verCode = Ja4VersionCode(negotiatedVersion);
        int eCnt = Math.Min(99, extensions.Count);
        string alpnCode = AlpnPair(selectedAlpnBytes);
        string extHash = extensions.Count == 0
            ? "000000000000"
            : Sha256Prefix12(string.Join(",", extensions.Select(e => e.ToString("x4"))));
        ja4s = $"t{verCode}{eCnt:D2}{alpnCode}_{cipher:x4}_{extHash}";
        return true;
    }

    /// <summary>Builds a valid RFC 8446 TLS 1.3 ClientHello offering <c>X25519MLKEM768</c>
    /// (<c>0x11ec</c>) alongside classic <c>x25519</c> (<c>0x001d</c>) and <c>secp256r1</c>
    /// (<c>0x0017</c>). Uses in-box .NET 10 <see cref="MLKem"/> when available on this OS, or
    /// offers <c>0x11ec</c> in <c>supported_groups</c> with a valid X25519 share so a PQ-preferring
    /// server responds with <c>HelloRetryRequest(0x11ec)</c>.</summary>
    public static byte[] BuildPostQuantumClientHello(string sniHost, bool includeHybridKeyShare = true)
    {
        var ext = new MemoryStream();

        // 0x0000 SNI (skip for literal IP addresses per RFC 6066; Punycode IDN hosts)
        string cleanSni = sniHost.Trim().Trim('[', ']');
        if (!string.IsNullOrWhiteSpace(cleanSni) && !IPAddress.TryParse(cleanSni, out _))
        {
            string asciiHost = cleanSni;
            try { asciiHost = new System.Globalization.IdnMapping().GetAscii(cleanSni); } catch { }
            byte[] hostBytes = Encoding.ASCII.GetBytes(asciiHost);
            if (hostBytes.Length is > 0 and <= 255)
            {
                var sni = new MemoryStream();
                WriteUInt16(sni, (ushort)(hostBytes.Length + 3));
                sni.WriteByte(0x00); // host_name
                WriteUInt16(sni, (ushort)hostBytes.Length);
                sni.Write(hostBytes);
                WriteExtension(ext, 0x0000, sni.ToArray());
            }
        }

        // 0x002b supported_versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303)
        WriteExtension(ext, 0x002b, [0x04, 0x03, 0x04, 0x03, 0x03]);

        // 0x000a supported_groups: X25519MLKEM768 (0x11ec), x25519 (0x001d), secp256r1 (0x0017)
        WriteExtension(ext, 0x000a, [0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17]);

        // 0x000d signature_algorithms
        WriteExtension(ext, 0x000d,
        [
            0x00, 0x0c,
            0x04, 0x03, // ecdsa_secp256r1_sha256
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x04, 0x01, // rsa_pkcs1_sha256
            0x05, 0x03, // ecdsa_secp384r1_sha384
            0x08, 0x05, // rsa_pss_rsae_sha384
            0x08, 0x06  // rsa_pss_rsae_sha512
        ]);

        // 0x0033 key_share: when OS ML-KEM-768 is available, send the 1216-byte X25519MLKEM768 share
        // + 32-byte x25519 fallback. When OS ML-KEM-768 is unavailable, send an empty client_shares
        // list (RFC 8446 §4.2.8) so PQ-capable servers authoritatively reply with HelloRetryRequest(0x11ec)
        // instead of silently avoiding HRR via a classical x25519 share.
        var shares = new MemoryStream();
        if (includeHybridKeyShare)
        {
            byte[]? mlkemPub = TryGenerateMlKem768EncapsulationKey();
            if (mlkemPub is { Length: 1184 })
            {
                byte[] x25519Pub = new byte[32];
                RandomNumberGenerator.Fill(x25519Pub);
                x25519Pub[31] &= 0x7f;

                WriteUInt16(shares, GroupX25519MLKEM768);
                WriteUInt16(shares, (ushort)(mlkemPub.Length + x25519Pub.Length));
                shares.Write(mlkemPub);
                shares.Write(x25519Pub);

                WriteUInt16(shares, GroupX25519);
                WriteUInt16(shares, (ushort)x25519Pub.Length);
                shares.Write(x25519Pub);
            }
        }

        byte[] shareBytes = shares.ToArray();
        var ksExt = new MemoryStream();
        WriteUInt16(ksExt, (ushort)shareBytes.Length);
        ksExt.Write(shareBytes);
        WriteExtension(ext, 0x0033, ksExt.ToArray());

        // 0x002d psk_key_exchange_modes: psk_dhe_ke (1)
        WriteExtension(ext, 0x002d, [0x01, 0x01]);

        byte[] extBytes = ext.ToArray();

        // ClientHello body
        var ch = new MemoryStream();
        WriteUInt16(ch, 0x0303); // legacy_version TLS 1.2
        byte[] random = new byte[32];
        RandomNumberGenerator.Fill(random);
        ch.Write(random);
        ch.WriteByte(32); // legacy_session_id (32 bytes for TLS 1.3 middlebox compatibility)
        byte[] sid = new byte[32];
        RandomNumberGenerator.Fill(sid);
        ch.Write(sid);

        // Cipher suites: TLS 1.3 suites + TLS 1.2 fallback
        byte[] suites =
        [
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0x13, 0x02, // TLS_AES_256_GCM_SHA384
            0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
            0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xc0, 0x2b  // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        ];
        WriteUInt16(ch, (ushort)suites.Length);
        ch.Write(suites);
        ch.Write([0x01, 0x00]); // legacy_compression_methods: null
        WriteUInt16(ch, (ushort)extBytes.Length);
        ch.Write(extBytes);

        byte[] chBytes = ch.ToArray();
        var hs = new MemoryStream();
        hs.WriteByte(0x01); // HandshakeType.ClientHello
        hs.WriteByte((byte)((chBytes.Length >> 16) & 0xff));
        hs.WriteByte((byte)((chBytes.Length >> 8) & 0xff));
        hs.WriteByte((byte)(chBytes.Length & 0xff));
        hs.Write(chBytes);
        byte[] hsBytes = hs.ToArray();

        // TLS record framing (record version 0x0301 for compatibility)
        var rec = new MemoryStream();
        rec.WriteByte(0x16); // ContentType.Handshake
        WriteUInt16(rec, 0x0301);
        WriteUInt16(rec, (ushort)hsBytes.Length);
        rec.Write(hsBytes);
        return rec.ToArray();
    }

    /// <summary>Opens a raw TCP socket, sends a TLS 1.3 ClientHello offering <c>X25519MLKEM768</c>
    /// (<c>0x11ec</c>), reads the reassembled ServerHello / HelloRetryRequest, and reports whether
    /// the server negotiated Post-Quantum key exchange.</summary>
    public static async Task<PostQuantumProbeResult> ProbePostQuantumAsync(
        string host,
        int port,
        string? sni,
        TransportOptions transport,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        string cleanHost = host.Trim().Trim('[', ']');
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            await using var stream = await ConnectionDialer.DialAsync(
                transport with { Proxy = ProxyMode.None }, new DnsEndPoint(cleanHost, port), limit.Token).ConfigureAwait(false);
            byte[] clientHello = BuildPostQuantumClientHello((sni ?? cleanHost).Trim().Trim('[', ']'), includeHybridKeyShare: true);
            await stream.WriteAsync(clientHello, limit.Token).ConfigureAwait(false);
            await stream.FlushAsync(limit.Token).ConfigureAwait(false);

            using var received = new MemoryStream();
            byte[] buf = new byte[4096];
            while (received.Length < 16 * 1024)
            {
                int n = await stream.ReadAsync(buf, limit.Token).ConfigureAwait(false);
                if (n <= 0) break;
                received.Write(buf, 0, n);
                byte[] snapshot = received.ToArray();
                if (TryExtractHandshakeMessage(snapshot, 0x02, out var shBody))
                {
                    if (!ParseServerHello(shBody, out var ja4s, out _, out var ver, out _, out var selGroup, out bool hrr))
                    {
                        return new PostQuantumProbeResult
                        {
                            Probed = true,
                            Supported = false,
                            Detail = "Received malformed or truncated TLS ServerHello in response to X25519MLKEM768 ClientHello."
                        };
                    }
                    bool pq = selGroup == GroupX25519MLKEM768;
                    string groupName = GroupName(selGroup);
                    string detail = pq
                        ? (hrr
                            ? $"Server requested X25519MLKEM768 (0x11ec) via HelloRetryRequest ({ver})."
                            : $"Server negotiated X25519MLKEM768 (0x11ec) hybrid post-quantum key exchange ({ver}).")
                        : $"Server selected classic key exchange {groupName} ({ver}); X25519MLKEM768 (0x11ec) was not negotiated.";
                    return new PostQuantumProbeResult
                    {
                        Probed = true,
                        Supported = pq,
                        ViaHelloRetryRequest = pq && hrr,
                        SelectedGroup = groupName,
                        ServerJa4S = ja4s,
                        Detail = detail
                    };
                }
                // Stop immediately if any TLS Alert record (0x15) appeared in the stream.
                if (TryFindAlert(snapshot, out byte alertDesc))
                {
                    return new PostQuantumProbeResult
                    {
                        Probed = true,
                        Supported = false,
                        Detail = $"Server sent TLS alert ({alertDesc}) in response to X25519MLKEM768 ClientHello."
                    };
                }
            }
            return new PostQuantumProbeResult
            {
                Probed = true,
                Supported = false,
                Detail = "No TLS ServerHello received before connection closed."
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new PostQuantumProbeResult
            {
                Probed = false,
                Supported = false,
                Detail = "Post-quantum probe failed: " + ex.Message
            };
        }
    }

    private static bool TryFindAlert(ReadOnlySpan<byte> records, out byte alertDescription)
    {
        alertDescription = 0;
        int pos = 0;
        while (pos + 5 <= records.Length)
        {
            byte ct = records[pos];
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(records.Slice(pos + 3, 2));
            pos += 5;
            if (ct == 0x15 && len >= 2 && pos + 2 <= records.Length)
            {
                alertDescription = records[pos + 1];
                return true;
            }
            if (pos + len > records.Length) break;
            pos += len;
        }
        return false;
    }

    public static (bool Suspected, string? Confidence, IReadOnlyList<string> Reasons) DetectMiddlebox(
        IReadOnlyList<TlsCertificateInfo>? chain,
        bool serverTrusted,
        string? trustProblem,
        IReadOnlyList<string>? offeredAlpn,
        string? selectedAlpn,
        string? serverVersion)
    {
        var reasons = new List<string>();
        bool vendorMatch = false;
        if (chain is { Count: > 0 })
        {
            // Match known TLS inspection vendors ONLY against issuers (and CA cert subjects at index > 0),
            // never against the leaf certificate's Subject (so legitimate vendor sites like fortinet.com
            // or zscaler.com never trigger false positives).
            for (int i = 0; i < chain.Count; i++)
            {
                var cert = chain[i];
                string target = i == 0 ? cert.Issuer : (cert.Issuer + " " + cert.Subject);
                string lowered = target.ToLowerInvariant();
                foreach (var vendor in KnownMiddleboxVendors)
                {
                    if (lowered.Contains(vendor, StringComparison.Ordinal))
                    {
                        vendorMatch = true;
                        string matchedField = !string.IsNullOrEmpty(cert.Issuer) && cert.Issuer.Contains(vendor, StringComparison.OrdinalIgnoreCase)
                            ? cert.Issuer
                            : cert.Subject;
                        reasons.Add($"Certificate chain matches known TLS inspection vendor/proxy CA ('{vendor}' in '{matchedField}').");
                        break;
                    }
                }
                if (vendorMatch) break;
            }
            if (!serverTrusted && !string.IsNullOrWhiteSpace(trustProblem))
                reasons.Add($"Server chain failed OS trust validation ({trustProblem}).");
        }

        if (offeredAlpn is { Count: > 0 } && offeredAlpn.Contains("h2", StringComparer.OrdinalIgnoreCase) &&
            string.Equals(selectedAlpn, "http/1.1", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(serverVersion, "TLS 1.2", StringComparison.Ordinal))
        {
            reasons.Add("ALPN downgraded to http/1.1 on TLS 1.2 despite h2 offer (common on TLS-inspecting proxies).");
        }

        if (vendorMatch)
            return (true, reasons.Count > 1 ? "high" : "medium", reasons);
        if (reasons.Count >= 2)
            return (true, "low", reasons);
        return (false, null, Array.Empty<string>());
    }

    private static byte[]? TryGenerateMlKem768EncapsulationKey()
    {
        try
        {
            if (!MLKem.IsSupported) return null;
            using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            return key.ExportEncapsulationKey();
        }
        catch
        {
            return null;
        }
    }

    private static string GroupName(ushort? g) => g switch
    {
        GroupX25519MLKEM768 => "X25519MLKEM768 (0x11ec)",
        GroupX25519 => "x25519 (0x001d)",
        GroupSecp256r1 => "secp256r1 (0x0017)",
        0x0018 => "secp384r1 (0x0018)",
        0x0019 => "secp521r1 (0x0019)",
        null => "(none / TLS 1.2)",
        var x => $"0x{x:x4}"
    };

    private static string Ja4VersionCode(ushort version) => version switch
    {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00"
    };

    /// <summary>FoxIO JA4 / JA4S ALPN two-char encoding: first and last ASCII alphanumeric characters,
    /// or when either endpoint byte is non-alphanumeric (including GREASE / binary ALPN), the first hex
    /// character of the first byte and the second hex character of the last byte.</summary>
    private static string AlpnPair(byte[]? alpn)
    {
        if (alpn is null || alpn.Length == 0) return "00";
        byte first = alpn[0];
        byte last = alpn[^1];
        if (IsAsciiAlphaNum(first) && IsAsciiAlphaNum(last))
            return $"{(char)first}{(char)last}";
        const string Hex = "0123456789abcdef";
        return $"{Hex[first >> 4]}{Hex[last & 0x0f]}";
    }

    private static bool IsAsciiAlphaNum(byte b) =>
        b is (>= (byte)'0' and <= (byte)'9') or (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'a' and <= (byte)'z');

    private static string Sha256Prefix12(string input) =>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(input)))[..12].ToLowerInvariant();

    private static void WriteUInt16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)(v & 0xff));
    }

    private static void WriteExtension(Stream s, ushort type, ReadOnlySpan<byte> data)
    {
        WriteUInt16(s, type);
        WriteUInt16(s, (ushort)data.Length);
        s.Write(data);
    }
}
