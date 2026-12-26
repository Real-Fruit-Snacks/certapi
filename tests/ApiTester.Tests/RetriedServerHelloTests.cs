using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The JA4S fingerprint is of the ServerHello that counts, also when the server first asked for another
/// ClientHello (HelloRetryRequest) and sent a ChangeCipherSpec after it, as TLS 1.3 servers do.</summary>
public class RetriedServerHelloTests
{
    private static readonly byte[] Retry = Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
    private static readonly byte[] ChangeCipherSpec = [0x14, 3, 3, 0, 1, 1];
    private static readonly byte[] Encrypted = [0x17, 3, 3, 0, 4, 1, 2, 3, 4];

    private static byte[] Record(params byte[][] messages)
    {
        byte[] all = messages.SelectMany(m => m).ToArray();
        return [0x16, 3, 3, (byte)(all.Length >> 8), (byte)all.Length, .. all];
    }

    private static byte[] Hello(byte[] random, byte cipher)
    {
        byte[] body = [3, 3, .. random, 0, 0x13, cipher, 0, 0, 0];
        return [2, 0, 0, (byte)body.Length, .. body];
    }

    private static readonly byte[] Asked = Hello(Retry, 1), Final = Hello(new byte[32], 2);

    private static byte Cipher(params byte[][] records)
    {
        Assert.True(TlsWireFingerprint.TryExtractHandshakeMessage(records.SelectMany(r => r).ToArray(), 2, out var body));
        return body[36];
    }

    [Fact]
    public void The_last_one_counts()
    {
        Assert.Equal(2, Cipher(Record(Asked), ChangeCipherSpec, Record(Final), Encrypted));
        Assert.Equal(2, Cipher(Record(Asked), Record(Final), ChangeCipherSpec, Encrypted));
        Assert.Equal(2, Cipher(Record(Final), ChangeCipherSpec, Encrypted));
        // In two records.
        byte[] whole = Record(Final);
        Assert.Equal(2, Cipher(Record(Asked[..20]), Record(Asked[20..]), ChangeCipherSpec, whole));
    }

    [Fact]
    public void A_capture_that_ends_after_the_request_has_only_that()
    {
        Assert.Equal(1, Cipher(Record(Asked)));
        Assert.Equal(1, Cipher(Record(Asked), ChangeCipherSpec));
        Assert.Equal(1, Cipher(Record(Asked), ChangeCipherSpec, [0x15, 3, 3, 0, 2, 2, 40]));
    }

    [Fact]
    public void After_any_other_ChangeCipherSpec_the_records_are_encrypted()
    {
        // TLS 1.2: what follows is no message, even where it looks like one.
        Assert.False(TlsWireFingerprint.TryExtractHandshakeMessage((byte[])[.. ChangeCipherSpec, .. Record(Final)], 2, out _));
        byte[] certificate = [11, 0, 0, 3, 0, 0, 0];
        Assert.False(TlsWireFingerprint.TryExtractHandshakeMessage((byte[])[.. Record(certificate), .. ChangeCipherSpec, .. Record(Final)], 2, out _));
    }
}
