using System.IO;
using System.Net.Security;
using System.Text;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The plain-text part of <c>certapi tls --starttls</c>: replies of more than one line, and
/// answers that arrive in pieces.</summary>
public class StartTlsRepliesTests
{
    /// <summary>Gives what a server says, at most <paramref name="atOnce"/> bytes for each read, and
    /// keeps what it is told.</summary>
    private sealed class Script(byte[] says, int atOnce) : Stream
    {
        private int _at;
        public readonly MemoryStream Told = new();
        public bool ReadAll => _at == says.Length;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            int n = Math.Min(Math.Min(buffer.Length, atOnce), says.Length - _at);
            says.AsSpan(_at, n).CopyTo(buffer.Span);
            _at += n;
            return new(n);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => Told.WriteAsync(buffer, ct);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Told.Write(buffer, offset, count);
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    }

    private static async Task<Script> Upgrade(StartTls protocol, byte[] says, int atOnce = int.MaxValue)
    {
        var server = new Script(says, atOnce);
        await TlsProbe.UpgradeAsync(server, protocol, "h", CancellationToken.None);
        Assert.True(server.ReadAll);   // what is left would be taken for the start of the handshake
        return server;
    }

    private static byte[] Lines(params string[] lines) => Encoding.ASCII.GetBytes(string.Join("\r\n", lines) + "\r\n");

    [Fact]
    public async Task Every_smtp_reply_can_have_several_lines()
    {
        var server = await Upgrade(StartTls.Smtp, Lines("220-mail.example ESMTP hi", "220 ready", "250-mail.example", "250-STARTTLS", "250 OK", "220-go", "220 on"));
        Assert.Equal("EHLO certapi\r\nSTARTTLS\r\n", Encoding.ASCII.GetString(server.Told.ToArray()));
        await Upgrade(StartTls.Smtp, Lines("220 ready", "250 OK", "220"));
    }

    [Fact]
    public async Task An_ftp_banner_can_hold_any_text_between_its_first_and_last_line()
    {
        await Upgrade(StartTls.Ftp, Lines("220-Welcome", " 220 users", "", "Please - no uploads", "530-x", "220 Ready", "234-AUTH", "234 ok"));
        var refused = await Assert.ThrowsAsync<IOException>(() => Upgrade(StartTls.Ftp, Lines("421-Too many users", "try later", "421 Closing")));
        Assert.Contains("got: 421 Closing", refused.Message);
    }

    // messageID 1, ExtendedResponse with the result code, an empty matchedDN and an empty diagnosticMessage.
    private static byte[] LdapAnswer(byte result) => [0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, result, 0x04, 0x00, 0x04, 0x00];
    // The same as Active Directory writes it: every length in four bytes.
    private static byte[] LongLdapAnswer(byte result) =>
        [0x30, 0x84, 0, 0, 0, 0x10, 0x02, 0x01, 0x01, 0x78, 0x84, 0, 0, 0, 0x07, 0x0A, 0x01, result, 0x04, 0x00, 0x04, 0x00];

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(5)]
    [InlineData(1)]
    public async Task An_ldap_answer_is_read_whole_and_with_either_form_of_length(int atOnce)
    {
        await Upgrade(StartTls.Ldap, LdapAnswer(0), atOnce);
        await Upgrade(StartTls.Ldap, LongLdapAnswer(0), atOnce);
        foreach (byte[] refusal in new[] { LdapAnswer(2), LongLdapAnswer(52), [0x30, 0x03, 0x02, 0x01, 0x01] })
            Assert.Contains("refused StartTLS", (await Assert.ThrowsAsync<IOException>(() => Upgrade(StartTls.Ldap, refusal, atOnce))).Message);
    }

    [Fact]
    public void A_mail_server_that_greets_with_two_lines_shows_its_certificate()
    {
        using var certificate = StreamsKit.ServerCertificate();
        using var server = new StreamsKit.Peer(async (stream, ct) =>
        {
            async Task Say(string text) => await stream.WriteAsync(Encoding.ASCII.GetBytes(text), ct);
            async Task Hear()
            {
                var one = new byte[1];
                while (await stream.ReadAsync(one, ct) == 1 && one[0] != '\n') { }
            }
            await Say("220-mail.example ESMTP hi\r\n220 ready\r\n");
            await Hear();
            await Say("250-mail.example\r\n250 STARTTLS\r\n");
            await Hear();
            await Say("220 go\r\n");
            using var tls = new SslStream(stream);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
            await StreamsKit.DrainAsync(tls, ct);
        });
        var (code, text, err) = StreamsKit.Run(5, "tls", $"127.0.0.1:{server.Port}", "--starttls", "smtp");
        Assert.True(code == ExitCodes.Ok, text + err);
        Assert.Contains("CN=127.0.0.1", text);
    }
}
