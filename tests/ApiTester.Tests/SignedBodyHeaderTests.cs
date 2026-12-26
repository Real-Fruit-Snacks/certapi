using System.Net.Http;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>--hmac-set can set a header that belongs to the body, such as Content-MD5.</summary>
public class SignedBodyHeaderTests
{
    private static HmacOptions Setting(params string[] headers)
    {
        var settings = new HmacSettings { StringToSign = "{method}" };
        settings.AlsoSend.AddRange(headers);
        return new(settings, "SYNTH");
    }

    [Theory]
    [InlineData("hello", "XUFAKrxLKna5cZ2REBfFkg==")]
    [InlineData(null, "1B2M2Y8AsgTpgAmY7PhCfg==")]   // of no bytes at all
    public async Task Content_MD5(string? body, string md5)
    {
        using var message = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, "http://127.0.0.1/x");
        if (body is not null) message.Content = new StringContent(body);
        await HmacSigner.SignAsync(message, Setting("Content-MD5: {bodyMd5Base64}", "X-Body: {bodyMd5Base64}"), DateTimeOffset.UnixEpoch);

        Assert.Equal([md5], message.Content!.Headers.NonValidated["Content-MD5"]);
        Assert.Equal([md5], message.Headers.GetValues("X-Body"));
    }

    [Fact]
    public async Task What_was_there_is_replaced_not_added_to()
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1/x") { Content = new StringContent("hello") };
        message.Headers.TryAddWithoutValidation("X-Date", "old");
        message.Content.Headers.TryAddWithoutValidation("Content-MD5", "old");
        await HmacSigner.SignAsync(message, Setting("Content-MD5: new", "X-Date: new"), DateTimeOffset.UnixEpoch);

        Assert.Equal(["new"], message.Content.Headers.NonValidated["Content-MD5"]);
        Assert.Equal(["new"], message.Headers.GetValues("X-Date"));
    }

    [Fact]
    public void Send_sends_it()
    {
        string head = "";
        using var site = new Peer(async (stream, ct) =>
        {
            head = await HeadAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(), ct);
        });
        var (code, _, error) = Run(20, "send", site.Http(), "-d", "hello", "--hmac", "SYNTH", "--hmac-sign", "{method}", "--hmac-set", "Content-MD5: {bodyMd5Base64}");
        Assert.True(code == 0, error);
        Assert.Equal("XUFAKrxLKna5cZ2REBfFkg==", Header(head, "Content-MD5"));
    }
}
