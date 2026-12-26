using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A token is not lost because its endpoint calls the charset something .NET does not know.</summary>
public class TokenAnswerCharsetTests
{
    private static readonly TransportOptions Direct = new() { Proxy = ProxyMode.None };

    private static Peer Answering(string type, Func<string, byte[]> body, string status = "200 OK") => new(async (stream, ct) =>
    {
        string head = await HeadAsync(stream, ct);
        byte[] answer = body(head[..head.IndexOf('\r')]);
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nContent-Type: {type}\r\nContent-Length: {answer.Length}\r\nConnection: close\r\n\r\n"), ct);
        await stream.WriteAsync(answer, ct);
    });

    [Theory]
    [InlineData("application/json; charset=utf8")]
    [InlineData("application/json; charset=\"utf-8\"")]
    [InlineData("application/json; charset=UTF_8")]
    [InlineData("application/json; charset=none")]
    [InlineData("application/json; charset=")]
    [InlineData("application/json")]
    public async Task A_token(string type)
    {
        using var endpoint = Answering(type, _ => [.. Encoding.UTF8.Preamble, .. """{"access_token":"SYNTH","scope":"café"}"""u8]);
        var result = await OAuthClient.RequestTokenAsync(new OAuthRequest { Grant = OAuthGrant.ClientCredentials, TokenEndpoint = endpoint.Http(), ClientId = "c", ClientSecret = "s" }, transport: Direct);

        Assert.True(result.Success, result.Error);
        Assert.Equal("SYNTH", result.AccessToken);
        Assert.Equal("café", result.Scope);
    }

    [Fact]
    public async Task An_error_in_the_charset_it_names()
    {
        using var endpoint = Answering("application/json; charset=iso-8859-1", _ => Encoding.Latin1.GetBytes("""{"error":"invalid_client","error_description":"refusé"}"""), "401 Unauthorized");
        var result = await OAuthClient.RequestTokenAsync(new OAuthRequest { Grant = OAuthGrant.ClientCredentials, TokenEndpoint = endpoint.Http(), ClientId = "c", ClientSecret = "s" }, transport: Direct);

        Assert.False(result.Success);
        Assert.Equal("refusé", result.ErrorDescription);
    }

    [Fact]
    public async Task A_device_code()
    {
        using var endpoint = Answering("application/json; charset=utf8", line => Encoding.UTF8.GetBytes(line.Contains("/device")
            ? """{"device_code":"d","user_code":"ABCD","verification_uri":"https://a.example/device","expires_in":60}""" : """{"access_token":"SYNTH"}"""));
        string? code = null;
        var result = await OAuthClient.RequestDeviceTokenAsync(
            new OAuthRequest { Grant = OAuthGrant.DeviceCode, DeviceAuthorizationEndpoint = endpoint.Http() + "device", TokenEndpoint = endpoint.Http() + "token", ClientId = "c" },
            prompt => code = prompt.UserCode, transport: Direct, delay: (_, _) => Task.CompletedTask);

        Assert.Equal("ABCD", code);
        Assert.Equal("SYNTH", result.AccessToken);
    }
}
