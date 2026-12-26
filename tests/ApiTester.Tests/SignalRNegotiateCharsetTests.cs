namespace ApiTester.Tests;

/// <summary>A hub whose answer names its charset in a way .NET does not know (<c>utf8</c>) is understood all the same.</summary>
public sealed class SignalRNegotiateCharsetTests
{
    [Theory]
    [InlineData("application/json; charset=utf8")]
    [InlineData("application/json; charset=\"no such thing\"")]
    [InlineData("application/json; charset=utf-8")]
    public async Task The_negotiate_answer_is_read_whatever_its_charset_is_called(string contentType)
    {
        await using var hosted = new RawHttpServer(_ => RawHttpServer.Response(500, "No"));
        await using var hub = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", $$"""{"url":"{{hosted.BaseUrl}}/hub"}""", "Content-Type: " + contentType));

        StreamsKit.Run(5, "signalr", hub.BaseUrl + "/hub", "--count", "1");

        // The address to go on with stands in the answer.
        Assert.Single(hosted.Requests);
    }

    [Theory]
    [InlineData("utf-16", "application/json")]
    [InlineData("utf-32", "application/json; charset=utf-32")]
    public async Task And_in_a_wide_charset(string encoding, string contentType)
    {
        await using var hosted = new RawHttpServer(_ => RawHttpServer.Response(500, "No"));
        var charset = System.Text.Encoding.GetEncoding(encoding);
        byte[] answer = [.. charset.GetPreamble(), .. charset.GetBytes($$"""{"url":"{{hosted.BaseUrl}}/hub"}""")];
        using var hub = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Length: {answer.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(answer, ct);
        });

        StreamsKit.Run(5, "signalr", hub.Http() + "hub", "--count", "1");

        Assert.Single(hosted.Requests);
    }
}
