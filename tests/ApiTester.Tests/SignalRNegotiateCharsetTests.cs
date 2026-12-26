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
}
