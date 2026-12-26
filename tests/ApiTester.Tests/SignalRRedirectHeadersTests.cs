namespace ApiTester.Tests;

/// <summary>A hub that sends its clients to another address: what was given for the hub stays with it.</summary>
public sealed class SignalRRedirectHeadersTests
{
    [Fact]
    public async Task Credentials_do_not_follow_to_another_origin()
    {
        await using var hosted = new RawHttpServer(_ => RawHttpServer.Response(500, "No"));
        await using var hub = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", $$"""{"url":"{{hosted.BaseUrl}}/hub"}""", "Content-Type: application/json"));

        StreamsKit.Run(5, "signalr", hub.BaseUrl + "/hub", "--count", "1", "-H", "X-Api-Key: synth-one", "-H", "X-Auth-Token: synth-two",
            "-H", "Authorization: Bearer synth-three", "-H", "X-Plain: yes");

        var first = Assert.Single(hub.Requests);
        Assert.Equal("synth-one", first.Header("X-Api-Key"));
        var second = Assert.Single(hosted.Requests);
        Assert.Equal("yes", second.Header("X-Plain"));
        Assert.Null(second.Header("X-Api-Key"));
        Assert.Null(second.Header("X-Auth-Token"));
        Assert.Null(second.Header("Authorization"));
    }
}
