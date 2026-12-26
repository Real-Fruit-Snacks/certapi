using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>certapi twin replays a recorded event stream with the status it was recorded with.</summary>
public class TwinEventStreamStatusTests
{
    [Theory]
    [InlineData(503, "Busy", 503, "Busy")]
    [InlineData(503, null, 503, "Service Unavailable")]
    [InlineData(200, "OK", 200, "OK")]
    [InlineData(0, null, 200, "OK")]
    [InlineData(401, "No\r\nX-Injected: 1", 401, "No??X-Injected: 1")]
    public async Task The_recorded_status_and_reason_are_answered(int recorded, string? reason, int status, string expected)
    {
        var engine = new DigitalTwinEngine();
        engine.LoadCassette(new CassetteDocument
        {
            Entries =
            {
                new CassetteEntry
                {
                    Protocol = "sse", Method = "GET", Url = "https://a.test/events", StatusCode = recorded, StatusText = reason,
                    ResponseContentType = "text/event-stream", ResponseBody = "data: one\n\n",
                }
            }
        });
        await using var twin = new DigitalTwinServer(engine);
        twin.Start();
        using var client = new HttpClient();
        using var answer = await client.GetAsync(twin.BaseUrl + "/events");
        Assert.Equal(status, (int)answer.StatusCode);
        Assert.Equal(expected, answer.ReasonPhrase);
        Assert.False(answer.Headers.Contains("X-Injected"));
        Assert.Equal("data: one\n\n", await answer.Content.ReadAsStringAsync());
    }
}
