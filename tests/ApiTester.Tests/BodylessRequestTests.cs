using System.Net.Http;
using System.Text;
using ApiTester.Core;
using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A request without a body goes out once when the server closes the connection without an
/// answer, whatever its method may do.</summary>
public class BodylessRequestTests
{
    private static async Task<(string Error, List<string> Heads)> SendToOneThatNeverAnswers(string method)
    {
        var heads = new List<string>();
        using var server = new Peer(async (stream, ct) =>
        {
            string head = await HeadAsync(stream, ct);
            lock (heads) heads.Add(head);
        });
        using var client = new ApiClient();
        var response = await client.SendAsync(new ApiRequest { Method = new HttpMethod(method), Url = server.Http() }, null,
            new TransportOptions { Proxy = ProxyMode.None });
        lock (heads) return (response.Error?.Message ?? "", heads.ToList());
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    [InlineData("PUT")]
    [InlineData("PURGE")]
    public async Task A_request_that_may_change_something_is_sent_once(string method)
    {
        var (error, heads) = await SendToOneThatNeverAnswers(method);
        Assert.NotEqual("", error);
        Assert.Equal("0", Header(Assert.Single(heads), "Content-Length"));
    }

    [Fact]
    public async Task A_get_gets_no_body()
    {
        var (_, heads) = await SendToOneThatNeverAnswers("GET");
        Assert.All(heads, head => Assert.Null(Header(head, "Content-Length")));
    }
}
