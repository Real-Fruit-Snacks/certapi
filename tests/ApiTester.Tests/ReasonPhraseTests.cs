using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The words after the status are the server's own and are printed next to it.</summary>
public class ReasonPhraseTests
{
    [Theory]
    [InlineData("OK\u001b]0;owned\u0007\u001b[2J", "OK?]0;owned??[2J")]
    [InlineData("a\tb\u009b1mc", "a?b?1mc")]
    [InlineData("Nicht gefunden: \u00fcber", "Nicht gefunden: \u00fcber")]
    [InlineData("", "")]
    [InlineData(null, null)]
    public void Control_characters_do_not_stay_in_it(string? said, string? kept) =>
        Assert.Equal(kept, new ApiResponse { StatusCode = 200, ReasonPhrase = said }.ReasonPhrase);

    [Fact]
    public async Task What_a_server_sent_is_cleaned_wherever_it_is_shown()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK\u001b]0;owned\u0007\u001b[2J"));
        using var client = new ApiClient();

        var response = await client.SendAsync(new ApiRequest { Method = HttpMethod.Get, Url = server.BaseUrl + "/" },
            null, new TransportOptions { Proxy = ProxyMode.None });

        Assert.Equal("OK?]0;owned??[2J", response.ReasonPhrase);
        string line = BatchRunner.FormatResultText(new BatchResult { Ok = true, StatusCode = 200, ReasonPhrase = response.ReasonPhrase });
        Assert.DoesNotContain(line, char.IsControl);
    }
}
