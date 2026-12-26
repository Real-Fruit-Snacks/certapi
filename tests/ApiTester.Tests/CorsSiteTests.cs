using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Whose cookies a request carries: `certapi cors` follows a browser in what counts as another site
/// and in what a redirect takes along.</summary>
public class CorsSiteTests
{
    [Theory]
    [InlineData("https://shop.co.uk", "https://bank.co.uk/", false)]
    [InlineData("https://www.shop.co.uk", "https://api.shop.co.uk/", true)]
    [InlineData("https://alice.github.io", "https://bob.github.io/", false)]
    [InlineData("https://www.alice.github.io", "https://alice.github.io/", true)]
    [InlineData("https://a.com.au", "https://b.com.au/", false)]
    [InlineData("https://a.s3.amazonaws.com", "https://b.s3.amazonaws.com/", false)]
    [InlineData("https://a.blob.core.windows.net", "https://b.blob.core.windows.net/", false)]
    [InlineData("https://A.Azurewebsites.net.", "https://b.azurewebsites.net/", false)]
    [InlineData("https://app.example.com", "https://api.example.com/", true)]
    [InlineData("https://app.example.de", "https://example.de/", true)]
    [InlineData("https://a.x.io", "https://b.x.io/", true)]
    [InlineData("https://com.example.org", "https://net.example.org/", true)]
    [InlineData("https://co.uk", "https://co.uk/", true)]
    [InlineData("https://example.com", "https://example.org/", false)]
    [InlineData("http://app.example.com", "https://api.example.com/", false)]
    [InlineData("http://10.0.0.1", "http://10.0.0.2/", false)]
    [InlineData("http://localhost:3000", "http://localhost:5000/", true)]
    public void Names_under_a_shared_suffix_are_sites_of_their_own(string origin, string target, bool same)
    {
        Assert.Equal(same, CorsRules.IsSameSite(origin, target));
        Assert.Equal(same, CorsRules.IsSameSite(target.TrimEnd('/'), origin + "/"));
    }

    [Theory]
    [InlineData("https://other.test/end", false)]
    [InlineData("https://api.test:8443/end", false)]
    [InlineData("https://api.test/end", true)]
    [InlineData("/end", true)]
    public async Task A_cookie_stays_with_the_host_it_was_given_for(string location, bool kept)
    {
        var sent = new List<ApiRequest>();
        Task<ApiResponse> Send(ApiRequest r)
        {
            sent.Add(r);
            string origin = r.Headers.Last(h => h.Key == "Origin").Value;
            KeyValuePair<string, string>[] allow = [new("Access-Control-Allow-Origin", origin), new("Access-Control-Allow-Credentials", "true"),
                new("Access-Control-Allow-Headers", "authorization, x-trace"), new("Location", location)];
            return Task.FromResult(new ApiResponse { StatusCode = r.Method != HttpMethod.Options && sent.Count(s => s.Method != HttpMethod.Options) == 1 ? 302 : 200, Headers = allow });
        }
        var request = new CorsRequest("https://app.test", "GET",
            [new("Cookie", "session=SECRET"), new("Authorization", "Bearer SECRET"), new("X-Trace", "1")], Credentials: true);

        await CorsProbe.RunAsync("https://api.test/start", request, null, null, null, Send, TimeSpan.FromSeconds(5), 5);

        var gets = sent.Where(r => r.Method != HttpMethod.Options).ToList();
        Assert.Equal(2, gets.Count);
        Assert.Contains(gets[0].Headers, h => h.Key == "Cookie" && h.Value == "session=SECRET");
        Assert.Equal(kept ? 2 : 0, gets[1].Headers.Count(h => h.Value.Contains("SECRET")));
        Assert.Contains(gets[1].Headers, h => h.Key == "X-Trace");
    }
}
