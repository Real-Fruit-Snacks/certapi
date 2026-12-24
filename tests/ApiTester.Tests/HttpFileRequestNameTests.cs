using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The name an imported <c>.http</c> request gets when the file gives it none.</summary>
public class HttpFileRequestNameTests
{
    [Theory]
    [InlineData("https://api.example.com/v1/items?api_key=SEKRET&x=1", "GET /v1/items")]
    [InlineData("https://api.example.com/v1/items", "GET /v1/items")]
    [InlineData("https://api.example.com/?api_key=SEKRET", "GET /")]
    [InlineData("https://api.example.com?api_key=SEKRET", "GET /")]
    [InlineData("{{host}}/v1/items?api_key=SEKRET", "GET {{host}}/v1/items")]
    public void An_unnamed_request_is_named_after_its_path_without_the_query(string url, string name)
    {
        var request = Assert.Single(HttpFileImporter.Parse($"GET {url}\n").Requests);

        Assert.Equal(name, request.Name);
        Assert.EndsWith(url[Math.Max(0, url.IndexOf('?'))..], url.Contains('?') ? request.Url : url);   // the query itself is still sent
    }

    [Fact]
    public void A_name_the_file_gives_is_kept_as_it_is() =>
        Assert.Equal("Items?", Assert.Single(HttpFileImporter.Parse("### Items?\nGET https://h/v1?x=1\n").Requests).Name);
}
