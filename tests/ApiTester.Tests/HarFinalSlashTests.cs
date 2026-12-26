using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A recorded path stays as it was requested: /items/ and /items are two addresses, and a server may
/// know only one of them.</summary>
public class HarFinalSlashTests
{
    private static ParsedCollection Recorded(params string[] paths)
    {
        var har = new Har();
        foreach (string path in paths)
            har.Log.Entries.Add(new HarEntry { Request = new HarRequest { Method = "GET", Url = "https://a.example" + path }, Response = new HarResponse { Status = 200 } });
        return HarToCollection.Group(har);
    }

    private static IEnumerable<string> Names(ParsedCollection collection) => collection.Requests.Select(r => r.Name ?? "");

    [Theory]
    [InlineData("/")]
    [InlineData("/items")]
    [InlineData("/items/")]
    [InlineData("/a//b")]
    [InlineData("/a%2Fb/")]
    public void A_path_alone(string path)
    {
        var request = Assert.Single(Recorded(path).Requests);
        Assert.Equal("GET " + path, request.Name);
        Assert.Equal("https://a.example" + path, request.Url);
    }

    [Fact]
    public void Two_that_differ_in_the_slash_are_two_operations()
    {
        var recorded = Recorded("/items/", "/items?q=1", "/items/", "/users/1/", "/users/2/", "/users/1", "/users/2");
        Assert.Equal(["GET /items/", "GET /items", "GET /users/{id}/", "GET /users/{id}"], Names(recorded));

        using var exported = JsonDocument.Parse(OpenApiExporter.Export(recorded).Json);
        Assert.Equal(["/items", "/items/", "/users/{id}", "/users/{id}/"], exported.RootElement.GetProperty("paths").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void An_id_at_the_end_is_not_an_empty_segment() =>
        Assert.Equal(["GET /users/{id}", "GET /users/"], Names(Recorded("/users/1", "/users/2", "/users/")));
}
