using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A generated client sends the method that was recorded. One that it cannot send is named, not
/// replaced by POST.</summary>
public class SdkMethodTests
{
    private static SdkSchema Recorded(params string[] methods)
    {
        var cassette = new CassetteDocument();
        foreach (string method in methods)
            cassette.Entries.Add(new CassetteEntry { Method = method, Url = "https://a.example/dav", StatusCode = 207 });
        return SdkSchemaModel.FromCassette(cassette);
    }

    [Theory]
    [InlineData("csharp", "PROPFIND")]
    [InlineData("typescript", "PROPFIND")]
    [InlineData("python", "PROPFIND")]
    [InlineData("csharp", "PURGE")]
    [InlineData("typescript", "M-SEARCH")]
    [InlineData("python", "QUERY")]
    public void A_method_is_sent_as_it_was_recorded(string language, string method)
    {
        var schema = Recorded(method);
        string client = SdkGenerator.Generate(language, schema);

        Assert.Empty(schema.Warnings);
        Assert.Contains($"\"{method}\"", client);
        Assert.DoesNotContain("\"POST\"", client);
        Assert.DoesNotContain("HttpMethod.Post", client);
    }

    [Theory]
    [InlineData("CONNECT")]
    [InlineData("TRACE")]
    [InlineData("GET /x\"")]
    public void One_that_a_client_cannot_send_is_left_out_with_a_warning(string method)
    {
        var schema = Recorded("GET", method, method);
        Assert.Equal("GET", Assert.Single(schema.Operations).HttpMethod);
        Assert.EndsWith("is not in the client: certapi writes no call for that method", Assert.Single(schema.Warnings));
    }

    [Theory]
    [InlineData("csharp")]
    [InlineData("typescript")]
    [InlineData("python")]
    public void Text_that_is_no_method_never_reaches_the_program(string language)
    {
        var schema = Recorded("GET");
        schema.Operations[0].HttpMethod = "GET\"); Evil(\"";
        Assert.Throws<FormatException>(() => SdkGenerator.Generate(language, schema));
    }
}
