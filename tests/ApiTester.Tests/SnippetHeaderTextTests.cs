using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A header value outside ASCII is sent as UTF-8. A snippet does the same or says that it cannot.</summary>
public class SnippetHeaderTextTests
{
    private static string Snippet(string language, string value) => CodeGenerator.Generate(language,
        new CodeRequest("GET", "http://127.0.0.1/a", [new("X-Name", value), new("X-Plain", "abc")], null));

    [Fact]
    public void Python_encodes_the_value()
    {
        string code = Snippet("python", "Zo\u00eb \u20ac");
        Assert.Contains("\"X-Name\": \"Zo\u00eb \u20ac\".encode(\"utf-8\"),", code);
        Assert.Contains("\"X-Plain\": \"abc\",", code);
    }

    [Theory]
    [InlineData("csharp", "// This snippet needs a SocketsHttpHandler whose RequestHeaderEncodingSelector returns UTF-8")]
    [InlineData("powershell", "# This snippet cannot send the text outside ASCII in the headers")]
    public void The_others_say_what_is_in_the_way(string language, string says)
    {
        Assert.Contains(says, Snippet(language, "Zo\u00eb"));
        Assert.DoesNotContain("This snippet", Snippet(language, "Zoe"));
    }
}
