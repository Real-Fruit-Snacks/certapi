using System.Text.Json.Nodes;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>An OpenAPI document or a JSON schema describes a password without holding one: what it says about
/// it stays readable, and an example of one does not. Whatever only looks like a schema is hidden.</summary>
public class SchemaCredentialTests
{
    private static readonly (string Name, Func<string, string> Redact)[] Redactors =
    [
        ("a note", s => MarkdownSecrets.RedactBody(s, "application/json")),
        ("a cassette", s => CassetteArchive.RedactTextPayload(s, "application/json")),
    ];

    private const string Document = """
        {"openapi":"3.0.0","paths":{"/login":{"post":{"parameters":[{"name":"token","in":"query","schema":{"type":"string","minLength":100}}],
        "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Login"}}}}}}},
        "components":{"securitySchemes":{"api_key":{"type":"apiKey","in":"header","name":"X-Api-Key"}},
        "schemas":{"Login":{"type":"object","required":["user","password"],"properties":{
        "password":{"$ref":"#/components/schemas/Password"},
        "secret":{"type":"string","format":"password","pattern":"^[A-Z]{8}$","minLength":8,"maxLength":64},
        "pin":{"type":"integer","minimum":100,"maximum":9999},
        "passwords":{"type":"array","items":{"type":"string","pattern":"^p","minLength":9}},
        "credentials":{"type":"array","items":{"type":"string","pattern":"^c","minLength":9}},
        "tokens":{"type":"array","items":{"type":"string","pattern":"^t"}},
        "token":{"allOf":[{"$ref":"#/components/schemas/Password"},{"type":"string","minLength":2}]}}}}}}
        """;

    [Fact]
    public void What_a_schema_says_about_a_credential_stays()
    {
        foreach (var (name, redact) in Redactors)
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(Document), JsonNode.Parse(redact(Document))), $"{name}: {redact(Document)}");
    }

    [Theory]
    [InlineData("example")]
    [InlineData("default")]
    [InlineData("const")]
    [InlineData("enum")]
    [InlineData("examples")]
    public void An_example_of_one_does_not(string field)
    {
        string value = field is "enum" or "examples" ? "[\"CANARY\"]" : "\"CANARY\"";
        string text = """{"properties":{"password":{"type":"string","pattern":"^kept$","minLength":7,"FIELD":CANARIES},"n":{"type":"string","FIELD":OTHERS}}}"""
            .Replace("FIELD", field).Replace("CANARIES", value).Replace("OTHERS", value.Replace("CANARY", "other"));
        foreach (var (name, redact) in Redactors)
        {
            string shown = redact(text);
            Assert.False(shown.Contains("CANARY"), $"{name}: {shown}");
            Assert.True(shown.Contains("^kept$") && shown.Contains("other"), $"{name}: {shown}");
            Assert.Equal(7, JsonNode.Parse(shown)!["properties"]!["password"]!["minLength"]!.GetValue<int>());
        }
    }

    /// <summary>None of these is a schema, though something in it is called as in one.</summary>
    [Theory]
    [InlineData("""{"password":{"$ref":"CANARY"}}""")]
    [InlineData("""{"password":{"type":"string","value":"CANARY"}}""")]
    [InlineData("""{"password":{"pattern":"CANARY"}}""")]
    [InlineData("""{"password":{"minimum":"CANARY"}}""")]
    [InlineData("""{"secret":{"type":"apiKey","in":"CANARY","name":"n"}}""")]
    [InlineData("""{"properties":{"password":"CANARY"}}""")]
    [InlineData("""{"properties":{"password":{"type":"string","value":"CANARY"}}}""")]
    [InlineData("""{"properties":{"password":{"$ref":"CANARY"}}}""")]
    [InlineData("""{"properties":{"password":{"$ref":"https://x.test/s.json?token=CANARY"}}}""")]
    [InlineData("""{"properties":{"password":{"$ref":"https://svc:CANARY@x.test/s.json"}}}""")]
    [InlineData("""{"properties":{"password":{"minimum":"CANARY","pattern":{"a":"CANARY"}}}}""")]
    [InlineData("""{"properties":{"password":{"in":"CANARY","style":"CANARY"}}}""")]
    [InlineData("""{"password":{"properties":{"x":{"pattern":"CANARY"}}}}""")]
    [InlineData("""{"profile":{"$ref":"https://svc:CANARY@x.test/s.json"}}""")]
    [InlineData("""{"profile":{"$ref":"//svc:CANARY@x.test/s.json"}}""")]
    [InlineData("""{"profile":{"$ref":"https://svc:CANARY@x.test/s.json"},}""")]
    [InlineData("""{"a":1,"a":2,"profile":{"$ref":"https://svc:CANARY@x.test/s.json"}}""")]
    [InlineData("""{"profile":{"$ref":"https://svc:CANARY@x.te""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY@x.test\""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY@x.test\u00""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY@x.test/\ud83d"}}""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY@x.test/\ud83d""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY@x.test/\ud83d\ude""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY\u0040x.test/\ud83d"}}""")]
    [InlineData("""{"profile":{"$ref":"s.json?token\u003dCANARY\ud83d"}}""")]
    [InlineData("""{"profile":{"$ref":"https:\/\/svc:CANARY\u004""")]
    [InlineData("""{"profile":{"$ref":"//svc:CANARY@x.test/s.json?next=https://y.test/"}}""")]
    [InlineData("""{"profile":{"$ref":"//svc:CANARY@x.test/s.json?next=https://y.test/ "}}""")]
    [InlineData("""{"profile":{"$ref":"//svc:CANARY@x.test/s.json?next=https://y.test/\u00a0"}}""")]
    [InlineData("""{"credentials":{"schemas":{"a":{"pattern":"CANARY"}}}}""")]
    public void What_only_looks_like_a_schema_is_hidden(string text)
    {
        foreach (var (name, redact) in Redactors)
            Assert.False(redact(text).Contains("CANARY"), $"{name}: {redact(text)}");
    }

    [Fact]
    public void Two_slashes_alone_are_no_address()
    {
        const string text = """{"a":"// a note, see //x.test","b":"//","c":"//x.test/s.json","d":"//\n","e":{"$ref":"// a"}}""";
        foreach (var (name, redact) in Redactors)
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(text), JsonNode.Parse(redact(text))), $"{name}: {redact(text)}");
    }

    /// <summary>JavaScript writes half an emoji like that when it cuts a text.</summary>
    [Fact]
    public void Half_an_emoji_is_no_error()
    {
        const string text = """{"a":{"$ref":"#/x/\ud83d"},"b\ud83d":"kept","password":"CANARY"}""";
        foreach (var (name, redact) in Redactors)
        {
            string shown = redact(text);
            Assert.True(shown.Contains("""#/x/\ud83d""", StringComparison.OrdinalIgnoreCase) && shown.Contains("kept"), $"{name}: {shown}");
            Assert.False(shown.Contains("CANARY"), $"{name}: {shown}");
        }
    }

    [Fact]
    public void Nor_does_a_recorded_body_in_latin_1_show_it()
    {
        byte[] body = System.Text.Encoding.Latin1.GetBytes("""{"name":"José","profile":{"$ref":"https://svc:CANARY@x.test/s.json"}}""");
        Assert.Equal("""{"name":"José","profile":{"$ref":"https://svc:REDACTED@x.test/s.json"}}""",
            System.Text.Encoding.Latin1.GetString(HarWriter.RedactBytes(body, "application/json")));
    }
}
