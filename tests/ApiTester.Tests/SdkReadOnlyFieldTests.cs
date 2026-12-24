namespace ApiTester.Tests;

/// <summary><c>certapi export sdk</c>: a property that the server sets is not demanded of the caller.</summary>
public class SdkReadOnlyFieldTests
{
    private const string Document = """
        {"openapi":"3.0.3","info":{"title":"Pets","version":"1"},"servers":[{"url":"https://pets.example"}],
         "paths":{
          "/pets":{"post":{"operationId":"addPets","requestBody":{"content":{"application/json":{"schema":{"type":"array","items":{"$ref":"#/components/schemas/Pet"}}}}},
             "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Receipt"}}}}}}},
          "/photo":{"post":{"operationId":"addPhoto","requestBody":{"content":{"application/x-www-form-urlencoded":{"schema":
             {"type":"object","required":["photoId","title"],"properties":{"photoId":{"type":"string","readOnly":true},"title":{"type":"string"}}}}}},
             "responses":{"204":{"description":"ok"}}}}},
         "components":{"schemas":{
           "Id":{"type":"integer","readOnly":true},
           "Pet":{"type":"object","required":["id","ref","name","owner"],"properties":{
              "id":{"type":"integer","readOnly":true},"ref":{"$ref":"#/components/schemas/Id"},"name":{"type":"string"},"owner":{"$ref":"#/components/schemas/Owner"}}},
           "Owner":{"type":"object","required":["since","email","pets"],"properties":{
              "since":{"allOf":[{"type":"string"}],"readOnly":true},"email":{"type":"string"},"pets":{"type":"array","items":{"$ref":"#/components/schemas/Pet"}}}},
           "Receipt":{"type":"object","required":["at"],"properties":{"at":{"type":"string","readOnly":true}}}}}}
        """;

    private static string Generate(string language)
    {
        using var folder = new CliFolder();
        var (code, text, err) = folder.Run("export", "sdk", language, "--from-openapi", folder.Write("api.json", Document));
        Assert.True(code == 0, err);
        return text.Replace("\r\n", "\n");
    }

    [Fact]
    public void A_TypeScript_request_leaves_out_what_is_readOnly()
    {
        string sdk = Generate("typescript");

        Assert.Contains("\"id\"?: number", sdk);
        Assert.Contains("\"ref\"?: number", sdk);
        Assert.Contains("\"since\"?: string", sdk);      // in a type that the request type holds
        Assert.Contains("\"name\": string", sdk);
        Assert.Contains("\"email\": string", sdk);
        Assert.Contains("\"at\": string", sdk);          // an answer has it
        Assert.Contains("photoId?: string", sdk);
        Assert.Contains("title: string", sdk);
    }

    [Fact]
    public void A_CSharp_request_leaves_out_what_is_readOnly()
    {
        string sdk = Generate("csharp");

        Assert.Contains("public int? Id {", sdk);
        Assert.Contains("public int? Ref {", sdk);
        Assert.Contains("public string? Since {", sdk);
        Assert.Contains("public string Name {", sdk);
        Assert.Contains("public string At {", sdk);
    }
}
