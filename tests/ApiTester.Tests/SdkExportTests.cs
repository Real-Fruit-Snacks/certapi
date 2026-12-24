using ApiTester.Cli;

namespace ApiTester.Tests;

/// <summary><c>certapi export sdk</c>: the clients speak the API's own names, values and addresses.
/// (What is asserted here is the text; the shapes were run against a server when they were written.)</summary>
public class SdkExportTests
{
    private const string Swagger2 = """
        {"swagger":"2.0","info":{"title":"Pets","version":"1"},"host":"pets.example:8443","basePath":"/v2","schemes":["https"],
         "paths":{
          "/pet":{"post":{"operationId":"addPet","parameters":[{"in":"body","name":"body","required":true,"schema":{"$ref":"#/definitions/Pet"}}],"responses":{"200":{"description":"ok"}}}},
          "/pets":{"post":{"operationId":"addPets","parameters":[{"in":"body","name":"body","schema":{"type":"array","items":{"$ref":"#/definitions/Pet"}}}],"responses":{"200":{"description":"ok"}}}},
          "/pet/{petId}":{"get":{"operationId":"getPet","parameters":[{"in":"path","name":"petId","required":true,"type":"integer","format":"int64"},{"in":"query","name":"deep","type":"boolean"}],"responses":{"200":{"description":"ok"}}},
           "post":{"operationId":"renamePet","consumes":["application/x-www-form-urlencoded"],"parameters":[{"in":"path","name":"petId","required":true,"type":"integer","format":"int64"},{"in":"formData","name":"firstName","type":"string"}],"responses":{"200":{"description":"ok"}}}}},
         "definitions":{"Pet":{"type":"object","properties":{"firstName":{"type":"string"},"class":{"type":"string"}}}}}
        """;

    private const string OpenApi3 = """
        {"openapi":"3.0.3","info":{"title":"Pets","version":"1"},"servers":[{"url":"https://{region}.pets.example/v1","variables":{"region":{"default":"eu"}}}],
         "paths":{
          "/pets":{"get":{"operationId":"listPets","parameters":[
             {"name":"tag","in":"query","schema":{"type":"array","items":{"type":"string"}}},
             {"name":"X-Trace","in":"header","schema":{"type":"string"}},
             {"name":"sid","in":"cookie","schema":{"type":"string"}}],
            "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"array","items":{"$ref":"#/components/schemas/Pet"}}}}}}}},
          "/batch":{"post":{"operationId":"addPets","servers":[{"url":"https://bulk.pets.example"}],"requestBody":{"content":{"application/json":{"schema":{"type":"array","items":{"$ref":"#/components/schemas/Pet"}}}}},"responses":{"204":{"description":"ok"}}}}},
         "components":{"schemas":{
           "Status":{"type":"string","enum":["available","in-stock"]},
           "Pet":{"type":"object","properties":{"firstName":{"type":"string"},"status":{"$ref":"#/components/schemas/Status"},"id":{"type":"integer","format":"int64"}}}}}}
        """;

    private static string Generate(string language, string document, out string warnings)
    {
        using var folder = new CliFolder();
        var (code, text, err) = folder.Run("export", "sdk", language, "--from-openapi", folder.Write("api.json", document));
        Assert.True(code == 0, err);
        warnings = err;
        return text.Replace("\r\n", "\n");
    }

    [Theory]
    [InlineData("python")]
    [InlineData("csharp")]
    [InlineData("typescript")]
    public void A_swagger_2_client_calls_the_host_and_base_path_of_the_document(string language)
    {
        Assert.Contains("\"https://pets.example:8443/v2\"", Generate(language, Swagger2, out _));
    }

    [Fact]
    public void A_swagger_2_body_is_an_argument_and_its_form_fields_are_too()
    {
        string python = Generate("python", Swagger2, out _);
        Assert.Contains("def add_pet(self, body: Any", python);
        Assert.Contains("def rename_pet(self, pet_id: int, first_name: Optional[str] = None)", python);
        Assert.Contains("(\"firstName\", ", python);
        Assert.Contains("application/x-www-form-urlencoded", python);

        string csharp = Generate("csharp", Swagger2, out _);
        Assert.Contains("AddPetAsync(Pet body", csharp);
        Assert.Contains("RenamePetAsync(long petId, string? firstName", csharp);
        Assert.Contains("new FormUrlEncodedContent(", csharp);
    }

    [Fact]
    public void An_array_body_is_a_list_and_an_int64_is_a_long()
    {
        string csharp = Generate("csharp", Swagger2, out _);
        Assert.Contains("AddPetsAsync(List<Pet> body", csharp);
        Assert.Contains("GetPetAsync(long petId, bool? deep", csharp);
        Assert.Contains("addPets(body: ", Generate("typescript", Swagger2, out _));
        Assert.Contains("Pet[]", Generate("typescript", Swagger2, out _));
    }

    [Fact]
    public void A_python_model_is_sent_under_the_names_of_the_api_without_its_unset_fields()
    {
        string python = Generate("python", Swagger2, out _);

        Assert.Contains("if self.first_name is not None: out[\"firstName\"] =", python);
        Assert.Contains("if self.class_ is not None: out[\"class\"] =", python);
        Assert.DoesNotContain("json.dumps(asdict(", python);
    }

    [Fact]
    public void A_csharp_enum_reads_and_writes_the_values_of_the_api()
    {
        string csharp = Generate("csharp", OpenApi3, out _);

        Assert.Contains("\"in-stock\" => ", csharp);
        Assert.Contains(" => \"in-stock\"", csharp);
        Assert.DoesNotContain("new JsonStringEnumConverter", csharp);
    }

    [Theory]
    [InlineData("python")]
    [InlineData("csharp")]
    [InlineData("typescript")]
    public void An_openapi_3_client_uses_server_variables_header_parameters_and_an_operations_own_server(string language)
    {
        string text = Generate(language, OpenApi3, out string warnings);

        Assert.Contains("https://eu.pets.example/v1", text);
        Assert.Contains("https://bulk.pets.example", text);
        Assert.Contains("X-Trace", text);
        Assert.Contains("warning: GET /pets: the client has no argument for the cookie 'sid'", warnings);
    }

    [Fact]
    public void A_document_without_a_server_address_is_named_as_such()
    {
        Generate("python", """{"openapi":"3.0.3","info":{"title":"X","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}""",
            out string warnings);

        Assert.Contains("warning: ", warnings);
        Assert.Contains("https://api.example.com", warnings);
    }
}
