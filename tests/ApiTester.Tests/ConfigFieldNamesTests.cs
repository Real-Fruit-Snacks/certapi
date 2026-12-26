using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>certapi.config.json: a field that is misspelled, or has a value of another type, is an error
/// that names it. It used to be ignored, which left writes on under "SafeMode" and a gateway without the
/// token it was given.</summary>
public class ConfigFieldNamesTests
{
    private static CertapiConfig Read(string json) => ConfigLoader.Parse(json);

    private static ConfigProfile Profile(string fields) => Read("{\"profiles\":{\"p\":{" + fields + "}}}").Resolve("p")!;

    private static string ProfileError(string fields) => Assert.Throws<ConfigException>(() => Profile(fields)).Message;

    [Theory]
    [InlineData("safeMode")]
    [InlineData("SafeMode")]
    [InlineData("safemode")]
    [InlineData("SAFEMODE")]
    public void Safe_mode_is_on_however_its_name_is_written(string name)
    {
        Assert.True(Read($"{{\"{name}\": true}}").SafeMode);
        Assert.True(Profile($"\"{name}\": true").SafeMode);
    }

    [Theory]
    [InlineData("safe_mode")]
    [InlineData("safe-mode")]
    [InlineData("safeMod")]
    public void A_field_that_does_not_exist_is_an_error_that_names_it_and_the_ones_that_do(string name)
    {
        string top = Assert.Throws<ConfigException>(() => Read($"{{\"{name}\": true}}")).Message;
        Assert.Contains($"unknown field \"{name}\" (known: ", top);
        Assert.Contains("safeMode", top);

        string profile = ProfileError($"\"{name}\": true");
        Assert.StartsWith("profile 'p' in the configuration", profile);
        Assert.Contains($"unknown field \"{name}\" (known: ", profile);
        Assert.Contains("safeMode", profile);
    }

    [Fact]
    public void Two_profiles_with_one_name_are_an_error_whatever_its_case()
    {
        string message = Assert.Throws<ConfigException>(() => Read("""{"profiles":{"prod":{"insecure":true},"Prod":{}}}""")).Message;
        Assert.Contains("two profiles are named 'Prod'", message);
        Assert.NotNull(Read("""{"profiles":{"prod":{},"prod2":{}}}""").Resolve("PROD"));
    }

    [Fact]
    public void A_field_that_is_there_twice_is_an_error_whatever_the_case_of_its_names()
    {
        Assert.Contains("\"SafeMode\" more than once", ProfileError("\"safeMode\": true, \"SafeMode\": false"));
        Assert.Contains("\"Token\" more than once", ProfileError("\"serve\": {\"token\": \"a\", \"Token\": \"b\"}"));
    }

    [Fact]
    public void Notes_to_the_reader_and_fields_set_to_null_are_no_error()
    {
        var config = Read("""
            {"$schema": "x.json", "_comment": "ours", "// why": 1, "defaultProfile": null, "safeMode": null,
             "profiles": {"p": {"_note": "staging", "cert": null, "caFile": null, "headers": null, "serve": null, "timeout": 5}}}
            """);
        Assert.Null(config.SafeMode);
        Assert.Equal(5, config.Resolve("p")!.Timeout);
        Assert.Null(config.Resolve("p")!.Serve);
    }

    [Theory]
    [InlineData("""{"defaultProfile": 1}""", "\"defaultProfile\" must be a string")]
    [InlineData("""{"safeMode": "true"}""", "\"safeMode\" must be true or false")]
    [InlineData("""{"profiles": []}""", "\"profiles\" must be an object")]
    public void A_wrong_type_at_the_top_is_an_error(string json, string expected) =>
        Assert.Contains(expected, Assert.Throws<ConfigException>(() => Read(json)).Message);

    [Theory]
    [InlineData("\"headers\": {\"X-Build\": 42}", "\"headers.X-Build\" must be a string")]
    [InlineData("\"headers\": {\"X-On\": true}", "\"headers.X-On\" must be a string")]
    [InlineData("\"headers\": [\"X-Build: 42\"]", "\"headers\" must be an object")]
    [InlineData("\"caFile\": 7", "\"caFile\" must be a string or a list of strings")]
    [InlineData("\"caFile\": [\"a.pem\", 7]", "\"caFile\" must be a string or a list of strings")]
    [InlineData("\"serve\": {\"token\": 123456}", "\"serve.token\" must be a string")]
    [InlineData("\"serve\": {\"listen\": 8080}", "\"serve.listen\" must be a string")]
    [InlineData("\"serve\": {\"tls\": \"true\"}", "\"serve.tls\" must be true or false")]
    [InlineData("\"serve\": {\"corsCredentials\": 0}", "\"serve.corsCredentials\" must be true or false")]
    [InlineData("\"serve\": {\"port\": \"8443\"}", "\"serve.port\" must be a whole number")]
    [InlineData("\"serve\": {\"port\": 84.5}", "\"serve.port\" must be a whole number")]
    [InlineData("\"serve\": {\"maxBody\": true}", "\"serve.maxBody\" must be a number of bytes or a string")]
    public void A_wrong_type_in_a_profile_is_an_error_that_names_the_field(string fields, string expected) =>
        Assert.Contains(expected, ProfileError(fields));

    [Fact]
    public void Values_of_the_right_type_are_read_in_serve()
    {
        var serve = Profile("\"Serve\": {\"Token\": \"123456\", \"port\": 8443, \"tls\": true, \"maxBody\": 1024}").Serve!;
        Assert.Equal("123456", serve.Token);
        Assert.Equal(8443, serve.Port);
        Assert.True(serve.Tls);
        Assert.Equal("1024", serve.MaxBody);
    }

    [Fact]
    public void A_mistake_in_a_profile_that_is_not_used_stops_nothing()
    {
        var config = Read("""{"profiles": {"ok": {"timeout": 5}, "broken": {"tiemout": 5}, "list": []}}""");
        Assert.Equal(5, config.Resolve("ok")!.Timeout);
        Assert.Contains("\"tiemout\"", Assert.Throws<ConfigException>(() => config.Resolve("broken")).Message);
        Assert.Contains("must be an object", Assert.Throws<ConfigException>(() => config.Resolve("list")).Message);
    }
}
