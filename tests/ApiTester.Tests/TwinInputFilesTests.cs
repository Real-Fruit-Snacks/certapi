using System.IO;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What `certapi twin` takes from a specification, and the files it refuses at the start.</summary>
public class TwinInputFilesTests
{
    private const string Schema = """{"type":"object","properties":{"fromSpec":{"type":"string","example":"yes"}}}""";

    private static string Spec(string responses) =>
        """{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/status":{"get":{"responses":""" + responses + "}}}}";

    private static string Content(string mediaType, string code = "200") =>
        "{\"" + code + "\":{\"description\":\"d\",\"content\":{\"" + mediaType + "\":{\"schema\":" + Schema + "}}}}";

    private static TwinResponse Ask(string responses)
    {
        using var engine = new DigitalTwinEngine(new TwinOptions(0, 503, false, 1));
        engine.LoadOpenApiJson(Spec(responses));
        return engine.Handle("GET", "/status", default);
    }

    public static TheoryData<string> Described() => new()
    {
        Content("application/json"), Content("*/*"), Content("application/*"), Content("application/hal+json"),
        Content("application/json; charset=utf-8"), Content("application/json", "2XX"), Content("application/json", "default"),
        """{"200":{"description":"d","content":{"application/json":{"example":{"fromSpec":"yes"}}}}}""",
        """{"200":{"description":"d","content":{"application/json":{"examples":{"one":{"value":{"fromSpec":"yes"}}}}}}}"""
    };

    [Theory]
    [MemberData(nameof(Described))]
    public void The_answer_is_the_one_the_specification_describes(string responses)
    {
        var answer = Ask(responses);

        Assert.Equal(200, answer.StatusCode);
        Assert.Contains("fromSpec", System.Text.Encoding.UTF8.GetString(answer.Body));
    }

    [Fact]
    public void A_success_with_a_code_of_its_own_comes_before_the_rest()
    {
        var answer = Ask("""{"default":{"description":"error"},"2XX":{"description":"any"},"202":{"description":"d","content":{"application/json":{"schema":{"type":"object","properties":{"accepted":{"type":"boolean"}}}}}}}""");

        Assert.Equal(202, answer.StatusCode);
        Assert.Contains("accepted", System.Text.Encoding.UTF8.GetString(answer.Body));
    }

    [Theory]
    [InlineData("--openapi", "missing \"paths\"")]
    [InlineData("--har", "not a HAR file")]
    [InlineData("--cassette", "not a cassette")]
    public void A_file_of_another_kind_is_refused(string option, string reason)
    {
        using var folder = new Folder();
        string har = folder.File("a.har", """{"log":{"version":"1.2","entries":[]}}""");
        string spec = folder.File("a.json", Spec(Content("application/json")));
        string wrong = option == "--har" ? spec : har;

        var r = StreamsKit.Run(5, "twin", option, wrong, "--check");

        Assert.Equal(3, r.Code);
        Assert.Contains(reason, r.Err);
        Assert.Contains(wrong, r.Err);
        Assert.DoesNotContain("twin ready", r.Out);
    }

    [Fact]
    public void A_cassette_a_HAR_and_a_specification_are_still_taken()
    {
        using var folder = new Folder();
        CassetteArchive.AppendEntry(folder.At("c.certsnap"), new CassetteEntry { Method = "GET", Url = "https://api.example/a", StatusCode = 200 });

        var r = StreamsKit.Run(5, "twin", "--openapi", folder.File("a.json", Spec(Content("application/json"))),
            "--har", folder.File("a.har", """{"log":{"version":"1.2","entries":[]}}"""), "--cassette", folder.At("c.certsnap"), "--check");

        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("1 OpenAPI route(s)", r.Out);
        Assert.Contains("1 cassette entry(ies)", r.Out);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_report_that_cannot_be_written_is_said_before_the_twin_starts(bool check)
    {
        using var folder = new Folder();
        string isFolder = Directory.CreateDirectory(folder.At("out")).FullName;
        string[] args = ["twin", "--openapi", folder.File("a.json", Spec(Content("application/json"))), "--port", "0",
            "--diff", "http://127.0.0.1:1/", "--diff-out", isFolder];

        var r = StreamsKit.Run(5, check ? [.. args, "--check"] : args);

        Assert.Equal(3, r.Code);
        Assert.Contains("--diff-out: cannot write to " + isFolder, r.Err);
        Assert.DoesNotContain("listening", r.Out);
    }
}
