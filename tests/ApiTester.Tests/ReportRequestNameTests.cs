using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A request that was never given a name goes by its address. The key in that address is hidden in a
/// report and in an exported document as it is in the address itself.</summary>
public class ReportRequestNameTests
{
    private const string Named = "GET https://a.example/items?api_key=SYNTHKEY&page=2";
    private static readonly DateTimeOffset When = new(2026, 7, 28, 9, 14, 0, TimeSpan.Zero);

    private static RunReport Report(string? chain) => new(chain,
        [
            new(Named, "GET", "https://a.example/items?api_key=SYNTHKEY&page=2", 500, TimeSpan.FromMilliseconds(5), 2, false,
                [new AssertionResult(false, "status == 200", "500")], "no answer from https://a.example/items?api_key=SYNTHKEY", [])
        ], ["then " + Named], TimeSpan.FromMilliseconds(5));

    [Theory]
    [InlineData(null)]
    [InlineData("chain of " + Named)]
    public void A_run_report(string? chain)
    {
        foreach (var render in new Func<RunReport, DateTimeOffset, bool, string>[] { RunReportMarkdown.Render, RunReportJunit.Render })
        {
            string shown = render(Report(chain), When, false);
            Assert.DoesNotContain("SYNTHKEY", shown);
            Assert.Contains("page=2", shown);
            Assert.Contains("SYNTHKEY", render(Report(chain), When, true));
        }
        Assert.DoesNotContain("SYNTHKEY", RunReportMarkdown.VaultPath(Report(chain), When));
    }

    [Theory]
    [InlineData("Orders/Get")]
    [InlineData("Orders: list all & sort?")]
    [InlineData("What is a token = secret?")]
    public void A_name_that_someone_gave_stays_as_it_is(string name)
    {
        var report = new RunReport(name, [new(name, "GET", "https://a.example/", 200, TimeSpan.Zero, 0, true, [], null, [])], [], TimeSpan.Zero);
        var cleaned = RunReportMarkdown.WithoutSecrets(report);
        Assert.Equal(name, cleaned.ChainName);
        Assert.Equal(name, cleaned.Rows[0].Label);
    }

    [Fact]
    public void An_exported_OpenAPI_document()
    {
        var collection = new ParsedCollection { Name = "c" };
        collection.Folders.Add(new ParsedCollection
        {
            Name = "https://a.example/?token=SYNTHKEY",
            Requests =
            {
                new ParsedRequest { Method = "GET", Name = Named, Url = "https://a.example/items?api_key=SYNTHKEY&page=2" },
                // The same operation once more: the note about it names the request.
                new ParsedRequest { Method = "GET", Name = Named, Url = "https://a.example/items?api_key=SYNTHKEY&page=3" },
                new ParsedRequest { Method = "POST", Name = "Create", Url = "https://a.example/items" },
            }
        });
        var exported = OpenApiExporter.Export(collection);

        Assert.DoesNotContain("SYNTHKEY", exported.Json);
        Assert.All(exported.LeftOut, note => Assert.DoesNotContain("SYNTHKEY", note));
        Assert.Contains("page=2", exported.Json);
        Assert.Contains("\"summary\": \"Create\"", exported.Json);
    }

    [Fact]
    public void The_sample_answers_of_a_map()
    {
        var result = new PortalMapResult("https://a.example", When.UtcDateTime, 1, 0, new List<DiscoveredEndpoint>
        {
            new() { ObservedContentType = "application/json", SampleResponseBodies = { """{"access_token":"SYNTHKEY","name":"ann"}""", "plain text" } }
        });
        using var json = JsonDocument.Parse(ReportWriter.Write(result, ReportJson.PortalMap));
        var samples = json.RootElement.GetProperty("endpoints")[0].GetProperty("sampleResponseBodies");

        Assert.DoesNotContain("SYNTHKEY", samples.GetRawText());
        Assert.Contains("ann", samples[0].GetString());
        Assert.Equal("plain text", samples[1].GetString());
    }
}
