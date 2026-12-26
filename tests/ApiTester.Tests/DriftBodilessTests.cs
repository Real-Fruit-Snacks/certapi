using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>diff-env --openapi: an answer that never has a body is not held against the schema.</summary>
public class DriftBodilessTests
{
    private static DriftOperationResult Compare(string method, int status, string body)
    {
        var schema = JsonDocument.Parse("""{"type":"object","required":["id"]}""").RootElement;
        var op = new DriftOperation
        {
            Name = method + " /items", Method = method, UrlTemplate = "/items", SchemaRoot = JsonDocument.Parse("{}").RootElement,
            DeclaredResponseStatuses = new HashSet<string> { $"{status}" }, ResponseSchemas = new Dictionary<string, JsonElement> { [$"{status}"] = schema },
        };
        var answer = new ApiResponse { StatusCode = status, ContentType = "application/json", Body = System.Text.Encoding.UTF8.GetBytes(body) };
        var times = new HdrHistogram();
        times.RecordMs(5);
        var uri = new Uri("http://a.test/items");
        return EnvironmentDriftRunner.CompareResponses(op, uri, uri, uri.AbsoluteUri, uri.AbsoluteUri, answer, answer, times, times, 1, new DriftRunOptions());
    }

    [Theory]
    [InlineData("HEAD", 200)]
    [InlineData("head", 404)]
    [InlineData("GET", 204)]
    [InlineData("POST", 205)]
    [InlineData("GET", 304)]
    public void An_answer_without_a_body_by_its_nature_is_no_finding(string method, int status) =>
        Assert.DoesNotContain(Compare(method, status, "").Findings, f => f.Category == "openapi-schema");

    [Theory]
    [InlineData("GET", 200, "")]
    [InlineData("GET", 200, "{}")]
    [InlineData("POST", 201, "not json")]
    public void One_that_should_have_a_body_still_is(string method, int status, string body) =>
        Assert.Contains(Compare(method, status, body).Findings, f => f is { Category: "openapi-schema", Severity: "breaking" });
}
