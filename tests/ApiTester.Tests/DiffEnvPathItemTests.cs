using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary><c>diff-env --openapi</c> compares every operation of the document or says which it leaves out: those of
/// a path that stands elsewhere in the document (<c>$ref</c>), and those with a method that is not one of the usual.</summary>
public class DiffEnvPathItemTests
{
    private const string Spec = """
        {
          "openapi": "3.1.0", // read with its comments
          "info": { "title": "t", "version": "1" },
          "paths": {
            "/plain": { "get": { "responses": { "200": { "description": "ok" } } } },
            "/items/{id}": { "$ref": "#/components/pathItems/item" },
            "/own/{id}": { "$ref": "#/components/pathItems/item", "get": { "operationId": "ownGet", /* its own */ "responses": { "200": { "description": "ok" } } } },
            "/traced": { "trace": { "responses": { "200": { "description": "ok" } } } },
            "/found": { "query": { "responses": { "200": { "description": "ok" } } } },
            "/gone": { "$ref": "#/components/pathItems/gone" }
          },
          "components": { "pathItems": {
            "item": {
              "parameters": [ { "name": "id", "in": "path", "required": true, "example": "42", "schema": { "type": "string" } } ],
              "get": { "operationId": "getItem", "responses": { "200": { "description": "ok" } } },
              "delete": { "operationId": "deleteItem", "responses": { "204": { "description": "gone" } } }
            }
          } }
        }
        """;

    [Fact]
    public void A_path_is_read_where_it_stands()
    {
        var warnings = new List<string>();
        var operations = EnvironmentDriftRunner.FromOpenApi(Spec, null, warnings);

        Assert.Equal(["DELETE /items/{id}", "DELETE /own/{id}", "GET /items/{id}", "GET /own/{id}", "GET /plain", "TRACE /traced"],
            operations.Select(o => $"{o.Method} {o.UrlTemplate}").Order(StringComparer.Ordinal));
        Assert.Equal(2, warnings.Count);
        Assert.Contains(warnings, w => w.Contains("$ref") && w.Contains("/gone (#/components/pathItems/gone)"));
        Assert.Contains(warnings, w => w.Contains("does not know their method") && w.Contains("QUERY /found"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task They_are_compared_and_what_is_left_out_is_named(bool everything)
    {
        await using var left = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        await using var right = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var dir = new CliFolder();
        string[] more = everything ? ["--include-mutations"] : [];

        var (code, text, err) = dir.Run(["diff-env", "--openapi", dir.Write("spec.json", Spec),
            "--left-url", left.BaseUrl, "--right-url", right.BaseUrl, .. more]);

        Assert.True(code == 0, err + text);
        string[] expected = everything
            ? ["DELETE /items/42", "DELETE /own/42", "GET /items/42", "GET /own/42", "GET /plain", "TRACE /traced"]
            : ["GET /items/42", "GET /own/42", "GET /plain"];
        foreach (var server in new[] { left, right })
            Assert.Equal(expected, server.Requests.Select(r => string.Join(' ', r.RequestLine.Split(' ')[..2])).Order(StringComparer.Ordinal));
        Assert.Contains("warning: these paths are not compared", err);
        Assert.Contains("warning: these operations are not compared", err);
        Assert.Equal(!everything, (text + err).Contains("TRACE skipped by default"));
    }
}
