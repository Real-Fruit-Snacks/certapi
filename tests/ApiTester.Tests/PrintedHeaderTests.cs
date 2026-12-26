using System.IO;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A server chooses its headers, and one with an escape sequence in it could write over the terminal
/// that shows it. Printed for a person it has none; in a file and in JSON it is as it came.</summary>
public sealed class PrintedHeaderTests : IAsyncLifetime
{
    private const string Bad = "a\u001b]0;owned\u0007\tb", Shown = "a?]0;owned?\tb";
    private readonly CliFolder _dir = new();
    private readonly RawHttpServer _site = new(r => r.RequestLine.Contains("/away")
        ? RawHttpServer.Response(302, "Found", "", "Location: http://other.test/" + Bad)
        : r.RequestLine.Contains("/moved")
        ? RawHttpServer.Response(302, "Found", "", "Location: ht!tp://x/" + Bad, "X-Bad: " + Bad)
        : RawHttpServer.Response(200, "OK", "plain", "Content-Type: text/plain; x=\"" + Bad + "\"", "X-Bad: " + Bad, "Access-Control-Allow-Origin: " + Bad));

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await _site.DisposeAsync();
        _dir.Dispose();
    }

    private static void Clean(string text, string expected)
    {
        Assert.Contains(expected, text);
        Assert.DoesNotContain(text, c => char.IsControl(c) && c is not ('\r' or '\n' or '\t'));
    }

    private string Run(params string[] args)
    {
        var (_, text, err) = _dir.Run(args);
        return text + err;
    }

    [Theory]
    [InlineData("a\tb\r\nc\nd", "a\tb\r\nc\nd")]
    [InlineData("a\rb\u009bc\u0000\r", "a?b?c??")]
    [InlineData("plain \u00fc", "plain \u00fc")]
    [InlineData(null, null)]
    public void Tabs_and_line_ends_stay(string? text, string? expected) => Assert.Equal(expected, ApiResponse.PrintableText(text));

    [Theory]
    [InlineData("-i")]
    [InlineData("-D", "-")]
    [InlineData("-w", "%{header{X-Bad}}")]
    [InlineData("-w", "%{content_type}")]
    [InlineData("--assert", "header X-Bad == x")]
    [InlineData("--origin", "https://page.test")]
    public void Send_prints_none(params string[] options) => Clean(Run(["send", _site.BaseUrl + "/a", .. options]), Shown);

    [Fact]
    public void A_file_and_JSON_have_it_as_it_came()
    {
        Assert.Equal(0, _dir.Run("send", _site.BaseUrl + "/a", "-D", _dir.File("head.txt")).Code);
        Assert.Contains("X-Bad: " + Bad, _dir.Read("head.txt"));
        using var json = JsonDocument.Parse(_dir.Run("send", _site.BaseUrl + "/a", "--json").Out);
        Assert.Contains(Bad.Replace("\u001b", "\\u001B").Replace("\u0007", "\\u0007").Replace("\t", "\\t"), json.RootElement.GetRawText());
        using var values = JsonDocument.Parse(_dir.Run("send", _site.BaseUrl + "/a", "-o", _dir.File("body"), "-w", "%{json}").Out);
        Assert.Contains(Bad, values.RootElement.GetProperty("content_type").GetString());
    }

    [Fact]
    public void Nor_do_cors_and_crawl()
    {
        Clean(Run("cors", _site.BaseUrl + "/a", "--origin", "https://page.test"), Shown);
        Clean(Run("crawl", _site.BaseUrl + "/moved"), Shown);
    }

    [Fact]
    public void Nor_does_map() => Clean(Run("map", _site.BaseUrl + "/away"), Shown);

    [Fact]
    public async Task Nor_do_run_and_the_comparisons()
    {
        new AppState
        {
            Collections = [new CollectionNode { Name = "one", Request = new RequestModel { BaseUrl = _site.BaseUrl + "/a", Assertions = [new AssertionRule { Enabled = true, Target = AssertTarget.Header, Path = "X-Bad", Op = AssertOp.Equals, Value = "x" }] } }]
        }.SaveTo(_dir.Workspace);
        Clean(Run("run", "one", "--workspace", _dir.Workspace), Shown);

        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "plain", "Content-Type: text/plain", "X-Bad: fine"));
        Clean(Run("diff-env", "--paths", "/a", "--left-url", other.BaseUrl, "--right-url", _site.BaseUrl), Shown);
        Clean(DiffText.Format(new DiffResult(false, 200, 200, [new HeaderDiff("X-Bad", "fine", Bad)], [])), Shown);

        string cassette = _dir.File("one.certsnap");
        Assert.Equal(0, _dir.Run("cassette", "record", cassette, "--url", _site.BaseUrl + "/a").Code);
        Clean(Run("cassette", "inspect", cassette, "--entry", "0"), Shown);
    }
}
