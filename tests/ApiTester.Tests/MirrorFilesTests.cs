using System.IO;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi crawl --mirror` gives every page a file of its own.</summary>
public class MirrorFilesTests
{
    private static readonly string Long = new('a', 125), Filter = new('f', 126);

    [Theory]
    [InlineData("1")]
    [InlineData("8")]
    public async Task Pages_whose_names_would_be_the_same_get_different_files(string parallel)
    {
        string[] pages =
        [
            .. Enumerable.Range(1, 5).Select(n => $"/list?sort=name&filter={Filter}&page={n}"),
            "/Report", "/report", "/REPORT",
            $"/dl/{Long}-1.html", $"/dl/{Long}-2.html",
            "/a?x=1%7C2", "/a?x=1%222"
        ];
        await using var site = new RawHttpServer(r => RawHttpServer.Response(200, "OK",
            r.Path == "/" ? string.Concat(pages.Select(p => $"<a href=\"{p.Replace("&", "&amp;")}\">x</a>")) : "page " + r.Path,
            "Content-Type: text/html"));
        using var dir = new Folder();

        var (code, _, error) = StreamsKit.Run(10, "crawl", site.BaseUrl + "/", "--mirror", dir.At("copy"), "--parallel", parallel, "--no-proxy");

        Assert.True(code == 0, error);
        var saved = Directory.GetFiles(dir.At("copy"), "*", SearchOption.AllDirectories).Select(File.ReadAllText).Where(t => t.StartsWith("page ")).ToList();
        Assert.Equal(pages.Select(p => "page " + p).Order(StringComparer.Ordinal), saved.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void A_name_that_is_cut_is_the_same_in_every_run_and_tells_what_was_cut()
    {
        string root = Path.Combine(Path.GetTempPath(), "mirror");
        string For(string address) => Path.GetFileName(MirrorPath.For(root, new Uri(address), "text/html"));

        string first = For($"https://s.example/dl/{Long}-1");
        Assert.Equal(first, For($"https://s.example/dl/{Long}-1"));
        Assert.NotEqual(first, For($"https://s.example/dl/{Long}-2"));
        Assert.Matches("^a{111}_[0-9a-f]{8}\\.html$", first);
        Assert.Equal(new string('b', 120) + ".html", For($"https://s.example/dl/{new string('b', 120)}"));   // not cut
    }
}
