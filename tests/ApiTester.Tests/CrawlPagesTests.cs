using System.Net;
using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What <c>certapi crawl</c> reads from the pages and the robots.txt of a site.</summary>
public sealed class CrawlPagesTests
{
    [Theory]
    [InlineData("")]
    [InlineData("\uFEFF")]
    public async Task Robots_txt_is_obeyed_with_and_without_a_byte_order_mark(string mark)
    {
        await using var site = new RawHttpServer(r => r.Path == "/robots.txt"
            ? RawHttpServer.Response(200, "OK", mark + "User-agent: *\nDisallow: /secret/", "Content-Type: text/plain")
            : RawHttpServer.Response(200, "OK", "<a href=/secret/1>1</a>", "Content-Type: text/html"));
        Run(5, "crawl", site.BaseUrl + "/");
        Assert.DoesNotContain(site.Requests, r => r.Path == "/secret/1");
    }

    [Theory]
    [InlineData("iso-8859-1", "text/html; charset=iso-8859-1", "")]
    [InlineData("iso-8859-1", "text/html", "<meta charset=\"iso-8859-1\">")]
    [InlineData("iso-8859-1", "text/html", "<META http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\">")]
    [InlineData("utf-16", "text/html", "")]
    [InlineData("utf-16", "text/html; charset=utf-16", "")]
    [InlineData("utf-8", "text/html", "<meta charset=utf-16>")]
    [InlineData("utf-8", "text/html", "")]
    public void Links_are_read_in_the_charset_the_page_has(string encoding, string type, string head)
    {
        var charset = Encoding.GetEncoding(encoding);
        byte[] page = [.. encoding == "utf-16" ? charset.Preamble : [], .. charset.GetBytes($"<html><head>{head}</head><a href=\"café.html\">c</a>")];
        var paths = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var site = new Peer(async (stream, ct) =>
        {
            string path = (await HeadAsync(stream, ct)).Split(' ')[1];
            paths.Enqueue(path);
            var body = path == "/" ? page : [];
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: {(path == "/" ? type : "text/plain")}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(body, ct);
        });
        var r = Run(5, "crawl", site.Http(), "--no-robots");
        Assert.Equal(0, r.Code);
        Assert.Equal(["/", "/caf%C3%A9.html"], paths);
    }

    [Theory]
    [InlineData("1", true)]    // the limit falls on the end of a level
    [InlineData("2", true)]
    [InlineData("3", false)]
    public async Task The_summary_says_when_the_limit_left_pages_out(string limit, bool noted)
    {
        await using var site = new RawHttpServer(r => RawHttpServer.Response(200, "OK", "<a href=/a>a</a><a href=/b>b</a>", "Content-Type: text/html"));
        var r = Run(5, "crawl", site.BaseUrl + "/", "--no-robots", "--max-pages", limit);
        Assert.Equal(noted, r.Err.Contains($"stopped at --max-pages {limit}"));
        Assert.Equal(0, r.Code);
    }
}
