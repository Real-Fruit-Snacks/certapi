using System.IO;
using System.Net;
using System.Text;
using ApiTester.Cli;

namespace ApiTester.Tests.Cli;

/// <summary><c>certapi browse</c> against a page of our own, in the real browser engine. Windows 10
/// and 11 include the WebView2 Runtime; where it is missing there is nothing to test.</summary>
public class BrowseCliTests
{
    private const string Page = """
        <!doctype html><title>Títle</title><h1>hello</h1><script>
        fetch('/api', { method: 'POST', headers: { 'X-Page': '1' }, body: 'bödy' }).then(r => r.text())
          .then(t => { let p = document.createElement('p'); p.id = 'late'; p.textContent = t; document.body.append(p); });
        </script>
        """;

    private static (int Code, string Out, string Err)? Browse(params string[] options)
    {
        using var listener = new HttpListener();
        string address = $"http://127.0.0.1:{ServeFixture.FreePort()}/";
        listener.Prefixes.Add(address);
        listener.Start();
        var serving = Task.Run(async () =>
        {
            while (true)
            {
                HttpListenerContext c;
                try { c = await listener.GetContextAsync(); }
                catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException) { return; }
                string body = await new StreamReader(c.Request.InputStream, Encoding.UTF8).ReadToEndAsync();
                string answer = c.Request.Url!.AbsolutePath switch
                {
                    "/" => Page,
                    "/api" => $"{c.Request.HttpMethod} {body} {c.Request.Headers["X-Page"]} {c.Request.Headers["X-Mine"]}",
                    _ => ""
                };
                c.Response.StatusCode = answer.Length == 0 ? 404 : 200;
                c.Response.ContentType = "text/html; charset=utf-8";
                c.Response.Close(Encoding.UTF8.GetBytes(answer), willBlock: false);
            }
        });

        var (so, se) = (new StringWriter(), new StringWriter());
        string state = Path.Combine(Path.GetTempPath(), $"certapi-browse-test-{Guid.NewGuid():N}.json");
        int code = CliApp.Run(new[] { "browse", address, "--no-proxy", "--timeout", "60" }.Concat(options).ToArray(), so, se, new MemoryStream(),
            new CliServices { LiveStatePath = state });
        listener.Stop();
        return se.ToString().Contains("WebView2 Runtime is not installed") ? null : (code, so.ToString(), se.ToString());
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_page_and_the_requests_its_scripts_make_go_through_certapi()
    {
        if (Browse("-H", "X-Mine: mine", "--wait-for", "#late", "-v", "--script",
                "[document.title, document.getElementById('late').textContent, innerWidth]", "--width", "640") is not var (code, output, error)) return;
        Assert.True(code == 0, error);
        Assert.Equal("""["Títle","POST bödy 1 mine",640]""", output.Trim());
        Assert.Contains("200 POST http://127.0.0.1", error);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void What_the_page_rendered_is_saved_in_each_format()
    {
        string dir = Directory.CreateTempSubdirectory("certapi-browse-out-").FullName;
        try
        {
            string At(string name) => Path.Combine(dir, name);
            if (Browse("--screenshot", At("page.png"), "--pdf", At("page.pdf"), "--html", At("page.html"), "-q", "--wait-for", "#late") is not var (code, _, error)) return;
            Assert.True(code == 0, error);
            Assert.Equal("\u0089PNG", Encoding.Latin1.GetString(File.ReadAllBytes(At("page.png")), 0, 4));
            Assert.Equal("%PDF", Encoding.Latin1.GetString(File.ReadAllBytes(At("page.pdf")), 0, 4));
            Assert.Contains("POST bödy 1", File.ReadAllText(At("page.html")));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }
}
