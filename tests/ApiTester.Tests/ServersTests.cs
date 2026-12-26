using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;
using ApiTester.Tests.Cli;

namespace ApiTester.Tests.Servers;

/// <summary>The commands that stay running (serve, mitm, mock, browse), driven as a user drives them:
/// started with their options, spoken to over loopback and stopped.</summary>
public class ServersTests
{
    private const string Secret = "hunter2";

    /// <summary>A site that answers what each test needs it to, under the path that names it.</summary>
    private static RawHttpServer Site() => new(r => r.Path.Split('?')[0] switch
    {
        "/login" => "HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: 0\r\n\r\n",
        "/short" => "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort",
        "/chunk" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshort\r\n",
        "/nothing" => "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nETag: \"x\"\r\nContent-Length: 50\r\n\r\n",
        "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "/204" => "HTTP/1.1 204 No Content\r\nETag: \"x\"\r\nConnection: close\r\n\r\n",
        "/304" => "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\nConnection: close\r\n\r\n",
        "/304-with-length" => "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\nContent-Length: 38\r\nConnection: close\r\n\r\n",
        "/moved" => $"HTTP/1.1 302 Found\r\nAccess-Control-Allow-Origin: *\r\nLocation: /next?api_key={Secret}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "/next" => RawHttpServer.Response(200, "OK", "next", "Access-Control-Allow-Origin: *"),
        _ => RawHttpServer.Response(200, "OK", "ok")
    });

    private static string[] Cookies(RawRequest request) =>
        request.Headers.Where(h => h.Key.Equals("Cookie", StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).ToArray();

    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task Serve_without_a_cookie_jar_sends_nobody_the_cookies_of_another_caller(params string[] listener)
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" }.Concat(listener));
        await Wire.SendAsync(serve.Port, "GET /login HTTP/1.1");
        await Wire.SendAsync(serve.Port, "GET /whoami HTTP/1.1");
        await Wire.SendAsync(serve.Port, "GET /whoami HTTP/1.1", "Cookie: a=MINE");

        Assert.Equal(new[] { "", "", "a=MINE" }, site.Requests.Select(r => string.Join(" | ", Cookies(r))));
    }

    [Fact]
    public async Task The_copy_that_serve_shadows_carries_no_cookie_of_another_caller()
    {
        await using var site = Site();
        await using var shadow = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--shadow", shadow.BaseUrl });
        await Wire.SendAsync(serve.Port, "GET /login HTTP/1.1");
        await WaitUntil(() => shadow.Requests.Count == 1);
        await Task.Delay(200);   // for the shadow's answer, which sets the cookie
        await Wire.SendAsync(serve.Port, "GET /whoami HTTP/1.1");
        await WaitUntil(() => shadow.Requests.Count == 2);

        Assert.Equal("/whoami", shadow.Requests.Last().Path);
        Assert.Empty(Cookies(shadow.Requests.Last()));
    }

    [Fact]
    public async Task With_a_cookie_jar_each_cookie_is_sent_once_and_the_caller_s_own_value_wins()
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--cookie-jar" });
        await Wire.SendAsync(serve.Port, "GET /login HTTP/1.1");
        await Wire.SendAsync(serve.Port, "GET /whoami HTTP/1.1");
        await Wire.SendAsync(serve.Port, "GET /whoami HTTP/1.1", "Cookie: a=MINE");

        var sent = site.Requests.Skip(1).Select(r => string.Join("; ", Cookies(r)).Split("; ").Order().ToArray()).ToArray();
        Assert.Equal(new[] { "a=1", "b=2" }, sent[0]);
        Assert.Equal(new[] { "a=MINE", "b=2" }, sent[1]);
    }

    [Theory]
    [Trait("Category", "WindowsOnly")]
    [InlineData("/short")]
    [InlineData("/chunk")]
    public async Task Serve_breaks_off_for_the_caller_when_the_site_breaks_off(string path)
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" });
        var answer = await Wire.SendAsync(serve.Port, $"GET {path} HTTP/1.1");

        Assert.True(answer.Ended, "the caller was left waiting for the rest of the response");
        Assert.DoesNotContain("0\r\n\r\n", answer.Body);   // not made to look complete
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public async Task A_site_that_breaks_off_before_its_first_byte_gives_a_whole_502()
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" });
        var answer = await Wire.SendAsync(serve.Port, "GET /nothing HTTP/1.1", "Connection: close");

        Assert.StartsWith("HTTP/1.1 502 Bad Gateway\r\n", answer.Text);
        // The headers of the response that did not come would have this text read as gzip.
        Assert.DoesNotContain("Content-Encoding", answer.Text);
        Assert.DoesNotContain("ETag", answer.Text);
        Assert.Contains("ended prematurely", answer.Body);
    }

    [Fact]
    public async Task Over_HTTP_2_a_response_that_the_site_breaks_off_ends_its_stream()
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--h2-listener" });
        using var http = Http2Client();
        using var answer = await http.GetAsync($"{serve.Origin}/short", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        await Assert.ThrowsAnyAsync<HttpRequestException>(() => answer.Content.ReadAsStringAsync().WaitAsync(Wire.Limit));
    }

    [Theory]
    [Trait("Category", "WindowsOnly")]
    [InlineData("/204")]
    [InlineData("/304")]
    [InlineData("/304-with-length")]
    public async Task Serve_ends_a_204_and_a_304_with_their_headers(string path)
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" });
        var answer = await Wire.SendAsync(serve.Port, $"GET {path} HTTP/1.1", "Connection: close");

        Assert.StartsWith($"HTTP/1.1 {path[1..4]} ", answer.Text);
        Assert.Contains("ETag: \"x\"", answer.Text);
        Assert.DoesNotContain("Transfer-Encoding", answer.Text);
        Assert.Equal("", answer.Body);
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public async Task An_HTTP_1_0_caller_gets_a_response_whose_length_the_site_did_not_say()
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" });
        var answer = await Wire.SendAsync(serve.Port, "GET /chunked HTTP/1.0");

        Assert.Contains(" 200 OK\r\n", answer.Text);
        Assert.Equal("hello", answer.Body);
        Assert.True(answer.Ended);
    }

    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task A_GET_reaches_the_site_with_the_body_it_was_sent_with_and_without_one_otherwise(params string[] listener)
    {
        await using var site = Site();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" }.Concat(listener));
        await Wire.SendAsync(serve.Port, "GET /search HTTP/1.1", "Content-Type: application/json", "Content-Length: 7", "", "{\"q\":1}");
        await Wire.SendAsync(serve.Port, "GET /plain HTTP/1.1");

        var (search, plain) = (site.Requests.First(), site.Requests.Last());
        Assert.Equal("{\"q\":1}", Encoding.UTF8.GetString(search.Body));
        Assert.Equal("application/json", search.Header("Content-Type"));
        Assert.Null(plain.Header("Content-Length"));
        Assert.Null(plain.Header("Transfer-Encoding"));
    }

    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task The_headers_a_routes_file_sets_for_a_site_are_sent_by_the_HTTP_2_listener(string version)
    {
        await using var site = Site();
        using var dir = new Folder();
        string routes = dir.File("sites.json", $$"""{ "sites": [ { "name": "api", "url": "{{site.BaseUrl}}", "headers": { "X-Api-Key": "k1" } } ] }""");
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", "--routes", routes, "--port", $"{port}", "--h2-listener" });
        using var http = Http2Client();
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{serve.Origin}/api/x") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using var answer = await http.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal("k1", site.Requests.Single().Header("X-Api-Key"));
    }

    [Theory]
    [Trait("Category", "WindowsOnly")]
    [InlineData("/events")]
    [InlineData("/events", "--h2-listener")]
    [InlineData("/silence")]
    [InlineData("/silence", "--h2-listener")]
    public async Task Callers_that_have_left_do_not_keep_a_quiet_site_s_connections(string path, params string[] listener)
    {
        await using var site = new QuietSite();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" }.Concat(listener));
        for (int i = 0; i < MtlsGateway.DefaultMaxConnectionsPerSite; i++)
        {
            using var caller = new TcpClient();
            await caller.ConnectAsync(IPAddress.Loopback, serve.Port);
            await caller.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{serve.Port}\r\n\r\n"));
            int waiting = i + 1;
            await WaitUntil(() => site.Quiet >= waiting);
            if (path == "/events") await caller.GetStream().ReadExactlyAsync(new byte[16]).AsTask().WaitAsync(Wire.Limit);
        }
        var answer = await Wire.SendAsync(serve.Port, "GET /ok HTTP/1.1", "Connection: close");

        Assert.StartsWith("HTTP/1.1 200", answer.Text);
        await WaitUntil(() => site.Dropped == site.Quiet);
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public async Task A_request_that_may_change_something_is_left_to_finish_when_its_caller_leaves()
    {
        await using var site = new QuietSite();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" });
        using (var caller = new TcpClient())
        {
            await caller.ConnectAsync(IPAddress.Loopback, serve.Port);
            await caller.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"POST /silence HTTP/1.1\r\nHost: 127.0.0.1:{serve.Port}\r\nContent-Length: 0\r\n\r\n"));
            await WaitUntil(() => site.Quiet == 1);
        }
        await Task.Delay(TimeSpan.FromSeconds(3));   // three looks at who is still there

        Assert.Equal(0, site.Dropped);
    }

    [Theory]
    [Trait("Category", "WindowsOnly")]
    [InlineData(20, 0)]
    [InlineData(20, 50)]
    [InlineData(7_000, 50)]
    [InlineData(300_000, 0)]
    public async Task A_Windows_sign_in_survives_the_page_that_comes_with_the_challenge(int page, int delay)
    {
        await using var site = new ChallengingSite(page, TimeSpan.FromMilliseconds(delay));
        await using var serve = await RunningCommand.StartAsync(port =>
            new[] { "serve", site.BaseUrl, "--port", $"{port}", "--windows-user", "test", "--windows-password", "x" });
        var answer = await Wire.SendAsync(serve.Port, "GET /a HTTP/1.1", "Connection: close");

        Assert.StartsWith("HTTP/1.1 200", answer.Text);
        Assert.Equal("signed in", answer.Body);
    }

    [Fact]
    public async Task Cancelling_an_HTTP_2_request_in_the_middle_of_a_frame_leaves_the_connection_whole()
    {
        await using var site = new QuietSite();
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--h2-listener" });
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveBufferSize = 65_536 };
        await client.ConnectAsync(IPAddress.Loopback, serve.Port);
        await using var stream = new NetworkStream(client);

        byte[] window = new byte[4], settings = new byte[6];
        BinaryPrimitives.WriteInt32BigEndian(window, 1 << 30);
        settings[1] = 4;   // INITIAL_WINDOW_SIZE
        window.CopyTo(settings, 2);
        await stream.WriteAsync(Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        await stream.WriteAsync(Wire.Frame(4, 0, 0, settings));
        await stream.WriteAsync(Wire.Frame(8, 0, 0, window));
        await stream.WriteAsync(Wire.Http2Get(1, "/large"));
        await Task.Delay(1000);   // nothing is read, so the gateway is held in the middle of a frame

        await stream.WriteAsync(Wire.Frame(3, 0, 1, new byte[] { 0, 0, 0, 8 }));   // CANCEL
        await Task.Delay(300);
        await stream.WriteAsync(Wire.Http2Get(3, "/ok"));

        using var limit = new CancellationTokenSource(Wire.Limit);
        byte[] head = new byte[9], payload = new byte[16_384];
        while (true)
        {
            await stream.ReadExactlyAsync(head, limit.Token);
            int length = head[0] << 16 | head[1] << 8 | head[2], type = head[3], id = BinaryPrimitives.ReadInt32BigEndian(head.AsSpan(5));
            Assert.True(length <= payload.Length && type <= 9 && id is 0 or 1 or 3, $"not a frame: length {length}, type {type}, stream {id}");
            await stream.ReadExactlyAsync(payload.AsMemory(0, length), limit.Token);
            if (id == 3 && type == 0 && length > 0)
            {
                Assert.Equal("ok", Encoding.ASCII.GetString(payload, 0, length));
                return;
            }
        }
    }

    [Fact]
    public async Task The_request_log_of_serve_leaves_out_the_credentials_in_an_address()
    {
        await using var site = Site();
        var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" });
        await using (serve)
        {
            await Wire.SendAsync(serve.Port, $"GET /x?token={Secret}&page=2 HTTP/1.1", "Connection: close");
            await Wire.SendAsync(serve.Port, $"GET /nothing?token={Secret}&page=3 HTTP/1.1", "Connection: close");
        }
        Assert.DoesNotContain(Secret, serve.Error);
        Assert.Contains("/x?token=REDACTED&page=2", serve.Error);
        Assert.Contains("/nothing?token=REDACTED&page=3", serve.Error);
    }

    [Theory]
    [InlineData]
    [InlineData("-q")]
    public void Print_pac_says_that_the_script_needs_a_proxy_and_that_serve_is_none(params string[] quiet)
    {
        var (code, output, error) = Run(new[] { "serve", "--port", "8443", "--upstream", "api=http://127.0.0.1:9", "--allow", "*.corp.test", "--print-pac" }.Concat(quiet).ToArray());

        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("// Needs a proxy on 127.0.0.1:8443, for example: certapi mitm --port 8443", output);
        Assert.Contains("function FindProxyForURL(url, host) {", output);
        Assert.Contains("PROXY 127.0.0.1:8443", output);
        Assert.Contains("warning: serve is a gateway", error);
        Assert.Contains("certapi mitm --port 8443", error);
    }

    [Theory]
    [InlineData("GET", "/status/204")]
    [InlineData("GET", "/status/304")]
    [InlineData("GET", "/status/103")]
    [InlineData("HEAD", "/status/404")]
    [InlineData("HEAD", "/anything")]
    [InlineData("HEAD", "/sse")]
    public async Task Mock_sends_no_body_where_HTTP_has_none(string method, string path)
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        var answer = await Wire.SendAsync(mock.Port, $"{method} {path} HTTP/1.1", "Connection: close");

        Assert.StartsWith("HTTP/1.1 ", answer.Text);
        Assert.Equal("", answer.Body);
        if (path is "/status/204" or "/status/103") Assert.DoesNotContain("Content-Length", answer.Text);
    }

    [Fact]
    public async Task A_scenario_that_gives_a_204_a_body_is_told_that_it_is_not_sent()
    {
        using var dir = new Folder();
        string routes = dir.File("scenario.json", """
            { "routes": [ { "match": { "path": "/gone" }, "respond": { "status": 204, "body": "text" } }, { "match": { "path": "/here" }, "respond": { "status": 200, "body": "text" } } ] }
            """);
        var mock = await RunningCommand.StartAsync(port => new[] { "mock", "--port", $"{port}", "--routes", routes });
        await using (mock)
        {
            Assert.Equal("", (await Wire.SendAsync(mock.Port, "GET /gone HTTP/1.1", "Connection: close")).Body);
            Assert.Equal("text", (await Wire.SendAsync(mock.Port, "GET /here HTTP/1.1", "Connection: close")).Body);
        }
        Assert.Contains("declares a body for status 204", mock.Error);
        Assert.DoesNotContain("status 200", mock.Error);
    }

    [Theory]
    [InlineData("mock")]
    [InlineData("mitm")]
    public async Task Requests_are_answered_while_the_console_does_not_take_the_log(string command)
    {
        await using var site = Site();
        using var console = new HeldConsole("/held");
        var server = await RunningCommand.StartAsync(port => new[] { command, "--port", $"{port}" }.Concat(command == "mitm" ? new[] { "--no-auto-cert" } : Array.Empty<string>()), console);
        await using (server)
        {
            for (int i = 0; i < 4; i++)
            {
                string target = command == "mitm" ? $"{site.BaseUrl}/held/{i}" : $"/held/{i}";
                var answer = await Wire.SendAsync(server.Port, $"GET {target} HTTP/1.1", "Connection: close");
                Assert.StartsWith("HTTP/1.1 200", answer.Text);
                Assert.True(answer.Ended, "the response is there, but the request is still waiting for the console");
            }
            console.Release();
        }
        for (int i = 0; i < 4; i++) Assert.Contains($"/held/{i}", console.ToString());
    }

    [Fact]
    public void Mitm_that_cannot_start_leaves_an_earlier_capture_as_it_was()
    {
        using var dir = new Folder();
        string har = dir.File("mitm.har", "earlier"), openApi = dir.File("api.json", "earlier"), collection = dir.File("calls.json", "earlier");
        var taken = new TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        try
        {
            var (code, _, error) = Run("mitm", "--port", $"{((IPEndPoint)taken.LocalEndpoint).Port}", "--no-auto-cert",
                "--export-har", har, "--export-openapi", openApi, "--export-collection", collection);

            Assert.NotEqual(ExitCodes.Ok, code);
            Assert.DoesNotContain("Exported", error);
            Assert.All(new[] { har, openApi, collection }, f => Assert.Equal("earlier", File.ReadAllText(f)));
        }
        finally { taken.Stop(); }
    }

    [Theory]
    [InlineData("cors", "/x?token=hunter2", "--origin", "https://a.test")]
    [InlineData("cors", "/x?token=hunter2", "--origin", "https://a.test", "--json")]
    [InlineData("cors", "/x?token=hunter2", "--origin", "https://a.test", "--audit")]
    [InlineData("cors", "/x?token=hunter2", "--origin", "https://a.test", "--audit", "--json")]
    [InlineData("cors", "/x?token=hunter2", "--origin", "https://a.test", "--origin", "https://b.test", "--json")]
    [InlineData("cors", "/moved?token=hunter2", "--origin", "https://a.test")]
    [InlineData("cors", "/moved?token=hunter2", "--origin", "https://a.test", "--json")]
    [InlineData("bench", "/x?token=hunter2", "-n", "1")]
    [InlineData("crawl", "/x?token=hunter2")]
    public async Task An_address_is_printed_without_the_credentials_in_it(string command, string path, params string[] options)
    {
        await using var site = Site();
        // A browser follows no redirect from an address with a password in it, and cors says so.
        string address = path.StartsWith("/moved") ? site.BaseUrl : site.BaseUrl.Replace("//", "//user:hunter2@");
        var (_, output, error) = Run(new[] { command, address + path }.Concat(options).ToArray());

        Assert.Contains(path.Split('?')[0] + "?token=REDACTED", output + error);
        if (path.StartsWith("/moved")) Assert.Contains("/next?api_key=REDACTED", output);
        Assert.DoesNotContain(Secret, output + error);
        Assert.Contains(site.Requests, r => r.Path == path);   // what is sent is what was typed
    }

    [Theory]
    [Trait("Category", "WindowsOnly")]
    [InlineData("proxy", "http://127.0.0.1:9/x?token=hunter2")]
    [InlineData("proxy", "http://127.0.0.1:9/x?token=hunter2", "--json")]
    [InlineData("cors", "ws://127.0.0.1:9/x?token=hunter2", "--origin", "https://a.test")]
    [InlineData("cors", "ws://127.0.0.1:9/x?token=hunter2", "--origin", "https://a.test", "--json")]
    public void An_address_that_is_not_fetched_is_printed_without_its_credentials_too(params string[] args)
    {
        var (_, output, error) = Run(args);
        Assert.Contains("127.0.0.1:9/x?token=REDACTED", output);
        Assert.DoesNotContain(Secret, output + error);
    }

    internal static (int Code, string Output, string Error) Run(params string[] args)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        int code = CliApp.Run(args, output, error, services: RunningCommand.Services(CancellationToken.None));
        return (code, output.ToString(), error.ToString());
    }

    internal static async Task WaitUntil(Func<bool> done)
    {
        for (long until = Environment.TickCount64 + (long)Wire.Limit.TotalMilliseconds; !done();)
        {
            Assert.True(Environment.TickCount64 < until, "waited in vain");
            await Task.Delay(20);
        }
    }

    private static HttpClient Http2Client() => new(new SocketsHttpHandler { UseProxy = false })
    { Timeout = Wire.Limit, DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
}

/// <summary>browse in the real browser engine, where the machine has one.</summary>
[Trait("Category", "WindowsOnly")]
public class BrowseFolderTests
{
    [Fact]
    public void A_folder_the_browser_cannot_use_is_refused_before_the_browser_starts()
    {
        using var dir = new Folder();
        string file = dir.File("a-file", "");
        var (code, _, error) = ServersTests.Run("browse", "http://127.0.0.1:9/", "--user-data", Path.Combine(file, "data"));

        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("the browser cannot keep its data in", error);
        Assert.Contains("--user-data", error);
    }

    [Fact]
    public async Task Browse_keeps_its_cookies_in_the_folder_given_as_user_data()
    {
        using var dir = new Folder();
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "<title>t</title>", "Content-Type: text/html"));
        string[] browse = { "browse", site.BaseUrl + "/", "--no-proxy", "-q", "--timeout", "60", "--wait", "0", "--user-data", dir.At("kept"), "--script" };
        var first = ServersTests.Run(browse.Append("(() => { let had = document.cookie; document.cookie = 'login=1; max-age=600'; return had; })()").ToArray());
        if (first.Error.Contains("WebView2 Runtime is not installed")) return;
        Assert.True(first.Code == 0, first.Error);
        Assert.Equal("\"\"", first.Output.Trim());

        // The browser writes its cookies when it ends, a moment after the command.
        (int Code, string Output, string Error) second = default;
        for (int i = 0; i < 5 && second.Output?.Contains("login=1") != true; i++)
        {
            second = ServersTests.Run(browse.Append("document.cookie").ToArray());
            Assert.True(second.Code == 0, second.Error);
        }
        Assert.Equal("\"login=1\"", second.Output!.Trim());
    }

    [Fact]
    public async Task Browse_gives_up_on_a_script_that_never_ends()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "<title>t</title>", "Content-Type: text/html"));
        var run = Task.Run(() => ServersTests.Run("browse", site.BaseUrl + "/", "--no-proxy", "-q", "--timeout", "4", "--script", "while (true) { }"));
        var (code, _, error) = await run.WaitAsync(TimeSpan.FromSeconds(40));

        if (error.Contains("WebView2 Runtime is not installed")) return;
        Assert.Equal(ExitCodes.Failure, code);
        Assert.Contains("within 4 s", error);
    }
}

/// <summary>Who is still there, as the machine's TCP table tells it.</summary>
public class CallerWatchTests
{
    private static readonly IPEndPoint Here = new(IPAddress.Loopback, 8443), Caller = new(IPAddress.Loopback, 50_001), Other = new(IPAddress.Loopback, 50_002);

    private static CallerWatch Watch(Func<IEnumerable<CallerWatch.Connection>> table) => new(TimeSpan.FromMilliseconds(20), table);

    private static async Task<bool> LeavesAsync(CallerWatch.Caller caller, TimeSpan within)
    {
        try { await Task.Delay(within, caller.Token); return false; }
        catch (OperationCanceledException) { return caller.Left; }
    }

    [Theory]
    [InlineData(TcpState.CloseWait)]
    [InlineData(TcpState.LastAck)]
    [InlineData(TcpState.Closed)]
    public async Task A_caller_that_closed_its_end_has_left(TcpState state)
    {
        using var watch = Watch(() => new[] { new CallerWatch.Connection(Here, Caller, state), new CallerWatch.Connection(Here, Other, TcpState.Established) });
        using var left = watch.Watch(Here, Caller, CancellationToken.None);
        using var stays = watch.Watch(Here, Other, CancellationToken.None);
        Assert.True(await LeavesAsync(left, Wire.Limit));
        Assert.False(stays.Token.IsCancellationRequested);
    }

    [Fact]
    public async Task A_connection_that_disappears_from_the_table_was_reset()
    {
        bool there = true;
        int looks = 0;
        using var watch = Watch(() => Interlocked.Increment(ref looks) > 0 && there ? new[] { new CallerWatch.Connection(Here, Caller, TcpState.Established) } : Array.Empty<CallerWatch.Connection>());
        using var caller = watch.Watch(Here, Caller, CancellationToken.None);
        int before = Volatile.Read(ref looks);
        await ServersTests.WaitUntil(() => Volatile.Read(ref looks) >= before + 2);   // it has been seen there
        Assert.False(await LeavesAsync(caller, TimeSpan.FromMilliseconds(300)));
        there = false;
        Assert.True(await LeavesAsync(caller, Wire.Limit));
    }

    [Fact]
    public async Task A_connection_that_was_never_in_the_table_says_nothing_about_its_caller()
    {
        using var watch = Watch(() => new[] { new CallerWatch.Connection(Here, Other, TcpState.Established) }.Where(_ => false));
        using var caller = watch.Watch(Here, Caller, CancellationToken.None);
        Assert.False(await LeavesAsync(caller, TimeSpan.FromMilliseconds(400)));
    }

    [Fact]
    public async Task An_address_is_found_in_whichever_way_the_listener_spells_it()
    {
        using var watch = Watch(() => new[] { new CallerWatch.Connection(Here, Caller, TcpState.CloseWait) });
        using var caller = watch.Watch(new IPEndPoint(IPAddress.Loopback.MapToIPv6(), Here.Port), new IPEndPoint(IPAddress.Loopback.MapToIPv6(), Caller.Port), CancellationToken.None);
        Assert.True(await LeavesAsync(caller, Wire.Limit));
    }
}

/// <summary>mitm --system-proxy against a stand-in for the Windows setting: a test never touches the
/// real one.</summary>
public class MitmSystemProxyTests
{
    private sealed class ProxySetting : ISystemProxyValues
    {
        public int? Enable { get; set; }
        private string? _server;
        public string? Server { get => _server; set { _server = value; ServerWrites++; } }
        public string? Override { get => _override; set { if (RefusesOverride) throw new UnauthorizedAccessException("policy"); _override = value; } }
        private string? _override;
        public bool RefusesOverride;
        public int ServerWrites;
        public Action Announced = () => { };
        public void Announce() => Announced();
        public (int?, string?, string?) Now => (Enable, _server, _override);
        public ProxySetting(int? enable, string? server, string? around) => (Enable, _server, _override) = (enable, server, around);
    }

    private static Task<RunningCommand> Mitm(ProxySetting setting, string record, params string[] options) =>
        RunningCommand.StartAsync(port => new[] { "--port", $"{port}", "--no-auto-cert" }.Concat(options),
            run: (args, output, error, services) => MitmCommand.Run(new Args(args, "mitm"), output, error, services, setting, record));

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task The_setting_is_put_back_when_mitm_stops()
    {
        using var dir = new Folder();
        var setting = new ProxySetting(0, "corp.test:8080", null);
        string record = dir.At("record.json");
        await using (var mitm = await Mitm(setting, record, "--system-proxy"))
        {
            await ServersTests.WaitUntil(() => setting.Enable == 1);
            Assert.Equal((1, $"127.0.0.1:{mitm.Port}", "<local>"), setting.Now);
            Assert.True(File.Exists(record));
        }
        Assert.Equal((0, "corp.test:8080", null), setting.Now);
        Assert.False(File.Exists(record));
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData]
    [InlineData("--system-proxy")]
    public async Task A_setting_that_a_killed_run_left_behind_is_put_back_by_the_next(params string[] options)
    {
        using var dir = new Folder();
        int dead = ServeFixture.FreePort();
        var setting = new ProxySetting(1, $"127.0.0.1:{dead}", "<local>");
        string record = dir.At("record.json");
        new SystemProxyRecord(dead, 1, "corp.test:8080", "*.corp.test").Write(record);

        var mitm = await Mitm(setting, record, options);
        await mitm.DisposeAsync();

        Assert.Equal((1, "corp.test:8080", "*.corp.test"), setting.Now);
        Assert.Contains("restored the Windows proxy setting", mitm.Error);
        Assert.False(File.Exists(record));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_setting_that_somebody_changed_since_is_left_as_it_is()
    {
        using var dir = new Folder();
        string record = dir.At("record.json");
        new SystemProxyRecord(ServeFixture.FreePort(), 0, null, null).Write(record);
        var setting = new ProxySetting(1, "corp.test:9090", null);
        await using (await Mitm(setting, record)) { }
        Assert.Equal((1, "corp.test:9090", null), setting.Now);
        Assert.False(File.Exists(record));

        await using (await Mitm(setting, record, "--system-proxy"))
        {
            await ServersTests.WaitUntil(() => setting.Enable == 1 && setting.Server!.StartsWith("127."));
            setting.Server = "other.test:1";
        }
        Assert.Equal("other.test:1", setting.Server);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task The_setting_of_a_run_that_is_still_going_is_not_taken_from_it()
    {
        using var dir = new Folder();
        var setting = new ProxySetting(null, null, null);
        string record = dir.At("record.json");
        await using (var first = await Mitm(setting, record, "--system-proxy"))
        {
            await ServersTests.WaitUntil(() => setting.Enable == 1);
            var refused = Assert.Throws<CliFailureException>(() => MitmCommand.Run(new Args(new[] { "--port", "0", "--no-auto-cert", "--system-proxy" }, "mitm"),
                TextWriter.Null, TextWriter.Null, RunningCommand.Services(CancellationToken.None), setting, record));
            Assert.Contains($"127.0.0.1:{first.Port}", refused.Message);
            await using (await Mitm(setting, record)) { }
            Assert.Equal((1, $"127.0.0.1:{first.Port}", "<local>"), setting.Now);
        }
        Assert.Equal((null, null, null), setting.Now);
    }

    [Fact]
    public void A_change_that_Windows_refuses_half_way_is_undone()
    {
        using var dir = new Folder();
        var setting = new ProxySetting(0, "corp.test:8080", null) { RefusesOverride = true };
        Assert.Throws<UnauthorizedAccessException>(() => WinInetSystemProxy.Enable(8888, setting, dir.At("record.json")));
        Assert.Equal(0, setting.Enable);
        Assert.Equal("corp.test:8080", setting.Server);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("{\"port\":\"x\"}")]
    public void A_record_that_cannot_be_read_changes_nothing(string text)
    {
        using var dir = new Folder();
        var setting = new ProxySetting(1, "127.0.0.1:8888", null);
        Assert.Null(WinInetSystemProxy.RepairLeftover(setting, dir.File("record.json", text), _ => false, out int? inUse));
        Assert.Null(inUse);
        Assert.Equal((1, "127.0.0.1:8888", null), setting.Now);
    }
}

[CollectionDefinition(nameof(ConsoleCloseTests), DisableParallelization = true)]
public sealed class ConsoleCloseTestsCollection { }

/// <summary>What Windows tells a process whose console window is closed reaches every command that
/// runs in it, so these tests run while no other does.</summary>
[Collection(nameof(ConsoleCloseTests))]
public class ConsoleCloseTests
{
    [Theory]
    [InlineData(ConsoleClose.WindowClosed)]
    [InlineData(ConsoleClose.UserSignsOut)]
    [InlineData(ConsoleClose.MachineShutsDown)]
    public async Task The_captures_of_serve_and_mitm_are_on_disk_before_Windows_ends_the_process(uint signal)
    {
        using var dir = new Folder();
        string recording = dir.At("serve.har"), capture = dir.At("mitm.har");
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--record", recording });
        await using var mitm = await RunningCommand.StartAsync(port => new[] { "mitm", "--port", $"{port}", "--no-auto-cert", "--export-har", capture });
        await Wire.SendAsync(serve.Port, "GET /by-serve HTTP/1.1", "Connection: close");
        await Wire.SendAsync(mitm.Port, $"GET {site.BaseUrl}/by-mitm HTTP/1.1", "Connection: close");

        // The process may be gone as soon as this returns.
        Assert.True(ConsoleClose.OnSignal(signal));

        Assert.Contains("/by-serve", File.ReadAllText(recording));
        Assert.Contains("/by-mitm", File.ReadAllText(capture));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task The_proxy_setting_is_put_back_before_anything_is_exported()
    {
        using var dir = new Folder();
        string capture = dir.At("mitm.har");
        var setting = new RecordedSetting();
        await using var mitm = await RunningCommand.StartAsync(port => new[] { "--port", $"{port}", "--no-auto-cert", "--system-proxy", "--export-har", capture },
            run: (args, output, error, services) => MitmCommand.Run(new Args(args, "mitm"), output, error, services, setting, dir.At("record.json")));
        await ServersTests.WaitUntil(() => setting.Enable == 1);
        bool? exportedFirst = null;
        setting.Announced = () => exportedFirst ??= File.Exists(capture);

        Assert.True(ConsoleClose.OnSignal(ConsoleClose.WindowClosed));

        Assert.Equal((null, null), (setting.Enable, setting.Server));
        Assert.False(exportedFirst);
        Assert.True(File.Exists(capture));
        Assert.False(File.Exists(dir.At("record.json")));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    public async Task Ctrl_C_and_Ctrl_Break_are_left_to_their_own_handler(uint signal)
    {
        await using var mock = await RunningCommand.StartAsync(port => new[] { "mitm", "--port", $"{port}", "--no-auto-cert" });
        Assert.False(ConsoleClose.OnSignal(signal));
        await Task.Delay(100);
        Assert.False(mock.HasEnded);
    }

    [Fact]
    public void Nothing_is_waited_for_when_no_command_runs() => Assert.False(ConsoleClose.OnSignal(ConsoleClose.WindowClosed));

    private sealed class RecordedSetting : ISystemProxyValues
    {
        public int? Enable { get; set; }
        public string? Server { get; set; }
        public string? Override { get; set; }
        public Action Announced = () => { };
        public void Announce() => Announced();
    }
}

/// <summary>A command that runs until it is stopped, in this process and on a port of its own.</summary>
internal sealed class RunningCommand : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly TextWriter _output, _error;
    private readonly Task<int> _run;

    public int Port { get; }
    public string Origin => $"http://127.0.0.1:{Port}";
    public string Error => _error.ToString()!;
    public bool HasEnded => _run.IsCompleted;

    public static CliServices Services(CancellationToken cancel) => new()
    {
        Cancel = cancel, UserConfigPath = null,
        LiveStatePath = Path.Combine(Path.GetTempPath(), $"certapi-servers-test-{Guid.NewGuid():N}.json"),
        ListCertificates = _ => Array.Empty<CertificateInfo>()
    };

    private RunningCommand(int port, string[] args, TextWriter? console, Func<string[], TextWriter, TextWriter, CliServices, int>? run)
    {
        Port = port;
        _output = console ?? new HeldConsole(marker: null);
        _error = console ?? new HeldConsole(marker: null);
        run ??= (a, o, e, services) => CliApp.Run(a, o, e, services: services);
        _run = Task.Factory.StartNew(() => run(args, _output, _error, Services(_stop.Token)), TaskCreationOptions.LongRunning);
    }

    /// <summary>Starts it and waits until it listens; again on another port when somebody took the first.</summary>
    public static async Task<RunningCommand> StartAsync(Func<int, IEnumerable<string>> args, TextWriter? console = null,
        Func<string[], TextWriter, TextWriter, CliServices, int>? run = null)
    {
        for (int attempt = 0; ; attempt++)
        {
            int port = ServeFixture.FreePort();
            var command = new RunningCommand(port, args(port).ToArray(), console, run);
            for (long until = Environment.TickCount64 + 20_000; !command.HasEnded && Environment.TickCount64 < until;)
            {
                if (IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(l => l.Port == port) && !command.HasEnded) return command;
                await Task.Delay(20);
            }
            string said = command.HasEnded && command._run.IsFaulted ? command._run.Exception!.ToString() : command.Error;
            await command.DisposeAsync();
            Assert.True(attempt < 3, $"did not start: {said}");
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { _stop.Cancel(); } catch (ObjectDisposedException) { return; }
        try { await _run.WaitAsync(ServeFixture.Limit); } catch { /* the test's assertions are the verdict */ }
        _stop.Dispose();
    }
}

/// <summary>One request on a connection of its own, and what comes back, byte for byte.</summary>
internal static class Wire
{
    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    internal sealed record Answer(string Text, bool Ended)
    {
        public string Body => Text.IndexOf("\r\n\r\n", StringComparison.Ordinal) is >= 0 and var i ? Text[(i + 4)..] : "";
    }

    /// <summary>Lines after an empty one are the body. Reads until the response is complete by its
    /// Content-Length or, where it has none, until the other side ends the connection.</summary>
    public static async Task<Answer> SendAsync(int port, params string[] lines)
    {
        int blank = Array.IndexOf(lines, "");
        var head = lines.Take(blank < 0 ? lines.Length : blank).ToList();
        head.Insert(1, $"Host: 127.0.0.1:{port}");
        string request = string.Join("\r\n", head) + "\r\n\r\n" + (blank < 0 ? "" : string.Join("\r\n", lines.Skip(blank + 1)));

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.UTF8.GetBytes(request));
        using var received = new MemoryStream();
        var buffer = new byte[65_536];
        bool closes = head.Contains("Connection: close");
        // Short of the timeout that serve itself would answer with.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(7));
        bool ended = false;
        try
        {
            while (!ended)
            {
                int n = await stream.ReadAsync(buffer, limit.Token);
                if (n == 0) { ended = true; break; }
                received.Write(buffer, 0, n);
                if (!closes && Complete(Encoding.Latin1.GetString(received.ToArray()))) break;
            }
        }
        catch (IOException) { ended = true; }
        catch (OperationCanceledException) { /* still open */ }
        return new Answer(Encoding.Latin1.GetString(received.ToArray()), ended);
    }

    private static bool Complete(string text)
    {
        int end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (end < 0) return false;
        string? length = text[..end].Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
        return length is not null && text.Length - end - 4 >= int.Parse(length.Split(':')[1]);
    }

    public static byte[] Frame(byte type, byte flags, int stream, byte[] payload)
    {
        var frame = new byte[9 + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame, payload.Length << 8);
        frame[3] = type;
        frame[4] = flags;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5), stream);
        payload.CopyTo(frame, 9);
        return frame;
    }

    /// <summary>A GET as one HEADERS frame, every field a literal.</summary>
    public static byte[] Http2Get(int stream, string path)
    {
        var block = new List<byte>();
        foreach (var (name, value) in new[] { (":method", "GET"), (":scheme", "http"), (":path", path), (":authority", "127.0.0.1") })
        {
            block.Add(0);
            foreach (string text in new[] { name, value }) { block.Add((byte)text.Length); block.AddRange(Encoding.ASCII.GetBytes(text)); }
        }
        return Frame(1, 0x05, stream, block.ToArray());
    }
}

/// <summary>A site on keep-alive connections that starts an event stream and says no more
/// (<c>/events</c>), never answers (<c>/silence</c>), sends more than anybody buffers
/// (<c>/large</c>), and is otherwise well.</summary>
internal class QuietSite : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentBag<TcpClient> _connections = new();
    private int _quiet, _dropped;

    public string BaseUrl => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
    /// <summary>Requests that are kept waiting, and how many of those the gateway has given up.</summary>
    public int Quiet => Volatile.Read(ref _quiet);
    public int Dropped => Volatile.Read(ref _dropped);

    public QuietSite()
    {
        _listener.Start(64);
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync();
                    client.NoDelay = true;
                    _connections.Add(client);
                    _ = Task.Run(() => ServeAsync(client));
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { /* stopped */ }
        });
    }

    private async Task ServeAsync(TcpClient client)
    {
        bool quiet = false;
        try
        {
            var stream = client.GetStream();
            var buffer = new byte[65_536];
            string pending = "";
            while (true)
            {
                int n = await stream.ReadAsync(buffer);
                if (n == 0) break;
                pending += Encoding.Latin1.GetString(buffer, 0, n);
                int end = pending.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (end < 0) continue;
                string head = pending[..end];
                pending = pending[(end + 4)..];
                quiet = head.Split(' ')[1] is "/events" or "/silence";
                await AnswerAsync(stream, head);
                if (quiet) Interlocked.Increment(ref _quiet);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { /* the gateway closed it */ }
        if (quiet) Interlocked.Increment(ref _dropped);
        client.Dispose();
    }

    protected virtual async Task AnswerAsync(NetworkStream stream, string head)
    {
        string path = head.Split(' ')[1];
        if (path == "/silence") return;
        if (path == "/large")
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n"));
            var block = Enumerable.Repeat((byte)'z', 1_000_000).ToArray();
            for (int i = 0; i < 100; i++) await stream.WriteAsync(block);
            return;
        }
        await stream.WriteAsync(Encoding.ASCII.GetBytes(path == "/events"
            ? "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n"
            : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    }

    public ValueTask DisposeAsync()
    {
        _listener.Stop();
        foreach (var client in _connections) client.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>A site behind a Windows sign-in, whose 401 carries a page that arrives after its head.
/// It takes the first token on the connection that it was challenged on: Windows does not sign in
/// to a loopback address any further than that.</summary>
internal sealed class ChallengingSite(int pageBytes, TimeSpan pageAfter) : QuietSite
{
    private readonly ConcurrentDictionary<NetworkStream, bool> _challenged = new();

    protected override async Task AnswerAsync(NetworkStream stream, string head)
    {
        if (head.Contains("Authorization: NTLM ", StringComparison.OrdinalIgnoreCase) && _challenged.ContainsKey(stream))
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nsigned in"));
            return;
        }
        _challenged[stream] = true;
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: {pageBytes}\r\n\r\n"));
        if (pageAfter > TimeSpan.Zero) await Task.Delay(pageAfter);
        await stream.WriteAsync(new byte[pageBytes]);
    }
}

/// <summary>A console that several threads write to. From the first line that contains the marker, as
/// when text is selected in it, every write waits until it is released.</summary>
internal sealed class HeldConsole(string? marker) : TextWriter
{
    private readonly ManualResetEventSlim _free = new(false);
    private readonly StringBuilder _text = new();
    private volatile bool _held;

    public override Encoding Encoding => Encoding.UTF8;
    public void Release() => _free.Set();
    public override void Write(char value) => Write(value.ToString());
    public override void WriteLine(string? value) => Write(value + "\n");
    public override void Write(string? value)
    {
        if (marker is not null && value?.Contains(marker) == true) _held = true;
        if (_held) _free.Wait();
        lock (_text) _text.Append(value);
    }
    public override string ToString() { lock (_text) return _text.ToString(); }
    protected override void Dispose(bool disposing) { _free.Set(); base.Dispose(disposing); }
}

/// <summary>A temporary folder that goes with the test.</summary>
internal sealed class Folder : IDisposable
{
    private readonly string _path = Directory.CreateTempSubdirectory("certapi-servers-").FullName;
    public string At(string name) => Path.Combine(_path, name);
    public string File(string name, string text) { System.IO.File.WriteAllText(At(name), text); return At(name); }
    public void Dispose()
    {
        for (int i = 0; ; i++)
        {
            try { Directory.Delete(_path, recursive: true); return; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (i == 150) return;   // a browser that is still going keeps its folder for a while
                Thread.Sleep(100);
            }
        }
    }
}
