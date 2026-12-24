using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ApiTester.Cli;
using ApiTester.Core;
using ApiTester.Tests.Cli;

namespace ApiTester.Tests.Servers;

/// <summary>A cookie, a file name or an address outside ASCII goes through `serve` as the bytes it
/// came as, whichever listener took it.</summary>
public class GatewayHeadBytesTests
{
    // Some bytes of the last two are control characters, or nothing at all, in a western code page.
    private const string Cookie = "name=café; city=Übersee Ä €; hi=Привет";

    /// <summary>The bytes of the text in UTF-8, one character for each.</summary>
    private static string Bytes(string text) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(text));

    /// <summary>A site that keeps each request head byte for byte and gives one answer.</summary>
    private sealed class Site : IDisposable
    {
        private readonly StreamsKit.Peer _peer;
        public ConcurrentQueue<string> Heads { get; } = new();
        public string BaseUrl => _peer.Http().TrimEnd('/');

        public Site(string headers = "") => _peer = new StreamsKit.Peer(async (stream, stop) =>
        {
            var head = new StringBuilder();
            var one = new byte[1];
            while (!head.ToString().EndsWith("\r\n\r\n") && await stream.ReadAsync(one, stop) == 1) head.Append((char)one[0]);
            // A close with the body unread resets the connection, and the answer can be lost with it.
            var length = System.Text.RegularExpressions.Regex.Match(head.ToString(), @"\r\nContent-Length: (\d+)");
            if (length.Success) await stream.ReadExactlyAsync(new byte[int.Parse(length.Groups[1].Value)], stop);
            Heads.Enqueue(head.ToString());
            await stream.WriteAsync(Encoding.UTF8.GetBytes($"HTTP/1.1 200 OK\r\n{headers}Content-Length: 2\r\nConnection: close\r\n\r\nok"), stop);
        });

        public void Dispose() => _peer.Dispose();
    }

    private static Task<RunningCommand> Serve(Site site, params string[] options) =>
        RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}" }.Concat(options));

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task What_a_user_typed_and_a_type_that_is_none_go_out_as_they_are(params string[] listener)
    {
        using var site = new Site();
        await using var serve = await Serve(site, listener.Length > 0 ? listener : ["--response-header", "X-City: Kraków", "--request-header", "X-Name: Zoë"]);
        var answer = await Wire.SendAsync(serve.Port, "POST /x HTTP/1.1", "Content-Type: foo", "Content-Length: 2", "Connection: close", "", "ab");

        string head = Assert.Single(site.Heads);
        Assert.Contains("\r\nContent-Type: foo\r\n", head);
        if (listener.Length > 0) return;   // --h2-listener changes no headers
        Assert.Contains($"\r\nX-City: {Bytes("Kraków")}\r\n", answer.Text);
        Assert.Contains($"\r\nX-Name: {Bytes("Zoë")}\r\n", head);
    }

    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task A_request_reaches_the_site_with_the_bytes_it_was_sent_with(params string[] listener)
    {
        using var site = new Site();
        await using var serve = await Serve(site, listener);
        var answer = await Wire.SendAsync(serve.Port, "POST /café/Ä?q=ü&p=€ HTTP/1.1", $"Cookie: {Cookie}", "X-Name: Zoë",
            "Content-Type: text/plain; name=\"Übersicht €.txt\"", "Content-Length: 0", "Connection: close");

        Assert.StartsWith("HTTP/1.1 200", answer.Text);
        string head = Assert.Single(site.Heads);
        Assert.StartsWith("POST /caf%C3%A9/%C3%84?q=%C3%BC&p=%E2%82%AC HTTP/1.1\r\n", head);
        Assert.Contains($"\r\nCookie: {Bytes(Cookie)}\r\n", head);
        Assert.Contains($"\r\nX-Name: {Bytes("Zoë")}\r\n", head);
        Assert.Contains(Bytes("name=\"Übersicht €.txt\""), head);
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task A_response_reaches_the_caller_with_the_bytes_the_site_sent(params string[] listener)
    {
        using var site = new Site("Content-Disposition: attachment; filename=\"Übersicht €.pdf\"\r\nLocation: /café\r\nContent-Location: /ü\r\n");
        await using var serve = await Serve(site, listener);
        var answer = await Wire.SendAsync(serve.Port, "GET / HTTP/1.1", "Connection: close");

        Assert.Contains($"\r\nContent-Disposition: attachment; filename=\"{Bytes("Übersicht €")}.pdf\"\r\n", answer.Text);
        Assert.Contains($"\r\nLocation: {Bytes("/café")}\r\n", answer.Text);
        Assert.Contains($"\r\nContent-Location: {Bytes("/ü")}\r\n", answer.Text);
    }

    [Fact]
    public async Task Over_HTTP_2_both_directions_carry_the_bytes_too()
    {
        using var site = new Site("Content-Disposition: attachment; filename=\"Übersicht €.pdf\"\r\n");
        await using var serve = await Serve(site, "--h2-listener");
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false,
            RequestHeaderEncodingSelector = (_, _) => Encoding.UTF8, ResponseHeaderEncodingSelector = (_, _) => Encoding.UTF8
        }) { Timeout = Wire.Limit };
        using var request = new HttpRequestMessage(HttpMethod.Get, serve.Origin + "/a") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        request.Headers.TryAddWithoutValidation("Cookie", Cookie);
        using var answer = await http.SendAsync(request);

        Assert.Contains($"\r\nCookie: {Bytes(Cookie)}\r\n", Assert.Single(site.Heads), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("attachment; filename=\"Übersicht €.pdf\"", Assert.Single(answer.Content.Headers.GetValues("Content-Disposition")));
    }

    [Fact]
    public async Task An_HTTP_2_path_is_percent_encoded_byte_by_byte()
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--h2-listener");
        byte[] headers = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
        { new(":method", "GET"), new(":scheme", "http"), new(":path", "/café?q=ü"), new(":authority", "127.0.0.1") });
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, serve.Port);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        await client.GetStream().WriteAsync(Wire.Frame(4, 0, 0, Array.Empty<byte>()));
        await client.GetStream().WriteAsync(Wire.Frame(1, 0x05, 1, headers));
        await ServersTests.WaitUntil(() => !site.Heads.IsEmpty);

        Assert.StartsWith("GET /caf%C3%A9?q=%C3%BC HTTP/1.1\r\n", Assert.Single(site.Heads));
    }

    [Fact]
    public async Task A_preflight_with_such_a_cookie_is_answered_and_the_gateway_goes_on()
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--cors");
        var preflight = await Wire.SendAsync(serve.Port, "OPTIONS /a HTTP/1.1", $"Cookie: {Cookie}", "Origin: http://localhost:3000",
            "Access-Control-Request-Method: GET", "Connection: close");
        Assert.StartsWith("HTTP/1.1 204", preflight.Text);
        Assert.StartsWith("HTTP/1.1 200", (await Wire.SendAsync(serve.Port, "GET /a HTTP/1.1", "Connection: close")).Text);
    }

    [Theory]
    [InlineData]
    [InlineData("--h2-listener")]
    public async Task A_header_that_a_user_sets_goes_out_as_UTF_8(params string[] listener)
    {
        using var site = new Site();
        using var dir = new Folder();
        string routes = dir.File("sites.json", $$"""{ "sites": [ { "name": "api", "url": "{{site.BaseUrl}}", "headers": { "X-Site": "Zoë €" } } ] }""");
        string[] typed = listener.Length == 0 ? new[] { "--request-header", "X-Typed: Zoë €" } : listener;
        await using var serve = await RunningCommand.StartAsync(port => new[] { "serve", "--routes", routes, "--port", $"{port}" }.Concat(typed));
        await Wire.SendAsync(serve.Port, "GET /api/a HTTP/1.1", "Connection: close");

        string head = Assert.Single(site.Heads);
        Assert.Contains($"\r\nX-Site: {Bytes("Zoë €")}\r\n", head);
        if (listener.Length == 0) Assert.Contains($"\r\nX-Typed: {Bytes("Zoë €")}\r\n", head);
    }

    [Fact]
    public async Task The_address_of_a_page_outside_ASCII_goes_to_the_site_as_the_Referer()
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--rewrite-origin");
        await Wire.SendAsync(serve.Port, "GET /a HTTP/1.1", $"Referer: {serve.Origin}/caf%C3%A9?q=a%20b", "Connection: close");

        Assert.Contains($"\r\nReferer: {site.BaseUrl}/caf%C3%A9?q=a%20b\r\n", Assert.Single(site.Heads));
    }

    [Fact]
    public async Task The_copy_that_serve_shadows_and_an_upgrade_carry_the_bytes_too()
    {
        using var site = new Site();
        using var shadow = new Site();
        await using var serve = await Serve(site, "--shadow", shadow.BaseUrl, "--allow-upgrade");
        await Wire.SendAsync(serve.Port, "GET /a HTTP/1.1", $"Cookie: {Cookie}", "Connection: close");
        await ServersTests.WaitUntil(() => !shadow.Heads.IsEmpty);
        Assert.Contains($"\r\nCookie: {Bytes(Cookie)}\r\n", Assert.Single(shadow.Heads));

        await Wire.SendAsync(serve.Port, "GET /café HTTP/1.1", $"Cookie: {Cookie}", "Connection: Upgrade", "Upgrade: websocket",
            "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==");
        Assert.Equal(2, site.Heads.Count);
        Assert.StartsWith("GET /caf%C3%A9 HTTP/1.1\r\n", site.Heads.Last());
        Assert.Contains($"\r\nCookie: {Bytes(Cookie)}\r\n", site.Heads.Last());
    }

    [Fact]
    public void An_absolute_redirect_with_such_an_address_still_comes_back_to_the_gateway()
    {
        var options = new BrowserOptions(false, null, false, RewriteLocation: true, false, new Uri("http://127.0.0.1:8080"));
        var headers = new KeyValuePair<string, string>[] { new("Location", Bytes("http://site.test/café")), new("Link", Bytes("<http://site.test/ü>; rel=next")) };
        var result = BrowserRewriter.RewriteResponseHeaders(headers, null, new GatewayRoute("/api", new Uri("http://site.test")), options, out _);

        Assert.Equal("http://127.0.0.1:8080/api/caf%C3%A9", result[0].Value);
        Assert.Equal("<http://127.0.0.1:8080/api/%C3%BC>; rel=next", result[1].Value);
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public async Task The_headers_read_from_the_request_s_own_bytes_are_the_ones_the_listener_reads()
    {
        // One of each header http.sys keeps by number, so a name in the wrong place shows, and some it keeps by name.
        string[] lines =
        {
            "Cache-Control: v0", "Connection: close", "Date: v2", "Keep-Alive: v3", "Pragma: v4", "Trailer: v5", "Upgrade: v7", "Via: v8",
            "Warning: v9", "Allow: v10", "Content-Length: 0", "Content-Type: v12", "Content-Encoding: v13", "Content-Language: v14",
            "Content-Location: v15", "Content-MD5: v16", "Content-Range: v17", "Expires: v18", "Last-Modified: v19", "Accept: v20",
            "Accept-Charset: v21", "Accept-Encoding: v22", "Accept-Language: v23", "Authorization: v24", "Cookie: v25", "From: v27",
            "If-Match: v29", "If-Modified-Since: v30", "If-None-Match: v31", "If-Range: v32", "If-Unmodified-Since: v33", "Max-Forwards: v34",
            "Proxy-Authorization: v35", "Referer: v36", "Range: v37", "TE: v38", "Translate: v39", "User-Agent: v40",
            "X-One: 1", "X-Empty:", "X-One: 2", "Origin: o"
        };
        int port = ServeFixture.FreePort();
        using var listener = new HttpListener { Prefixes = { $"http://127.0.0.1:{port}/" } };
        listener.Start();
        var sending = Wire.SendAsync(port, new[] { "GET /a HTTP/1.1" }.Concat(lines).ToArray());
        var context = await listener.GetContextAsync().WaitAsync(Wire.Limit);
        static string[] All(System.Collections.Specialized.NameValueCollection headers) =>
            Enumerable.Range(0, headers.Count).Select(i => headers.GetKey(i) + ": " + headers.Get(i)).ToArray();
        string[] own = All(RequestBytes.ReadHeaders(context.Request)), theirs = All(context.Request.Headers);
        context.Response.Close();
        await sending;

        Assert.Equal(theirs, own);
        Assert.True(own.Length >= lines.Length, string.Join(" | ", own));   // all of them, and Host
    }
}
