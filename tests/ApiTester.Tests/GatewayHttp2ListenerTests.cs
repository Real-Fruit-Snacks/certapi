using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests.Servers;

/// <summary>What `serve` promises holds with --h2-listener as well: its own endpoints, the limit on
/// requests at once, a line for each request, the limit on a body and an answer an HTTP/1.0 caller
/// can read.</summary>
public class GatewayHttp2ListenerTests
{
    /// <summary>Answers "ok", and a path under /held only once it is let go.</summary>
    private sealed class Site : IDisposable
    {
        private readonly TaskCompletionSource _letGo = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly StreamsKit.Peer _peer;
        private int _seen, _held;
        public string BaseUrl => _peer.Http().TrimEnd('/');
        public int Seen => Volatile.Read(ref _seen);
        public int Held => Volatile.Read(ref _held);
        public void LetGo() => _letGo.TrySetResult();

        public Site() => _peer = new StreamsKit.Peer(async (stream, stop) =>
        {
            var head = new StringBuilder();
            var one = new byte[1];
            while (!head.ToString().EndsWith("\r\n\r\n") && await stream.ReadAsync(one, stop) == 1) head.Append((char)one[0]);
            if (head.Length == 0) return;
            Interlocked.Increment(ref _seen);
            string path = head.ToString().Split(' ')[1];
            if (path.StartsWith("/held"))
            {
                Interlocked.Increment(ref _held);
                await _letGo.Task.WaitAsync(stop);
            }
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nConnection: close\r\n" + (path == "/chunked"
                ? "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n" : "Content-Length: 2\r\n\r\nok")), stop);
        });

        public void Dispose() => _peer.Dispose();
    }

    private static Task<RunningCommand> Serve(Site site, params string[] options) =>
        RunningCommand.StartAsync(port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--h2-listener" }.Concat(options));

    private static HttpClient Client(string version) => new(new SocketsHttpHandler { UseProxy = false })
    { Timeout = Wire.Limit, DefaultRequestVersion = Version.Parse(version), DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };

    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task The_gateway_s_own_endpoints_are_answered_by_the_gateway(string version)
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--token", "a-long-enough-token");
        using var http = Client(version);
        foreach (string path in new[] { "/_certapi/health", "/_certapi/routes", "/_certapi/other" })
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(serve.Origin + path)).StatusCode);

        http.DefaultRequestHeaders.Add("X-Certapi-Token", "a-long-enough-token");
        using var health = await http.GetAsync(serve.Origin + "/_certapi/health");
        Assert.Equal("application/json", health.Content.Headers.ContentType!.MediaType);
        using (var state = JsonDocument.Parse(await health.Content.ReadAsStringAsync()))
        {
            Assert.Equal("ok", state.RootElement.GetProperty("status").GetString());
            Assert.True(state.RootElement.GetProperty("load").GetProperty("requests").GetInt64() >= 4);
        }
        using var routes = JsonDocument.Parse(await http.GetStringAsync(serve.Origin + "/_CertAPI/routes?x=1"));
        Assert.StartsWith(site.BaseUrl, routes.RootElement.GetProperty("routes")[0].GetProperty("upstream").GetString());
        Assert.Equal(64 * 1024 * 1024, routes.RootElement.GetProperty("maxBody").GetInt64());
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync(serve.Origin + "/_certapi/other")).StatusCode);
        using var head = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, serve.Origin + "/_certapi/health")
        { Version = http.DefaultRequestVersion, VersionPolicy = HttpVersionPolicy.RequestVersionExact });
        Assert.Equal(HttpStatusCode.OK, head.StatusCode);
        Assert.Equal(0, site.Seen);
    }

    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task One_request_more_than_max_requests_is_answered_503_at_once(string version)
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--max-requests", "2");
        using var http = Client(version);
        var held = new[] { http.GetAsync(serve.Origin + "/held/1"), http.GetAsync(serve.Origin + "/held/2") };
        await ServersTests.WaitUntil(() => site.Held == 2);

        using var refused = await http.PostAsync(serve.Origin + "/more", new StringContent("a body that nobody reads"));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        Assert.Equal("1", Assert.Single(refused.Headers.GetValues("Retry-After")));
        Assert.Equal("503 Service Unavailable: the gateway is already handling 2 requests (--max-requests).", await refused.Content.ReadAsStringAsync());
        using (var state = JsonDocument.Parse(await http.GetStringAsync(serve.Origin + "/_certapi/health")))
        {
            var load = state.RootElement.GetProperty("load");
            Assert.Equal(2, load.GetProperty("inFlight").GetInt32());
            Assert.Equal(1, load.GetProperty("turnedAway").GetInt32());
        }
        Assert.Equal(2, site.Seen);
        await ServersTests.WaitUntil(() => serve.Error.Contains("POST   /more  -> 503 (busy: 2 requests in flight, --max-requests)"));

        site.LetGo();
        foreach (var one in held) Assert.Equal(HttpStatusCode.OK, (await one).StatusCode);
        // Their places are free again a moment after their answers have arrived.
        await ServersTests.WaitUntil(() => http.GetAsync(serve.Origin + "/after").GetAwaiter().GetResult().StatusCode == HttpStatusCode.OK);
    }

    [Fact]
    public async Task An_HTTP_2_upload_past_the_limit_is_refused_before_its_body_and_a_reset_one_frees_its_place()
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--max-requests", "1");
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, serve.Port);
        var stream = client.GetStream();
        byte[] post = Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
        { new(":method", "POST"), new(":scheme", "http"), new(":path", "/up"), new(":authority", "127.0.0.1") });
        await stream.WriteAsync(Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        await stream.WriteAsync(Wire.Frame(4, 0, 0, Array.Empty<byte>()));
        await stream.WriteAsync(Wire.Frame(1, 0x04, 1, post));   // END_HEADERS, and a body to come
        await stream.WriteAsync(Wire.Frame(1, 0x04, 3, post));

        using var limit = new CancellationTokenSource(Wire.Limit);
        async Task<(int Type, int Stream, byte[] Payload)> Next()
        {
            var head = new byte[9];
            await stream.ReadExactlyAsync(head, limit.Token);
            var payload = new byte[head[0] << 16 | head[1] << 8 | head[2]];
            await stream.ReadExactlyAsync(payload, limit.Token);
            return (head[3], BinaryPrimitives.ReadInt32BigEndian(head.AsSpan(5)), payload);
        }
        async Task<string> StatusOf(int id)
        {
            while (true)
                if (await Next() is (1, var on, var block) && on == id)
                    return new Http2GatewayServer.HpackDecoder().Decode(block).First(h => h.Name == ":status").Value;
        }

        Assert.Equal("503", await StatusOf(3));
        (int Type, int Stream, byte[] Payload) frame;
        do frame = await Next(); while (frame.Type != 3);
        Assert.Equal(3, frame.Stream);
        Assert.Equal(0, BinaryPrimitives.ReadInt32BigEndian(frame.Payload));   // NO_ERROR: stop sending, the answer is whole
        await stream.WriteAsync(Wire.Frame(0, 0x01, 3, new byte[100]));        // sent before that arrived

        await stream.WriteAsync(Wire.Frame(3, 0, 1, new byte[] { 0, 0, 0, 8 }));   // CANCEL
        await stream.WriteAsync(Wire.Http2Get(5, "/ok"));
        Assert.Equal("200", await StatusOf(5));
        await ServersTests.WaitUntil(() => serve.Error.Contains("POST   /up  -> given up: the caller has left"));
    }

    /// <summary>Trailers may follow a body whose request was answered before all of it was there. They end
    /// nothing but their own stream, and the header blocks after them still decode.</summary>
    [Theory]
    [InlineData("413")]
    [InlineData("503")]
    public async Task Trailers_after_an_early_answer_leave_the_connection_and_its_other_requests_alone(string early)
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--max-requests", early == "503" ? "1" : "9", "--max-body", "10");
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, serve.Port);
        var stream = client.GetStream();
        static byte[] Headers(string method, string path) => Http2GatewayServer.HpackEncoder.Encode(new KeyValuePair<string, string>[]
        { new(":method", method), new(":scheme", "http"), new(":path", path), new(":authority", "127.0.0.1") });
        await stream.WriteAsync(Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        await stream.WriteAsync(Wire.Frame(4, 0, 0, Array.Empty<byte>()));
        await stream.WriteAsync(Wire.Frame(1, 0x05, 1, Headers("GET", "/held")));
        await ServersTests.WaitUntil(() => site.Held == 1);

        await stream.WriteAsync(Wire.Frame(1, 0x04, 3, Headers("POST", "/up")));
        await stream.WriteAsync(Wire.Frame(0, 0x00, 3, new byte[100]));
        // The trailer's name goes into the decoder's table (0x40), and a later request refers to it there.
        byte[] trailer = [0x40, 5, .. "x-sum"u8, 2, .. "42"u8];
        await stream.WriteAsync(Wire.Frame(1, 0x01, 3, trailer[..4]));   // END_STREAM, in two frames
        await stream.WriteAsync(Wire.Frame(9, 0x04, 3, trailer[4..]));
        await ServersTests.WaitUntil(() => serve.Error.Contains($"POST   /up  -> {early} "));
        site.LetGo();

        using var limit = new CancellationTokenSource(Wire.Limit);
        var statuses = new Dictionary<int, string>();
        async Task AwaitAnswer(int id)
        {
            while (!statuses.ContainsKey(id))
            {
                var head = new byte[9];
                await stream.ReadExactlyAsync(head, limit.Token);
                var payload = new byte[head[0] << 16 | head[1] << 8 | head[2]];
                await stream.ReadExactlyAsync(payload, limit.Token);
                Assert.NotEqual(7, head[3]);   // GOAWAY
                if (head[3] == 1)
                    statuses[BinaryPrimitives.ReadInt32BigEndian(head.AsSpan(5))] =
                        new Http2GatewayServer.HpackDecoder().Decode(payload).First(h => h.Name == ":status").Value;
            }
        }
        await AwaitAnswer(1);
        await ServersTests.WaitUntil(() => serve.Error.Contains("GET    /held  -> 200"));
        await stream.WriteAsync(Wire.Frame(1, 0x05, 5, [.. Headers("GET", "/after"), 0x80 | 62]));   // the trailer's entry
        await AwaitAnswer(5);
        Assert.Equal((early, "200", "200"), (statuses[3], statuses[1], statuses[5]));
    }

    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task A_site_that_does_not_answer_in_time_is_a_504(string version)
    {
        using var site = new Site();
        await using var serve = await Serve(site, "--timeout", "1", "--retry", "0");
        using var http = Client(version);
        using var answer = await http.GetAsync(serve.Origin + "/held");
        Assert.Equal(HttpStatusCode.GatewayTimeout, answer.StatusCode);
        await ServersTests.WaitUntil(() => serve.Error.Contains("GET    /held  -> 504 ("));
    }

    [Fact]
    public async Task The_health_line_is_written_under_quiet_too()
    {
        using var site = new Site();
        await using var serve = await RunningCommand.StartAsync(
            port => new[] { "serve", site.BaseUrl, "--port", $"{port}", "--h2-listener", "-q" },
            run: (args, output, error, services) => CliApp.Run(args, output, error, services: new CliServices
            {
                Cancel = services.Cancel, UserConfigPath = null, LiveStatePath = services.LiveStatePath,
                ListCertificates = services.ListCertificates, ServeHealthInterval = TimeSpan.FromMilliseconds(200)
            }));
        await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close");
        await ServersTests.WaitUntil(() => Regex.IsMatch(serve.Error, @"health \d\d:\d\d:\d\d: "));
    }

    [Fact]
    public async Task Both_listeners_write_the_same_line_for_a_request()
    {
        using var site = new Site();
        using var gone = new Site();
        gone.Dispose();
        async Task<string[]> LinesOf(params string[] listener)
        {
            var serve = await RunningCommand.StartAsync(port => new[]
            {
                "serve", "--port", $"{port}", "--upstream", $"api={site.BaseUrl}", "--upstream", $"gone={gone.BaseUrl}", "--token", "a-long-enough-token", "--max-body", "10"
            }.Concat(listener));
            await using (serve)
            {
                const string token = "X-Certapi-Token: a-long-enough-token";
                await Wire.SendAsync(serve.Port, "GET /api/x?token=hunter2&page=2 HTTP/1.1", token, "Connection: close");
                await Wire.SendAsync(serve.Port, "DELETE /api/x HTTP/1.1", "Connection: close");
                await Wire.SendAsync(serve.Port, "GET /nowhere HTTP/1.1", token, "Connection: close");
                await Wire.SendAsync(serve.Port, "GET /_certapi/health HTTP/1.1", token, "Connection: close");
                await Wire.SendAsync(serve.Port, "GET /api/y HTTP/1.1", token, "Sec-Fetch-Site: cross-site", "Origin: https://evil.test", "Connection: close");
                await Wire.SendAsync(serve.Port, "POST /api/z HTTP/1.1", token, "Content-Length: 11", "Connection: close", "", "hello world");
                await Wire.SendAsync(serve.Port, "GET /gone/a HTTP/1.1", token, "Connection: close");
            }
            return serve.Error.Split('\n').Select(l => Regex.Replace(l.TrimEnd('\r'), @"\d+ ms", "N ms")).Where(l => l.Contains("  -> ")).ToArray();
        }

        string[] usual = await LinesOf(), http2 = await LinesOf("--h2-listener");
        Assert.Equal(7, usual.Length);
        Assert.Equal("GET    /api/x?token=REDACTED&page=2  -> 200  N ms", usual[0]);
        Assert.Equal(usual, http2);
    }

    [Fact]
    public async Task Quiet_keeps_the_request_lines_away()
    {
        using var site = new Site();
        var serve = await Serve(site, "-q");
        await using (serve) await Wire.SendAsync(serve.Port, "GET /x HTTP/1.1", "Connection: close");
        Assert.Equal("", serve.Error);
        Assert.Equal(1, site.Seen);
    }

    [Fact]
    public async Task A_control_character_in_an_address_does_not_reach_the_console()
    {
        using var site = new Site();
        var serve = await Serve(site);
        await using (serve) await Wire.SendAsync(serve.Port, "GET /x\u001b[2J HTTP/1.1", "Connection: close");
        Assert.Contains("GET    /x?[2J  -> ", serve.Error);
        Assert.DoesNotContain('\u001b', serve.Error);
    }

    [Fact]
    public async Task An_HTTP_1_0_caller_gets_the_body_itself_and_the_end_of_the_connection()
    {
        using var site = new Site();
        await using var serve = await Serve(site);
        var old = await Wire.SendAsync(serve.Port, "GET /chunked HTTP/1.0");
        Assert.Equal("abcde", old.Body);
        Assert.DoesNotContain("Transfer-Encoding", old.Text);
        Assert.True(old.Ended);

        var answer = await Wire.SendAsync(serve.Port, "GET /chunked HTTP/1.1", "Connection: close");
        Assert.Contains("\r\nTransfer-Encoding: chunked\r\n", answer.Text);
        Assert.EndsWith("0\r\n\r\n", answer.Body);
    }

    [Fact]
    public async Task A_body_has_a_limit_of_64_MB_that_the_table_names_and_max_body_changes()
    {
        using var site = new Site();
        await using var serve = await Serve(site);
        var answer = await Wire.SendAsync(serve.Port, "POST /up HTTP/1.1", "Content-Length: 70000000", "Connection: close");
        Assert.StartsWith("HTTP/1.1 413", answer.Text);
        Assert.Equal(0, site.Seen);
        await ServersTests.WaitUntil(() => serve.Error.Contains("POST   /up  -> 413 (body 70000000 > 67108864)"));

        Assert.Contains("max-body 67108864", ServersTests.Run("serve", site.BaseUrl, "--port", "8443", "--h2-listener", "--check").Output);
        Assert.Contains("max-body 104857600", ServersTests.Run("serve", site.BaseUrl, "--port", "8443", "--h2-listener", "--max-body", "100m", "--check").Output);
        Assert.Contains($"max-body {Array.MaxLength}", ServersTests.Run("serve", site.BaseUrl, "--port", "8443", "--h2-listener", "--max-body", "4g", "--check").Output);
        Assert.DoesNotContain("max-body", ServersTests.Run("serve", site.BaseUrl, "--port", "8443", "--check").Output);
    }
}
