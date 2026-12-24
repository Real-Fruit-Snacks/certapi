using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>The options that say where a connection goes lead there for `certapi serve` as they do for
/// `send`, whichever listener took the request and whatever kind of connection it is.</summary>
public class GatewayRoutingOptionsTests
{
    private static readonly HttpClient Http = ServeFixture.NewClient();

    private static StreamsKit.Peer Site(string name) => StreamsKit.Peer.Http("text/plain", name);

    private static Task<RunningCommand> ServeAsync(string upstream, bool h2, params string[] options) =>
        RunningCommand.StartAsync(port => ["serve", upstream, "--port", $"{port}", "--no-config", .. h2 ? new[] { "--h2-listener" } : [], .. options]);

    private static async Task<(int Status, string Body)> GetAsync(RunningCommand serve, string path = "/x")
    {
        using var response = await Http.GetAsync(serve.Origin + path);
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Connect_to_leads_to_the_other_server(bool h2)
    {
        using var named = Site("named");
        using var other = Site("other");
        await using var serve = await ServeAsync($"http://127.0.0.1:{named.Port}", h2, "--no-proxy",
            "--connect-to", $"127.0.0.1:{named.Port}:127.0.0.1:{other.Port}");

        Assert.Equal((200, "other"), await GetAsync(serve));
    }

    [Fact]
    public async Task Connect_to_and_resolve_lead_hosts_on_the_allow_list_and_websockets_too()
    {
        using var other = new StreamsKit.Peer(async (stream, ct) =>
        {
            using var socket = await StreamsKit.UpgradeAsync(stream, ct);
            await StreamsKit.SendAsync(socket, "other", ct);
            await StreamsKit.ReceiveAsync(socket, ct);
        });
        using var pinned = Site("pinned");
        await using var serve = await ServeAsync("http://nowhere.test:81", false, "--no-proxy", "--allow", "pinned.test", "--allow-upgrade",
            "--connect-to", $"nowhere.test:81:127.0.0.1:{other.Port}", "--resolve", $"pinned.test:{pinned.Port}:127.0.0.1");

        Assert.Equal((200, "pinned"), await GetAsync(serve, $"/_/http://pinned.test:{pinned.Port}/x"));

        using var client = new ClientWebSocket();
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        await client.ConnectAsync(new Uri($"ws://127.0.0.1:{serve.Port}/feed"), limit.Token);
        Assert.Equal("other", await StreamsKit.ReceiveAsync(client, limit.Token));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Interface_is_the_address_the_connection_leaves_from(bool h2)
    {
        using var site = Site("site");
        await using (var serve = await ServeAsync($"http://127.0.0.1:{site.Port}", h2, "--no-proxy", "--interface", "127.0.0.1"))
            Assert.Equal((200, "site"), await GetAsync(serve));
        // An address this machine does not have: nothing can leave from it.
        await using (var serve = await ServeAsync($"http://127.0.0.1:{site.Port}", h2, "--no-proxy", "--interface", "203.0.113.9"))
            Assert.Equal(502, (await GetAsync(serve)).Status);
    }

    [Fact]
    public async Task A_unix_socket_takes_the_place_of_the_network()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ca-{Guid.NewGuid():N}"[..14] + ".sock");
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen();
        try
        {
            var answered = Task.Run(async () =>
            {
                using var socket = await listener.AcceptAsync();
                await AnswerAsync(new NetworkStream(socket), "over the socket");
            });
            await using var serve = await ServeAsync("http://docker.test", false, "--unix-socket", path);

            Assert.Equal((200, "over the socket"), await GetAsync(serve));
            await answered.WaitAsync(ServeFixture.Limit);
        }
        finally { File.Delete(path); }

        await using (var serve = await ServeAsync("http://docker.test", false, "--unix-socket", path))
            Assert.Equal(502, (await GetAsync(serve)).Status);
    }

    [Fact]
    public async Task A_named_pipe_takes_the_place_of_the_network()
    {
        if (!OperatingSystem.IsWindows()) return;
        string name = $"certapi-test-{Guid.NewGuid():N}";
        await using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var answered = Task.Run(async () =>
        {
            await pipe.WaitForConnectionAsync();
            await AnswerAsync(pipe, "over the pipe");
        });
        await using (var serve = await ServeAsync("http://docker.test", false, "--named-pipe", name))
            Assert.Equal((200, "over the pipe"), await GetAsync(serve));
        await answered.WaitAsync(ServeFixture.Limit);

        using var site = Site("site");
        await using (var serve = await ServeAsync($"http://127.0.0.1:{site.Port}", false, "--named-pipe", name + "-none"))
        {
            var (status, body) = await GetAsync(serve);
            Assert.Equal(502, status);
            Assert.Contains($"no such named pipe: {name}-none", body);
        }
    }

    private static async Task AnswerAsync(Stream stream, string body)
    {
        await StreamsKit.HeadAsync(stream, CancellationToken.None);
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
        await stream.FlushAsync();
    }

    [Fact]
    public async Task A_proxy_header_is_in_the_CONNECT_and_a_refused_tunnel_is_told()
    {
        var asked = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var proxy = new StreamsKit.Peer(async (stream, ct) =>
        {
            asked.Enqueue(await StreamsKit.HeadAsync(stream, ct));
            await stream.WriteAsync("HTTP/1.1 403 Not here\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), ct);
        });
        await using var serve = await ServeAsync("https://up.test", false,
            "--proxy", proxy.Http(), "--proxy-header", "X-Tenant: t1");

        // The proxy answers each time, so it is never taken for one that is down.
        for (int i = 0; i < 7; i++)
        {
            var (status, body) = await GetAsync(serve);
            Assert.Equal(502, status);
            Assert.Contains("403 Not here", body);
        }
        Assert.All(asked, head =>
        {
            Assert.StartsWith("CONNECT up.test:443 HTTP/1.1", head);
            Assert.Contains("\r\nX-Tenant: t1\r\n", head);
        });
    }

    [Fact]
    public async Task A_proxy_header_is_on_the_request_for_a_plain_http_site()
    {
        await using var proxy = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "through"));
        await using var direct = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "direct"));
        await using var serve = await ServeAsync("http://up.test", false, "--upstream", $"near={direct.BaseUrl}",
            "--proxy", proxy.BaseUrl, "--noproxy", "127.0.0.1", "--proxy-header", "X-Tenant: t1");

        Assert.Equal((200, "through"), await GetAsync(serve));
        Assert.Equal((200, "direct"), await GetAsync(serve, "/near/x"));
        Assert.Equal("GET http://up.test/x HTTP/1.1", proxy.Requests.Single().RequestLine);
        Assert.Contains(proxy.Requests.Single().Headers, h => h.Key == "X-Tenant" && h.Value == "t1");
        Assert.DoesNotContain(direct.Requests.Single().Headers, h => h.Key == "X-Tenant");
    }

    [Fact]
    public async Task A_pac_script_decides_for_websockets_too()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var proxy = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            using var socket = await StreamsKit.UpgradeAsync(stream, ct);
            await StreamsKit.SendAsync(socket, "through", ct);
            await StreamsKit.ReceiveAsync(socket, ct);
        });
        using var pac = StreamsKit.Peer.Http("application/x-ns-proxy-autoconfig",
            $"function FindProxyForURL(url, host) {{ return \"PROXY 127.0.0.1:{proxy.Port}\"; }}");
        await using var serve = await ServeAsync("http://up.test", false, "--allow-upgrade", "--pac", pac.Http() + "proxy.pac");

        using var client = new ClientWebSocket();
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        await client.ConnectAsync(new Uri($"ws://127.0.0.1:{serve.Port}/feed"), limit.Token);
        Assert.Equal("through", await StreamsKit.ReceiveAsync(client, limit.Token));
    }

    [Fact]
    public async Task Http2_prior_knowledge_is_how_a_plain_http_site_is_spoken_to()
    {
        await using var behind = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "site"));
        await using var site = await ServeAsync(behind.BaseUrl, true, "--no-proxy");
        await using var serve = await ServeAsync(site.Origin, false, "--no-proxy", "--http2-prior-knowledge");

        Assert.Equal((200, "site"), await GetAsync(serve));
        await ServersTests.WaitUntil(() => serve.Error.Contains("HTTP/2"));
    }

    [Fact]
    public async Task A_websocket_goes_through_the_proxy_with_the_proxy_header()
    {
        string? asked = null;
        using var proxy = new StreamsKit.Peer(async (stream, ct) =>
        {
            asked = await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            using var socket = await StreamsKit.UpgradeAsync(stream, ct);
            await StreamsKit.SendAsync(socket, "through", ct);
            await StreamsKit.ReceiveAsync(socket, ct);
        });
        await using var serve = await ServeAsync("http://up.test", false, "--allow-upgrade",
            "--proxy", proxy.Http(), "--proxy-header", "X-Tenant: t1");

        using var client = new ClientWebSocket();
        using var limit = new CancellationTokenSource(ServeFixture.Limit);
        await client.ConnectAsync(new Uri($"ws://127.0.0.1:{serve.Port}/feed"), limit.Token);
        Assert.Equal("through", await StreamsKit.ReceiveAsync(client, limit.Token));
        Assert.StartsWith("CONNECT up.test:80 HTTP/1.1", asked);
        Assert.Contains("\r\nX-Tenant: t1\r\n", asked);
    }

    [Fact]
    public async Task A_shadow_follows_the_rules_that_name_its_host_and_no_others()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "site"));
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "other"));
        await using var shadow = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "shadow"));
        await using var serve = await ServeAsync("http://site.test:81", false, "--no-proxy", "--shadow", $"http://shadow.test:{shadow.Port}",
            "--connect-to", $"site.test:81:127.0.0.1:{site.Port}", "--connect-to", $"::127.0.0.1:{other.Port}",
            "--resolve", $"shadow.test:{shadow.Port}:127.0.0.1");

        Assert.Equal((200, "site"), await GetAsync(serve));
        await ServersTests.WaitUntil(() => !shadow.Requests.IsEmpty);
        Assert.Empty(other.Requests);
    }

    [Fact]
    public async Task A_host_that_does_not_answer_is_left_alone_when_it_was_reached_by_a_rule()
    {
        int closed = ServeFixture.FreePort();
        await using var serve = await ServeAsync("http://site.test:81", false, "--no-proxy", "--connect-to", $"site.test:81:127.0.0.1:{closed}");

        string body = "";
        for (int i = 0; i < 6; i++) (_, body) = await GetAsync(serve);
        Assert.Contains("certapi paused new connections", body);
    }

    [Fact]
    public void Options_that_contradict_each_other_are_refused_with_an_allow_list_too()
    {
        foreach (var sites in new[] { new[] { "http://up.test" }, ["--allow", "*.test"] })
        {
            var (code, _, error) = StreamsKit.Run(1, ["serve", .. sites, "--port", "1", "--check",
                "--proxy", "http://127.0.0.1:1", "--connect-to", "::127.0.0.1:1"]);
            Assert.Equal(2, code);
            Assert.Contains("--connect-to", error);
        }
    }
}
