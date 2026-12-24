using System.Collections.Concurrent;
using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A user and password in the address sign in as they do with curl, in every command, and are
/// not printed.</summary>
public class AddressCredentialsTests
{
    private static readonly string Expected = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("bob@corp:p w"));

    private static string With(string url) => url.Replace("//", "//bob%40corp:p%20w@");

    [Theory]
    [InlineData("send")]
    [InlineData("send", "--json")]
    [InlineData("curl")]
    [InlineData("bench", "-n", "2")]
    [InlineData("bench", "-n", "2", "--raw-engine")]
    [InlineData("doctor")]
    [InlineData("audit")]
    public async Task They_are_sent_and_not_printed(string command, params string[] rest)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        var r = Run(5, [command, With(server.BaseUrl) + "/x", .. rest]);
        Assert.NotEmpty(server.Requests);
        Assert.All(server.Requests, q => Assert.Equal(Expected, q.Header("Authorization")));
        Assert.DoesNotContain("p%20w", r.Out + r.Err);
    }

    [Fact]
    public async Task Sign_in_given_another_way_counts_more_and_another_host_gets_neither()
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        await using var server = new RawHttpServer(q => q.Path == "/away"
            ? RawHttpServer.Response(302, "Found", "", $"Location: {other.BaseUrl}/")
            : RawHttpServer.Response(200, "OK", "{}"));

        Run(5, "send", With(server.BaseUrl) + "/x", "--bearer", "typed");
        Assert.Equal("Bearer typed", Assert.Single(server.Requests).Header("Authorization"));

        Run(5, "send", With(server.BaseUrl) + "/away");
        Assert.Equal(Expected, server.Requests.Last().Header("Authorization"));
        Assert.Null(Assert.Single(other.Requests).Header("Authorization"));
    }

    /// <summary>A recording keeps the word REDACTED for the password: a replay must not try to sign in with it.</summary>
    [Fact]
    public async Task The_word_that_stands_for_a_password_is_not_sent_as_one()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string url = MarkdownSecrets.RedactUrl(With(server.BaseUrl) + "/x");
        Assert.Contains("REDACTED@", url);
        Assert.Equal(0, Run(5, "send", url).Code);
        Assert.Null(Assert.Single(server.Requests).Header("Authorization"));
    }

    [Fact]
    public void They_come_before_a_saved_token()
    {
        var state = new AppState { AutoTokens = true };
        state.SessionTokens.Add(new SessionToken { Origin = "https://api.test:443", Token = "saved" });
        var headers = new List<KeyValuePair<string, string>>();
        Assert.Null(TokenService.AutoAttach(state, "https://bob:pw@api.test/x", headers, out _));
        Assert.Empty(headers);
        Assert.NotNull(TokenService.AutoAttach(state, "https://api.test/x", headers, out _));
    }

    [Theory]
    [InlineData("sse")]
    [InlineData("ws")]
    [InlineData("subscribe")]
    [InlineData("signalr")]
    public void A_stream_signs_in_with_them(string command)
    {
        var seen = new ConcurrentQueue<string?>();
        using var server = new Peer(async (stream, ct) =>
        {
            seen.Enqueue(Header(await HeadAsync(stream, ct), "Authorization"));
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), ct);
        });
        string url = With(command == "ws" ? server.Ws : server.Http());
        var r = Run(5, command == "subscribe" ? ["graphql", "subscribe", url, "subscription{t}"]
            : command == "signalr" ? ["signalr", url, "--invoke", "X"] : [command, url]);
        Assert.Equal(1, r.Code);
        Assert.Equal(Expected, seen.First());
        Assert.DoesNotContain("p%20w", r.Out + r.Err);
    }

    [Fact]
    public void Mqtt_signs_in_with_them()
    {
        byte[] hello = [];
        using var broker = new Peer(async (stream, ct) =>
        {
            hello = (await PacketAsync(stream, ct)).Body;
            await stream.WriteAsync(new byte[] { 0x20, 2, 0, 5 }, ct);
        });
        var r = Run(5, "mqtt", With($"mqtt://127.0.0.1:{broker.Port}"), "-t", "a");
        Assert.Contains("connecting to mqtt://bob%40corp:REDACTED@127.0.0.1", r.Err);
        Assert.EndsWith("\0\u0008bob@corp\0\u0003p w", Encoding.UTF8.GetString(hello));
    }

    /// <summary>A hub can hand the client on to another service with a token for it. What the user typed
    /// for the hub is not for that service.</summary>
    [Fact]
    public async Task Signalr_sign_in_stays_with_the_hub_that_hands_it_on()
    {
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(403, "Forbidden"));
        await using var hub = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", $"{{\"url\":\"{other.BaseUrl}/client\",\"accessToken\":\"theirs\"}}"));
        await using var bare = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", $"{{\"url\":\"{other.BaseUrl}/client\"}}"));

        Run(5, "signalr", hub.BaseUrl + "/hub", "--invoke", "X", "--access-token", "mine", "-H", "Cookie: s=1", "-H", "X-Trace: t");
        Assert.Equal("Bearer mine", hub.Requests.Single().Header("Authorization"));
        var handedOn = Assert.Single(other.Requests);
        Assert.Equal("Bearer theirs", handedOn.Header("Authorization"));
        Assert.Null(handedOn.Header("Cookie"));
        Assert.Equal("t", handedOn.Header("X-Trace"));

        Run(5, "signalr", bare.BaseUrl + "/hub", "--invoke", "X", "--access-token", "mine");
        Assert.Null(other.Requests.Last().Header("Authorization"));
    }

    /// <summary>What the proxy saw on two sites is asked for on those two sites, not all on the first.</summary>
    [Fact]
    public void Captured_traffic_of_two_sites_is_exported_with_both_addresses()
    {
        MitmExchange Seen(string method, string url) => new(DateTime.UtcNow, method, url, 200, 1, 0, 2, "application/json", null, null, [], [], "{\"a\":1}");
        var endpoints = MitmProxy.BuildDiscoveredEndpoints(
            [Seen("GET", "https://a.test/v1/x"), Seen("GET", "https://b.test:8443/v1/x"), Seen("POST", "https://b.test:8443/v1/y")]);

        var state = AppState.FromJson(PortalMapper.BuildCollectionJson("Captured", "https://a.test", endpoints))!;
        var sites = Assert.Single(state.Collections).Children;
        Assert.Equal("a.test: GET https://a.test/v1/x | b.test:8443: GET https://b.test:8443/v1/x, POST https://b.test:8443/v1/y",
            string.Join(" | ", sites.Select(s => $"{s.Name}: " + string.Join(", ",
                s.Children.Select(c => $"{c.Request!.Method} {c.Request.BaseUrl}{c.Request.Path}")))));

        using var doc = System.Text.Json.JsonDocument.Parse(PortalMapper.BuildOpenApi31Json("Captured", "https://a.test", endpoints));
        var paths = doc.RootElement.GetProperty("paths");
        string Servers(string path, string method) => string.Join(" ", paths.GetProperty(path).GetProperty(method)
            .GetProperty("servers").EnumerateArray().Select(s => s.GetProperty("url").GetString()));
        Assert.Equal("https://a.test https://b.test:8443", Servers("/v1/x", "get"));
        Assert.Equal("https://b.test:8443", Servers("/v1/y", "post"));

        // One site: no folder of its own, and the document's server is enough.
        var one = MitmProxy.BuildDiscoveredEndpoints([Seen("GET", "https://a.test/v1/x")]);
        var single = AppState.FromJson(PortalMapper.BuildCollectionJson("Captured", "https://a.test", one))!;
        Assert.Equal("GET /v1/x", Assert.Single(Assert.Single(single.Collections).Children).Name);
        Assert.DoesNotContain("\"servers\"", PortalMapper.BuildOpenApi31Json("Captured", "https://a.test", one).Split("\"paths\"")[1]);
    }

    /// <summary>A page must not get at an environment variable by naming one: a saved request fills in every
    /// {{…}} it has when it is run.</summary>
    [Theory]
    [InlineData("html", "/api/{{env:PATH}}/list", "/api/%7B%7Benv:PATH%7D%7D/list")]
    [InlineData("js", "/api/{{env:PATH}}/list", "/api/%7B%7Benv:PATH%7D%7D/list")]
    [InlineData("js", "/api/{env:PATH}/list", "/api/{{id}}/list")]
    [InlineData("js", "/api/{ env:PATH }/${user}", "/api/{{id}}/{{id2}}")]
    [InlineData("js", "/a{{env:PATH}}${x}/{order_id}", "/a%7B%7Benv:PATH%7D%7D{{id}}/{{order_id}}")]
    public void What_a_page_writes_in_braces_reads_no_environment_variable(string source, string found, string saved)
    {
        var endpoints = new Dictionary<string, DiscoveredEndpoint>();
        PortalMapper.RecordEndpoint(endpoints, "GET", found, "http", source);
        var state = AppState.FromJson(PortalMapper.BuildCollectionJson("Mapped", "https://a.test", endpoints.Values.ToList()))!;
        string path = Assert.Single(Assert.Single(state.Collections).Children).Request!.Path;
        Assert.Equal(saved, path);
        Assert.DoesNotContain(VariableResolver.Resolve(path, new Dictionary<string, string>()).Unresolved, v => v.Contains("env:"));
    }
}
