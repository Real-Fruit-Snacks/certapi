using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ApiTester.Cli;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>The streaming commands when the server refuses, and what they print and send.</summary>
public class StreamsTests
{
    [Theory]
    [InlineData(1008, "token expired", 0, 2, 1, "error: the server closed the connection after 0 of 2 expected messages: 1008 policy violation: token expired")]
    [InlineData(1011, "", 0, 0, 1, "error: the server closed the connection after 0 messages: 1011 internal server error")]
    [InlineData(1012, "", 1, 0, 1, "error: the server closed the connection after 1 message: 1012 service restart")]
    [InlineData(1000, "", 1, 2, 1, "error: the server closed the connection after 1 of 2 expected messages: 1000 normal closure")]
    [InlineData(1000, "", 1, 0, 0, "server closed the connection: 1000 normal closure.")]
    [InlineData(1001, "bye", 0, 0, 0, "server closed the connection: 1001 going away: bye.")]
    [InlineData(1000, "", 2, 2, 0, "closed (2 messages received).")]
    public void Ws_tells_a_clean_close_from_a_refusal(int code, string reason, int messages, int expect, int exit, string said)
    {
        using var server = new Peer(async (stream, ct) =>
        {
            await UpgradeAsync(stream, ct);
            for (int i = 0; i < messages; i++) await stream.WriteAsync(Frame(1, Encoding.UTF8.GetBytes("m" + i)), ct);
            await stream.WriteAsync(CloseFrame(code, reason), ct);
        });
        var r = Run(5, expect == 0 ? ["ws", server.Ws] : ["ws", server.Ws, "--expect", expect.ToString()]);
        Assert.Contains(said, r.Err);
        Assert.Equal(exit, r.Code);
    }

    [Theory]
    [InlineData("sse", "application/json", "{\"error\":\"no\"}", "answered with application/json, not an event stream: {\"error\":\"no\"}")]
    [InlineData("sse", "text/html", "<html>\n<title>Sign in</title>\n</html>", "answered with text/html, not an event stream: <html> <title>Sign in</title> </html>")]
    [InlineData("subscribe", "application/json", "{\"errors\":[{\"message\":\"no\"}]}", "[x] graphql error: [{\"message\":\"no\"}]")]
    [InlineData("subscribe", "text/html", "<html><title>Sign in</title></html>", "answered with text/html, not an event stream: <html><title>Sign in</title></html>")]
    public void An_answer_that_is_not_an_event_stream_is_an_error_that_shows_it(string command, string type, string body, string said)
    {
        using var server = Peer.Http(type, body);
        var r = Run(5, command == "sse" ? ["sse", server.Http()] : ["graphql", "subscribe", server.Http(), "subscription{t}"]);
        Assert.Contains(said, r.Err);
        Assert.Equal(1, r.Code);
        Assert.Equal("", r.Out);
    }

    [Fact]
    public void A_refused_subscription_goes_to_stdout_under_json()
    {
        using var server = Peer.Http("application/json", "{ \"errors\": [ { \"message\": \"no\" } ] }");
        var r = Run(5, "graphql", "subscribe", server.Http(), "subscription{t}", "--json");
        Assert.Equal("{\"errors\":[{\"message\":\"no\"}]}", r.Out.Trim());
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void A_subscription_refused_with_an_error_status_says_why()
    {
        using var server = Peer.Http("application/json", "{\"errors\":[{\"message\":\"unknown field t\"}]}", "400 Bad Request");
        var r = Run(5, "graphql", "subscribe", server.Http(), "subscription{t}");
        Assert.Contains("returned HTTP 400: [{\"message\":\"unknown field t\"}]", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Theory]
    [InlineData("sse")]
    [InlineData("subscribe")]
    public void An_event_stream_under_another_content_type_is_still_read(string command)
    {
        using var server = Peer.Http("text/plain", ": hello\n\ndata: {\"n\":1}\n\ndata: {\"n\":2}\n\n");
        var r = Run(5, command == "sse" ? ["sse", server.Http()] : ["graphql", "subscribe", server.Http(), "subscription{t}"]);
        Assert.Contains("{\"n\":2}", r.Out);
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public void Sse_does_not_read_on_when_an_endless_answer_is_no_event_stream()
    {
        using var server = new Peer(async (stream, ct) =>
        {
            await HeadAsync(stream, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n"), ct);
            while (true) { await stream.WriteAsync(Encoding.ASCII.GetBytes("{\"line\":\"of something else\"}\n"), ct); await Task.Delay(20, ct); }
        });
        var r = Run(5, "sse", server.Http());
        Assert.Contains("answered with application/x-ndjson, not an event stream", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Theory]
    [InlineData("text/html", "<html>Sign in</html>", 1)]
    [InlineData("application/json", "{\"message\":\"no such route\"}", 1)]
    [InlineData("application/json", "[1]", 1)]
    [InlineData("application/json", "{\"data\":null}", 0)]
    [InlineData("application/graphql-response+json", "{\"data\":{\"a\":1}}", 0)]
    public void A_graphql_query_succeeds_only_with_a_graphql_response(string type, string body, int exit)
    {
        using var server = Peer.Http(type, body);
        var r = Run(5, "graphql", "query", server.Http(), "{a}", "--json");
        Assert.Equal(body, r.Out.Trim());
        Assert.Equal(exit, r.Code);
        Assert.Equal(exit == 1, r.Err.Contains("is not a GraphQL response"));
    }

    [Theory]
    [InlineData(false, 4401, "Unauthorized", 1, "server closed before connection_ack (4401: Unauthorized)")]
    [InlineData(true, 1011, "", 1, "server closed the connection: 1011 internal server error")]
    [InlineData(true, 1000, "", 0, "")]
    public void A_graphql_subscription_closed_with_an_error_code_fails(bool acknowledge, int code, string reason, int exit, string said)
    {
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            await ReceiveAsync(socket, ct);   // connection_init
            if (acknowledge)
            {
                await SendAsync(socket, "{\"type\":\"connection_ack\"}", ct);
                await ReceiveAsync(socket, ct);   // subscribe
            }
            await stream.WriteAsync(CloseFrame(code, reason), ct);
        });
        var r = Run(5, "graphql", "subscribe", server.Ws, "subscription{t}", "--timeout", "10");
        Assert.Contains(said, r.Err);
        Assert.Equal(exit, r.Code);
    }

    [Fact]
    public void A_signalr_hub_that_closes_with_an_error_code_is_a_failure()
    {
        using var hub = Hub(async (socket, stream, ct) => await stream.WriteAsync(CloseFrame(1011, "hub crashed"), ct));
        var r = Run(5, "signalr", hub.Http(), "--skip-negotiation");
        Assert.Contains("error: the hub closed the connection: 1011 internal server error: hub crashed", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void An_mqtt5_broker_that_ends_the_session_with_an_error_is_a_failure()
    {
        using var broker = new Peer(async (stream, ct) =>
        {
            await MqttAsync(stream, 5, ct);
            await stream.WriteAsync(new byte[] { 0xE0, 0x01, 0x98 }, ct);   // DISCONNECT, administrative action
        });
        var r = Run(5, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a", "--mqtt-version", "5");
        Assert.Contains("error: the broker disconnected: administrative action", r.Err);
        Assert.Equal(1, r.Code);
    }

    /// <summary>MQTT is no HTTP, so a proxy takes it only through a CONNECT that certapi writes. It used
    /// to connect directly and say nothing.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Mqtt_goes_through_the_proxy_it_is_given(bool tls)
    {
        using var certificate = ServerCertificate();
        using var broker = new Peer(async (stream, ct) =>
        {
            await MqttAsync(stream, 4, ct);
            await stream.WriteAsync(Published("a", "one"), ct);
            await DrainAsync(stream, ct);
        }, tls ? certificate : null);
        await using var proxy = await LoopbackConnectProxy.StartRequiringBasicAuthAsync("u", "p");
        string url = $"{(tls ? "mqtts" : "mqtt")}://127.0.0.1:{broker.Port}";
        string signedIn = proxy.Url.Replace("//", "//u:p@");

        Assert.Equal(0, Run(5, "mqtt", url, "-t", "a", "--count", "1", "--insecure", "--proxy", signedIn).Code);
        Assert.Equal($"127.0.0.1:{broker.Port}", Assert.Single(proxy.Targets));

        Assert.Equal(0, Run(5, "mqtt", url, "-t", "a", "--count", "1", "--insecure", "--proxy", signedIn, "--noproxy", "127.0.0.1").Code);
        Assert.Single(proxy.Targets);

        var refused = Run(5, "mqtt", url, "-t", "a", "--insecure", "--proxy", proxy.Url);
        Assert.Contains("error: The proxy refused the tunnel: HTTP/1.1 407", refused.Err);
        Assert.Equal(1, refused.Code);

        var socks = Run(5, "mqtt", url, "-t", "a", "--proxy", "socks5://127.0.0.1:9");
        Assert.Contains("can go through an http:// proxy only, not socks5://", socks.Err);
        Assert.Equal(2, socks.Code);
    }

    [Fact]
    public void Mqtt_does_not_wait_forever_for_a_silent_proxy()
    {
        using var silent = Peer.Silent();
        var r = Run(1, "mqtt", "mqtt://127.0.0.1:9", "-t", "a", "--proxy", silent.Http());
        Assert.Contains($"error: no answer from the proxy 127.0.0.1:{silent.Port} within 1 s", r.Err);
        Assert.Equal(1, r.Code);
    }

    /// <summary>A subscription takes every option of `send` that says where to connect and what name to
    /// ask for. It used to ignore them.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_subscription_connects_where_and_as_it_is_told(bool ws)
    {
        using var certificate = ServerCertificate();
        var names = new ConcurrentQueue<string>();
        using var server = new Peer(async (stream, ct) =>
        {
            names.Enqueue(((SslStream)stream).TargetHostName);
            if (ws)
            {
                using var socket = await UpgradeAsync(stream, ct);
                await ReceiveAsync(socket, ct);
                await SendAsync(socket, "{\"type\":\"connection_ack\"}", ct);
                await ReceiveAsync(socket, ct);
                await SendAsync(socket, "{\"id\":\"1\",\"type\":\"next\",\"payload\":{\"data\":{\"t\":1}}}", ct);
                await SendAsync(socket, "{\"id\":\"1\",\"type\":\"complete\"}", ct);
                await ReceiveAsync(socket, ct);
            }
            else
            {
                await HeadAsync(stream, ct);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: next\ndata: {\"data\":{\"t\":1}}\n\nevent: complete\n\n"), ct);
            }
        }, certificate);

        string scheme = ws ? "wss" : "https";
        string[] rest = ["subscription{t}", "--insecure", "--no-proxy"];
        foreach (string[] args in new string[][]
        {
            [$"{scheme}://api.test:{server.Port}/", .. rest, "--resolve", $"api.test:{server.Port}:127.0.0.1"],
            [$"{scheme}://api.test/", .. rest, "--connect-to", $"api.test:443:127.0.0.1:{server.Port}"],
            [$"{scheme}://localhost:{server.Port}/", .. rest, "--sni", "inner.test", "-4"],
        })
        {
            var r = Run(5, ["graphql", "subscribe", .. args]);
            Assert.True(r.Code == 0, r.Err);
            Assert.Contains("\"t\":1", r.Out.Replace(" ", ""));
        }
        Assert.Equal("api.test|api.test|inner.test", string.Join('|', names));

        var refused = Run(5, "graphql", "subscribe", $"{scheme}://api.test:{server.Port}/", "subscription{t}",
            "--resolve", $"api.test:{server.Port}:127.0.0.1", "--proxy", "http://127.0.0.1:9");
        Assert.Contains("--resolve cannot be used together with a proxy", refused.Err);
        Assert.Equal(2, refused.Code);
    }

    [Fact]
    public void Signalr_on_filters_the_json_records_too()
    {
        using var hub = Hub(async (socket, stream, ct) =>
        {
            await SendAsync(socket, Event("other"), ct);
            await SendAsync(socket, Event("wanted"), ct);
            await stream.WriteAsync(CloseFrame(1000, ""), ct);
        });
        var r = Run(5, "signalr", hub.Http(), "--skip-negotiation", "--on", "wanted", "--json");
        Assert.Equal("{\"type\":1,\"target\":\"wanted\",\"arguments\":[]}", r.Out.Trim());
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public void Ws_does_not_send_the_byte_order_mark_of_piped_input()
    {
        var got = new ConcurrentQueue<string>();
        using var server = new Peer(async (stream, ct) =>
        {
            using var socket = await UpgradeAsync(stream, ct);
            got.Enqueue(await ReceiveAsync(socket, ct));
            got.Enqueue(await ReceiveAsync(socket, ct));
            await SendAsync(socket, "done", ct);
            await ReceiveAsync(socket, ct);
        });
        var r = RunWith(null, 5, "\uFEFFfirst\n\uFEFFsecond\n", "ws", server.Ws, "--expect", "1");
        Assert.Equal(0, r.Code);
        Assert.Equal("first|\uFEFFsecond", string.Join('|', got));   // a mark further down is the user's
    }

    [Fact]
    public async Task Mqtt_does_not_publish_the_byte_order_mark_of_piped_input()
    {
        var published = new TaskCompletionSource<string>();
        using var broker = new Peer(async (stream, ct) =>
        {
            await PacketAsync(stream, ct);
            await stream.WriteAsync(new byte[] { 0x20, 0x02, 0x00, 0x00 }, ct);
            var (_, body) = await PacketAsync(stream, ct);
            published.SetResult(Encoding.UTF8.GetString(body, 3, body.Length - 3));   // after the topic "a"
        });
        var r = RunWith(null, 5, "\uFEFFhello\n", "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "--publish", "a");
        Assert.Equal(0, r.Code);
        Assert.Equal("hello", await published.Task.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    /// <summary>Input that has some lines, and then neither another nor an end until the test is over.</summary>
    private sealed class OpenPipe(params string[] lines) : TextReader
    {
        private readonly Queue<string> _lines = new(lines);
        private readonly ManualResetEventSlim _closed = new();

        public override string? ReadLine()
        {
            if (_lines.TryDequeue(out var line)) return line;
            _closed.Wait(TimeSpan.FromSeconds(30));
            return null;
        }

        protected override void Dispose(bool disposing) => _closed.Set();
    }

    private static async Task<(int Code, string Out, string Err)> WithInput(TextReader input, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        var task = Task.Run(() => CliApp.Run([.. args, "--no-config"], input, so, se, new MemoryStream(), new CliServices
        {
            LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"), UserConfigPath = null
        }));
        return (await task.WaitAsync(TimeSpan.FromSeconds(15)), so.ToString(), se.ToString());
    }

    [Theory]
    [InlineData("one", "two")]
    [InlineData]
    public async Task Mqtt_publishes_each_line_as_it_comes_and_ends_on_time_with_the_input_still_open(params string[] lines)
    {
        var published = new ConcurrentQueue<string>();
        using var broker = new Peer(async (stream, ct) =>
        {
            await PacketAsync(stream, ct);
            await stream.WriteAsync(new byte[] { 0x20, 0x02, 0x00, 0x00 }, ct);
            while (true)
            {
                var (first, body) = await PacketAsync(stream, ct);
                if (first == 0x30) published.Enqueue(Encoding.UTF8.GetString(body, 3, body.Length - 3));
            }
        });
        using var pipe = new OpenPipe(lines);
        var r = await WithInput(pipe, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "--publish", "a", "--seconds", "3");   // enough to connect on a busy machine
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(lines, published);
    }

    [Fact]
    public async Task Mqtt_shows_what_arrives_while_the_input_is_open_and_stops_at_the_count()
    {
        using var broker = new Peer(async (stream, ct) =>
        {
            await MqttAsync(stream, 4, ct);
            await stream.WriteAsync(Published("a", "one"), ct);
            await Task.Delay(50, ct);
            await stream.WriteAsync(Published("a", "two"), ct);
            await Task.Delay(Timeout.Infinite, ct);
        });
        using var pipe = new OpenPipe("mine");
        var r = await WithInput(pipe, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a", "--publish", "b", "--count", "2");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("one", r.Out);
        Assert.Contains("two", r.Out);
    }

    /// <summary>The answers to the first lines can meet --count before the last line is read.</summary>
    [Theory]
    [InlineData("0")]
    [InlineData("1")]
    public async Task Mqtt_publishes_every_line_that_is_there_also_when_the_count_is_met_first(string qos)
    {
        var published = new ConcurrentQueue<string>();
        using var broker = new Peer(async (stream, ct) =>
        {
            await MqttAsync(stream, 4, ct);
            for (int i = 0; i < 5; i++) await stream.WriteAsync(Published("a", "hello"), ct);
            while (true)
            {
                var (first, body) = await PacketAsync(stream, ct);
                if (first >> 4 != 3) continue;
                published.Enqueue(Encoding.UTF8.GetString(body, qos == "1" ? 5 : 3, body.Length - (qos == "1" ? 5 : 3)));
                if (qos == "1") await stream.WriteAsync(new byte[] { 0x40, 0x02, body[3], body[4] }, ct);
            }
        });
        string[] lines = [.. Enumerable.Range(1, 20).Select(i => "line" + i)];
        var r = await WithInput(new StringReader(string.Join('\n', lines)), "mqtt", $"mqtt://127.0.0.1:{broker.Port}",
            "-t", "a", "--publish", "b", "--count", "5", "--qos", qos);
        Assert.True(r.Code == 0, r.Err);
        for (int wait = 0; wait < 100 && published.Count < lines.Length; wait++) await Task.Delay(20);
        Assert.Equal(lines, published);
    }

    [Fact]
    public async Task Mqtt_with_nothing_to_publish_does_not_connect()
    {
        var r = await WithInput(new StringReader(""), "mqtt", "mqtt://127.0.0.1:9", "--publish", "a");
        Assert.Equal(ExitCodes.Usage, r.Code);
        Assert.Contains("nothing to send", r.Err);
    }
}

/// <summary>The streaming commands when the server falls silent: given up where it never answered,
/// waited for where it only takes its time.</summary>
public class StreamsSilenceTests
{
    [Theory]
    [InlineData("ws wss://127.0.0.1:{0}/ -m hi", "the TLS handshake")]
    [InlineData("mqtt wss://127.0.0.1:{0}/mqtt -t x", "the TLS handshake")]
    [InlineData("mqtt mqtts://127.0.0.1:{0} -t x", "the TLS handshake")]
    [InlineData("signalr https://127.0.0.1:{0}/hub", "the TLS handshake")]
    [InlineData("signalr http://127.0.0.1:{0}/hub", "the negotiate request")]
    [InlineData("sse https://127.0.0.1:{0}/", "the TLS handshake")]
    [InlineData("graphql subscribe wss://127.0.0.1:{0}/ subscription{{t}}", "the TLS handshake")]
    [InlineData("graphql subscribe https://127.0.0.1:{0}/ subscription{{t}}", "the TLS handshake")]
    public void A_server_that_accepts_and_never_answers_is_given_up(string command, string missing)
    {
        using var server = Peer.Silent();
        var r = Run(1, string.Format(command, server.Port).Split(' '));
        Assert.Contains($"no answer to {missing} within 1 s", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void Sse_gives_up_on_headers_that_never_come_and_names_the_option_that_waits_longer()
    {
        using var server = Peer.Silent();
        var byDefault = Run(0.2, "sse", server.Http());
        Assert.Contains("no answer yet after 0.3 s; still waiting, 2 s in all", byDefault.Err);
        Assert.Contains("error: no answer to the request within 2 s (--answer-timeout <s> waits longer, 0 without limit)", byDefault.Err);
        Assert.Equal(1, byDefault.Code);

        var asked = Run(30, "sse", server.Http(), "--answer-timeout", "1");
        Assert.Contains("no answer to the request within 1 s", asked.Err);
        Assert.Equal(1, asked.Code);
    }

    [Theory]
    [InlineData(0.5, "")]                       // later than a WebSocket handshake may be, within the default of ten times that
    [InlineData(0.1, "--answer-timeout 0")]     // past the default
    [InlineData(0.1, "--answer-timeout 10")]
    public void Sse_waits_for_headers_a_server_holds_back_until_the_first_event(double answerWithin, string options)
    {
        using var server = new Peer(async (stream, ct) =>
        {
            await HeadAsync(stream, ct);
            await Task.Delay(2000, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: late\n\n"), ct);
        });
        var r = Run(answerWithin, new[] { "sse", server.Http() }.Concat(options.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToArray());
        Assert.Equal("late", r.Out.Trim());
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public void A_bad_answer_timeout_is_a_usage_error()
    {
        var r = Run(1, "sse", "http://127.0.0.1:1/", "--answer-timeout", "soon");
        Assert.Contains("--answer-timeout expects a number of seconds, or 0 for no limit, got 'soon'", r.Err);
        Assert.Equal(2, r.Code);
    }

    [Theory]
    [InlineData("sse")]
    [InlineData("ws")]
    [InlineData("mqtt")]
    [InlineData("signalr")]
    public void A_long_quiet_period_between_events_does_not_end_the_stream(string command)
    {
        var quiet = TimeSpan.FromSeconds(3);   // twice what the server has for its first answer
        using var server = command switch
        {
            "sse" => new Peer(async (stream, ct) =>
            {
                await HeadAsync(stream, ct);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: one\n\n"), ct);
                await Task.Delay(quiet, ct);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("data: two\n\n"), ct);
            }),
            "ws" => new Peer(async (stream, ct) =>
            {
                using var socket = await UpgradeAsync(stream, ct);
                await SendAsync(socket, "one", ct);
                await Task.Delay(quiet, ct);
                await SendAsync(socket, "two", ct);
                await stream.WriteAsync(CloseFrame(1000, ""), ct);
            }),
            "mqtt" => new Peer(async (stream, ct) =>
            {
                await MqttAsync(stream, 4, ct);
                await stream.WriteAsync(Published("a", "one"), ct);
                await Task.Delay(quiet, ct);
                await stream.WriteAsync(Published("a", "two"), ct);
            }),
            _ => Hub(async (socket, stream, ct) =>
            {
                await SendAsync(socket, Event("one"), ct);
                await Task.Delay(quiet, ct);
                await SendAsync(socket, Event("two"), ct);
                await stream.WriteAsync(CloseFrame(1000, ""), ct);
            })
        };
        var r = Run(1.5, command switch
        {
            "sse" => ["sse", server.Http()],
            "ws" => ["ws", server.Ws],
            "mqtt" => ["mqtt", $"mqtt://127.0.0.1:{server.Port}", "-t", "a", "--count", "2"],
            _ => ["signalr", server.Http(), "--skip-negotiation"]
        });
        Assert.Contains("two", r.Out);
        Assert.Equal(0, r.Code);
    }

    /// <summary>A smart card asks for its PIN in the middle of the handshake, for as long as the user
    /// needs. Judging the certificate stands in for it: both keep the client busy, not the server.</summary>
    [Fact]
    public async Task Time_the_client_needs_during_the_handshake_is_not_silence_of_the_server()
    {
        using var certificate = ServerCertificate();
        using var server = new Peer(async (stream, ct) => { using var socket = await UpgradeAsync(stream, ct); await Task.Delay(-1, ct); }, certificate);
        bool AfterAWhile(X509Certificate2? _) { Thread.Sleep(4000); return true; }

        await using var session = new WebSocketSession { AnswerWithin = TimeSpan.FromSeconds(2) };
        await session.ConnectAsync($"wss://127.0.0.1:{server.Port}/", trustServerCertificate: AfterAWhile);
        Assert.Equal(WebSocketState.Open, session.State);

        await using var raw = await StreamTransport.OpenTlsAsync("127.0.0.1", server.Port, null, new TransportOptions(),
            AfterAWhile, null, CancellationToken.None, answerWithin: TimeSpan.FromSeconds(2));
        Assert.True(raw.CanWrite);
    }

    [Theory]
    [InlineData("sse https://127.0.0.1:{0}/")]
    [InlineData("ws wss://127.0.0.1:{0}/")]
    [InlineData("signalr https://127.0.0.1:{0}/hub")]
    public void Running_out_of_connect_timeout_is_said_so(string command)
    {
        using var server = Peer.Silent();
        var r = Run(30, string.Format(command, server.Port).Split(' ').Concat(["--connect-timeout", "1"]).ToArray());
        Assert.Contains($"no connection to 127.0.0.1:{server.Port} within 1 s (--connect-timeout)", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void Ws_does_not_wait_for_a_server_that_never_answers_its_close()
    {
        using var server = new Peer(async (stream, ct) =>
        {
            await UpgradeAsync(stream, ct);
            await stream.WriteAsync(Frame(1, "one"u8.ToArray()), ct);
            await DrainAsync(stream, ct);
        });
        var r = Run(5, "ws", server.Ws, "--expect", "1");
        Assert.Equal("one", r.Out.Trim());
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public async Task Mqtt_over_a_silent_websocket_reports_one_error()
    {
        // Which of the two waits ends first is a race, so several at once.
        using var server = new Peer(async (stream, ct) => { await UpgradeAsync(stream, ct); await DrainAsync(stream, ct); });
        var runs = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            Run(10, "mqtt", server.Ws + "mqtt", "-t", "x", "--seconds", "1"))));
        foreach (var r in runs)
        {
            Assert.Equal(1, r.Code);
            var error = Assert.Single(r.Err.Split('\n'), line => line.StartsWith("error:"));
            // On a busy machine the second can be over before the WebSocket is open.
            Assert.Matches(@"no answer (to the MQTT CONNECT|from 127\.0\.0\.1:\d+) within 1 s \(--seconds\)", error);
        }
    }

    [Fact]
    public void Mqtt_whose_time_is_over_before_the_websocket_is_open_names_the_server()
    {
        using var server = Peer.Silent();
        var r = Run(10, "mqtt", server.Ws + "mqtt", "-t", "x", "--seconds", "1");
        Assert.Equal(1, r.Code);
        var error = Assert.Single(r.Err.Split('\n'), line => line.StartsWith("error:"));
        Assert.Equal($"error: no answer from 127.0.0.1:{server.Port} within 1 s (--seconds)", error.TrimEnd());
    }
}

/// <summary>The streaming commands and <c>connections</c> when nothing vouches for the server's
/// certificate.</summary>
public class StreamsCertificateTests
{
    [Theory]
    [InlineData("sse https://127.0.0.1:{0}/")]
    [InlineData("ws wss://127.0.0.1:{0}/")]
    [InlineData("signalr https://127.0.0.1:{0}/hub")]
    [InlineData("signalr https://127.0.0.1:{0}/hub --skip-negotiation")]
    [InlineData("mqtt mqtts://127.0.0.1:{0} -t x")]
    [InlineData("mqtt wss://127.0.0.1:{0}/mqtt -t x")]
    [InlineData("graphql subscribe wss://127.0.0.1:{0}/ subscription{{t}}")]
    [InlineData("graphql subscribe https://127.0.0.1:{0}/ subscription{{t}}")]
    [InlineData("token --token-url https://127.0.0.1:{0}/token --client-id a --client-secret b")]
    [InlineData("token --token-url https://127.0.0.1:{0}/token --grant device --device-url https://127.0.0.1:{0}/device --client-id a")]
    public void An_untrusted_server_certificate_is_explained(string command)
    {
        using var certificate = ServerCertificate();
        using var server = new Peer(DrainAsync, certificate);
        var r = Run(5, string.Format(command, server.Port).Split(' '));
        Assert.Contains("The server certificate is not trusted: it is self-signed.", r.Err);
        Assert.Contains($"`certapi tls 127.0.0.1:{server.Port}` shows it", r.Err);
        Assert.Contains("`certapi trust add`", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void Connections_accepts_a_server_pinned_with_trust_add()
    {
        using var certificate = ServerCertificate();
        using var server = Peer.Http("text/plain", "ok", tls: certificate);
        string state = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json");
        try
        {
            string url = $"https://127.0.0.1:{server.Port}/x";
            Assert.Equal(3, RunWith(state, 5, "", "connections", url, "-n", "1").Code);
            Assert.Equal(0, RunWith(state, 5, "", "trust", "add", "127.0.0.1", "--from-url", url).Code);
            var r = RunWith(state, 5, "", "connections", url, "-n", "1");
            Assert.Equal("", r.Err);
            Assert.Equal(0, r.Code);
        }
        finally { File.Delete(state); }
    }
}

/// <summary>What the streaming commands do when the program that reads their output leaves, as
/// <c>head</c> does. Run as real processes: it takes a real pipe.</summary>
public class StreamsReaderGoneTests
{
    /// <summary>The server sends one event and then nothing, so nothing is written after the reader
    /// has left either.</summary>
    [Theory]
    [InlineData("sse")]
    [InlineData("ws")]
    [InlineData("mqtt")]
    [InlineData("signalr")]
    [InlineData("subscribe")]
    [InlineData("watch")]
    public async Task A_command_ends_when_nobody_reads_its_output_any_more(string command)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var server = command switch
        {
            "sse" or "subscribe" => new Peer(async (stream, ct) =>
            {
                await HeadAsync(stream, ct);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: one\n\n"), ct);
                await DrainAsync(stream, ct);
            }),
            "ws" => new Peer(async (stream, ct) =>
            {
                using var socket = await UpgradeAsync(stream, ct);
                await SendAsync(socket, "one", ct);
                await DrainAsync(stream, ct);
            }),
            "mqtt" => new Peer(async (stream, ct) =>
            {
                await MqttAsync(stream, 4, ct);
                await stream.WriteAsync(Published("a", "one"), ct);
                await DrainAsync(stream, ct);
            }),
            "signalr" => Hub(async (socket, stream, ct) =>
            {
                await SendAsync(socket, Event("one"), ct);
                await DrainAsync(stream, ct);
            }),
            _ => Peer.Http("text/plain", "one")
        };
        using var process = Start(command switch
        {
            "sse" => ["sse", server.Http()],
            "ws" => ["ws", server.Ws],
            "mqtt" => ["mqtt", $"mqtt://127.0.0.1:{server.Port}", "-t", "a"],
            "signalr" => ["signalr", server.Http(), "--skip-negotiation"],
            "subscribe" => ["graphql", "subscribe", server.Http(), "subscription{t}", "--timeout", "600"],
            _ => ["send", "--watch", "1", server.Http(), "-q"]
        });
        Assert.Contains(command == "watch" ? "200 OK" : "one", await process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30)));
        process.StandardOutput.Close();
        Assert.Equal(0, await EndAsync(process));
    }

    [Fact]
    public async Task An_invoke_that_is_still_running_is_seen_through_without_a_reader()
    {
        if (!OperatingSystem.IsWindows()) return;
        var left = new TaskCompletionSource<bool>();
        using var hub = Hub(async (socket, _, ct) =>
        {
            await ReceiveAsync(socket, ct);   // the call
            var next = ReceiveAsync(socket, ct);
            left.SetResult(await Task.WhenAny(next, Task.Delay(1500, ct)) == next);
            await SendAsync(socket, "{\"type\":3,\"invocationId\":\"1\",\"result\":7}\u001e", ct);
            await next;
        });
        using var process = Start("signalr", hub.Http(), "--skip-negotiation", "--invoke", "Work");
        process.StandardOutput.Close();
        Assert.Equal(0, await EndAsync(process));
        Assert.False(await left.Task, "the client left before the call had its result");
    }

    private static async Task<int> EndAsync(Process process)
    {
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60)); }
        catch (TimeoutException)
        {
            process.Kill();
            Assert.Fail("the command ran on for nobody");
        }
        return process.ExitCode;
    }

    /// <summary>The command line of this build in a process of its own, away from the machine's own
    /// workspace and configuration.</summary>
    private static Process Start(params string[] args)
    {
        string home = Path.Combine(AppContext.BaseDirectory, "streams-home");
        Directory.CreateDirectory(home);
        var start = new ProcessStartInfo
        {
            FileName = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", "..", "dotnet.exe")),
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = home, CreateNoWindow = true
        };
        start.Environment["APPDATA"] = start.Environment["LOCALAPPDATA"] = home;
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "certapi.dll"));
        foreach (var a in args) start.ArgumentList.Add(a);
        start.ArgumentList.Add("--no-config");
        var process = Process.Start(start)!;
        process.ErrorDataReceived += (_, _) => { };   // read, so a full pipe never holds it up
        process.BeginErrorReadLine();
        return process;
    }
}

/// <summary>Loopback servers for these tests, written down to the bytes, and a way to run a command
/// against them.</summary>
internal static class StreamsKit
{
    internal static (int Code, string Out, string Err) Run(double answerWithin, params string[] args) =>
        RunWith(null, answerWithin, "", args);

    internal static (int Code, string Out, string Err) RunWith(string? state, double answerWithin, string input, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        using var stop = new CancellationTokenSource();
        var task = Task.Run(() => CliApp.Run([.. args, "--no-config"], new StringReader(input), so, se, new MemoryStream(), new CliServices
        {
            LiveStatePath = state ?? Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
            UserConfigPath = null,
            StreamAnswerWithin = TimeSpan.FromSeconds(answerWithin),
            Cancel = stop.Token
        }));
        bool ended = task.Wait(TimeSpan.FromSeconds(60));
        if (!ended) stop.Cancel();
        Assert.True(ended, "the command did not end by itself: " + string.Join(' ', args));
        return (task.Result, so.ToString(), se.ToString());
    }

    internal static X509Certificate2 ServerCertificate() =>
        SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("127.0.0.1", ipAddresses: [IPAddress.Loopback]);

    /// <summary>A loopback server whose side of every connection a test writes out. The connection
    /// stays open after that until the client leaves.</summary>
    internal sealed class Peer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public string Ws => $"ws://127.0.0.1:{Port}/";
        public string Http() => $"http://127.0.0.1:{Port}/";

        public Peer(Func<Stream, CancellationToken, Task> talk, X509Certificate2? tls = null)
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        {
                            Stream stream = client.GetStream();
                            if (tls is not null)
                            {
                                var ssl = new SslStream(stream);
                                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = tls }, _stop.Token);
                                stream = ssl;
                            }
                            await talk(stream, _stop.Token);
                        }
                    });
                }
            });
        }

        /// <summary>Reads and never writes.</summary>
        public static Peer Silent() => new(DrainAsync);

        public static Peer Http(string type, string body, string status = "200 OK", X509Certificate2? tls = null) => new(async (stream, ct) =>
        {
            await HeadAsync(stream, ct);
            var bytes = Encoding.UTF8.GetBytes(body);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status}\r\nContent-Type: {type}\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(bytes, ct);
            await stream.FlushAsync(ct);
        }, tls);

        public void Dispose() { _stop.Cancel(); _listener.Stop(); }
    }

    /// <summary>A SignalR hub that has answered the handshake.</summary>
    internal static Peer Hub(Func<WebSocket, Stream, CancellationToken, Task> talk) => new(async (stream, ct) =>
    {
        using var socket = await UpgradeAsync(stream, ct);
        await ReceiveAsync(socket, ct);
        await SendAsync(socket, "{}\u001e", ct);
        await talk(socket, stream, ct);
    });

    internal static string Event(string name) => $"{{\"type\":1,\"target\":\"{name}\",\"arguments\":[]}}\u001e";

    internal static async Task DrainAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[4096];
        while (await stream.ReadAsync(buffer, ct) > 0) { }
    }

    /// <summary>The request line and headers, with the body read past.</summary>
    internal static async Task<string> HeadAsync(Stream stream, CancellationToken ct)
    {
        var head = new StringBuilder();
        var one = new byte[1];
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            await stream.ReadExactlyAsync(one, ct);
            head.Append((char)one[0]);
        }
        string text = head.ToString();
        await stream.ReadExactlyAsync(new byte[int.TryParse(Header(text, "Content-Length"), out var length) ? length : 0], ct);
        return text;
    }

    internal static string? Header(string head, string name) =>
        head.Split("\r\n").FirstOrDefault(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();

    internal static async Task<WebSocket> UpgradeAsync(Stream stream, CancellationToken ct)
    {
        string head = await HeadAsync(stream, ct);
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(
            Header(head, "Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        string? protocol = Header(head, "Sec-WebSocket-Protocol");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n" +
            (protocol is null ? "" : $"Sec-WebSocket-Protocol: {protocol}\r\n") + "\r\n"), ct);
        return WebSocket.CreateFromStream(stream, isServer: true, protocol, Timeout.InfiniteTimeSpan);
    }

    /// <summary>One frame as a server writes it: final, unmasked and shorter than 126 bytes.</summary>
    internal static byte[] Frame(int opcode, byte[] payload) => [(byte)(0x80 | opcode), (byte)payload.Length, .. payload];

    // By hand, because WebSocket refuses to send some of the codes servers use.
    internal static byte[] CloseFrame(int code, string reason) =>
        Frame(8, [(byte)(code >> 8), (byte)code, .. Encoding.UTF8.GetBytes(reason)]);

    internal static Task SendAsync(WebSocket socket, string text, CancellationToken ct) =>
        socket.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, true, ct);

    internal static async Task<string> ReceiveAsync(WebSocket socket, CancellationToken ct)
    {
        var buffer = new byte[4096];
        var result = await socket.ReceiveAsync(buffer, ct);
        return result.MessageType == WebSocketMessageType.Close ? "" : Encoding.UTF8.GetString(buffer, 0, result.Count);
    }

    /// <summary>One MQTT packet, its first byte and its body (which is shorter than 128 bytes).</summary>
    internal static async Task<(byte First, byte[] Body)> PacketAsync(Stream stream, CancellationToken ct)
    {
        var head = new byte[2];
        await stream.ReadExactlyAsync(head, ct);
        var body = new byte[head[1]];
        await stream.ReadExactlyAsync(body, ct);
        return (head[0], body);
    }

    /// <summary>A broker up to and including the SUBACK for the client's first subscription.</summary>
    internal static async Task MqttAsync(Stream stream, int version, CancellationToken ct)
    {
        await PacketAsync(stream, ct);
        await stream.WriteAsync(version == 5 ? [0x20, 0x03, 0x00, 0x00, 0x00] : new byte[] { 0x20, 0x02, 0x00, 0x00 }, ct);
        await PacketAsync(stream, ct);
        await stream.WriteAsync(version == 5 ? [0x90, 0x04, 0x00, 0x01, 0x00, 0x00] : new byte[] { 0x90, 0x03, 0x00, 0x01, 0x00 }, ct);
    }

    internal static byte[] Published(string topic, string text) =>
        [0x30, (byte)(2 + topic.Length + text.Length), 0, (byte)topic.Length, .. Encoding.ASCII.GetBytes(topic + text)];
}
