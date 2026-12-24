using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests.Cli;

/// <summary>The streaming commands against a server that accepts the connection and then says
/// nothing: each must give up, say what did not come, and exit 1.</summary>
public class StreamAnswerCliTests
{
    /// <summary>Accepts connections and never answers. Reads what arrives, so nothing is reset.</summary>
    private sealed class SilentServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <param name="answer">Sent once, after the first bytes arrive; then silence.</param>
        public SilentServer(byte[]? answer = null)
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
                            var buffer = new byte[4096];
                            bool first = true;
                            while (await client.GetStream().ReadAsync(buffer, _stop.Token) > 0)
                            {
                                if (first && answer is not null) await client.GetStream().WriteAsync(answer, _stop.Token);
                                first = false;
                            }
                        }
                    });
                }
            });
        }

        public void Dispose() { _stop.Cancel(); _listener.Stop(); }
    }

    private static (int Code, string Out, string Err, TimeSpan Took) Run(double answerWithin, params string[] args)
    {
        var so = new StringWriter();
        var se = new StringWriter();
        var clock = Stopwatch.StartNew();
        var task = Task.Run(() => CliApp.Run(args.Append("--no-config").ToArray(), new StringReader(""), so, se, new MemoryStream(), new CliServices
        {
            LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
            UserConfigPath = null,
            StreamAnswerWithin = TimeSpan.FromSeconds(answerWithin)
        }));
        Assert.True(task.Wait(TimeSpan.FromSeconds(60)), "the command never gave up: " + string.Join(' ', args));
        return (task.Result, so.ToString(), se.ToString(), clock.Elapsed);
    }

    // CONNACK, accepted.
    private static readonly byte[] Accepted = { 0x20, 0x02, 0x00, 0x00 };

    [Theory]
    [InlineData("mqtt", "mqtt://127.0.0.1:{0}", "-t a", "MQTT CONNECT")]
    [InlineData("mqtt", "ws://127.0.0.1:{0}/mqtt", "-t a", "WebSocket handshake")]
    [InlineData("ws", "ws://127.0.0.1:{0}/", "", "WebSocket handshake")]
    [InlineData("signalr", "http://127.0.0.1:{0}/hub", "--skip-negotiation --invoke X", "WebSocket handshake")]
    public void A_server_that_never_answers_is_an_error_naming_what_did_not_come(string command, string url, string options, string missing)
    {
        using var server = new SilentServer();
        var r = Run(1, new[] { command, string.Format(url, server.Port) }
            .Concat(options.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToArray());
        Assert.Equal(1, r.Code);
        Assert.Contains($"no answer to the {missing} within 1 s", r.Err);
    }

    [Theory]
    [InlineData(false, "-t a", "the MQTT CONNECT")]
    [InlineData(false, "--publish a -m x", "the MQTT CONNECT")]
    [InlineData(true, "-t a", "the subscription")]
    [InlineData(true, "--publish a -m x --qos 1", "the publish")]
    public void Mqtt_running_out_of_seconds_before_the_broker_answered_is_a_failure(bool accepts, string options, string missing)
    {
        using var broker = new SilentServer(accepts ? Accepted : null);
        var r = Run(30, new[] { "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "--mqtt-version", "3.1.1", "--seconds", "1" }
            .Concat(options.Split(' ')).ToArray());
        Assert.Equal(1, r.Code);
        Assert.Contains($"no answer to {missing} within 1 s (--seconds)", r.Err);
    }

    [Fact]
    public void Connect_timeout_covers_the_TLS_handshake_of_mqtts()
    {
        using var broker = new SilentServer();
        var r = Run(30, "mqtt", $"mqtts://127.0.0.1:{broker.Port}", "-t", "a", "--connect-timeout", "1");
        Assert.Equal(1, r.Code);
        Assert.Contains("within 1 s (--connect-timeout)", r.Err);
        Assert.True(r.Took < TimeSpan.FromSeconds(20), $"took {r.Took}");
    }

    [Fact]
    public async Task Signalr_without_a_handshake_reply_is_a_failure()
    {
        // A WebSocket that opens and then stays silent: the mock's echo answers only what it is sent,
        // which for the SignalR handshake is the handshake itself, so the reply is not one.
        await using var hub = await SilentWebSocket.StartAsync();
        var r = Run(1, "signalr", hub.Url, "--skip-negotiation", "--invoke", "X");
        Assert.Equal(1, r.Code);
        Assert.Contains("no answer to the SignalR handshake", r.Err);
    }

    /// <summary>Completes the WebSocket handshake and says nothing more.</summary>
    private sealed class SilentWebSocket : IAsyncDisposable
    {
        private readonly HttpListener _listener;
        public string Url { get; }
        private SilentWebSocket(HttpListener listener, string url) => (_listener, Url) = (listener, url);

        public static Task<SilentWebSocket> StartAsync()
        {
            for (int attempt = 0; ; attempt++)
            {
                string url = $"http://127.0.0.1:{ServeFixture.FreePort()}/";
                var listener = new HttpListener();
                listener.Prefixes.Add(url);
                try { listener.Start(); }
                catch (HttpListenerException) when (attempt < 5) { continue; }
                _ = Task.Run(async () =>
                {
                    var context = await listener.GetContextAsync();
                    var socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
                    var buffer = new byte[1024];
                    try { while (true) await socket.ReceiveAsync(buffer, CancellationToken.None); } catch { }
                });
                return Task.FromResult(new SilentWebSocket(listener, url));
            }
        }

        public ValueTask DisposeAsync() { _listener.Close(); return ValueTask.CompletedTask; }
    }
}
