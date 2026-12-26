using System.Diagnostics;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class MqttCommand
{
    public static string Help => HelpText.For("mqtt");

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        var topics = args.Values("-t", "--topic");
        string? publishTopic = args.Value("--publish");
        var messages = args.Values("-m", "--message");
        bool retain = args.Flag("--retain");
        string? qosRaw = args.Value("--qos");
        string clientId = args.Value("--client-id") ?? "certapi-" + Guid.NewGuid().ToString("N")[..8];
        string? username = args.Value("--username");
        string? password = args.Value("--password") ?? Environment.GetEnvironmentVariable("CERTAPI_MQTT_PASSWORD");
        string versionRaw = args.Value("--mqtt-version") ?? "3.1.1";
        string? keepAliveRaw = args.Value("--keepalive");
        var alpn = args.Values("--alpn");
        bool json = args.Flag("--json");
        bool quiet = args.Flag("-q", "--quiet");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        int? count = PositiveInt(args.Value("--count"), "--count");
        int? seconds = PositiveInt(args.Value("--seconds"), "--seconds");
        var transport = TransportFlags.ParseStreamSubset(args, insecure, environment: null, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        if (!Uri.TryCreate(positionals[0], UriKind.Absolute, out var broker) ||
            broker.Scheme is not ("mqtt" or "mqtts" or "ws" or "wss" or "tcp" or "ssl"))
            throw new CliUsageException($"mqtt needs an mqtts://, wss://, mqtt:// or ws:// broker URL, got '{positionals[0]}'.");
        if (username is null && broker.UserInfo is { Length: > 0 } inAddress)
        {
            int colon = inAddress.IndexOf(':');
            username = Uri.UnescapeDataString(colon < 0 ? inAddress : inAddress[..colon]);
            if (colon >= 0) password ??= Uri.UnescapeDataString(inAddress[(colon + 1)..]);
        }

        int version = versionRaw switch
        {
            "3.1.1" or "3" or "4" or "311" => 4,
            "5" or "5.0" => 5,
            _ => throw new CliUsageException($"--mqtt-version expects 3.1.1 or 5, got '{versionRaw}'.")
        };
        int qos = qosRaw switch
        {
            null or "0" => 0,
            "1" => 1,
            "2" => throw new CliUsageException("--qos 2 is not supported; use 0 or 1."),
            _ => throw new CliUsageException($"--qos expects 0 or 1, got '{qosRaw}'.")
        };
        int keepAlive = 60;
        if (keepAliveRaw is not null && (!int.TryParse(keepAliveRaw, out keepAlive) || keepAlive < 0 || keepAlive > 65535))
            throw new CliUsageException($"--keepalive expects 0–65535 seconds, got '{keepAliveRaw}'.");
        if (topics.Count == 0 && publishTopic is null)
            throw new CliUsageException("mqtt needs --topic to subscribe, --publish to publish, or both.");
        if (services.SafeMode && publishTopic is not null)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("mqtt --publish"));
        if (messages.Count > 0 && publishTopic is null)
            throw new CliUsageException("-m/--message needs --publish <topic>.");
        if (retain && publishTopic is null)
            throw new CliUsageException("--retain needs --publish <topic>.");
        if (publishTopic is not null && (publishTopic.Contains('+') || publishTopic.Contains('#')))
            throw new CliUsageException("--publish names a topic, not a filter: + and # are not allowed in it.");
        if (alpn.Count > 0 && broker.Scheme is not ("mqtts" or "ssl"))
            throw new CliUsageException("--alpn applies to mqtts:// only.");
        // One from the configuration profile is left aside; one typed here was meant for this broker.
        if (broker.Scheme is "mqtt" or "tcp" or "ws" && args.Took("--cert", "--cert-file", "--cert-issuer", "--cert-serial", "-E") is { } certOption)
            throw new CliUsageException($"{certOption} applies to mqtts:// and wss:// only: {broker.Scheme}:// has no TLS, so no certificate is presented.");

        if (broker.Scheme is not ("ws" or "wss") && StreamTransport.CannotTunnel(broker.Scheme, broker.Host, Math.Max(broker.Port, 0), transport) is { } cannot)
            throw new CliUsageException(cannot);

        var payloads = new List<byte[]>();
        foreach (var m in messages)
            payloads.Add(m.StartsWith('@') ? File.ReadAllBytes(m[1..]) : Encoding.UTF8.GetBytes(m));
        bool interactive = ReferenceEquals(input, Console.In) && !Console.IsInputRedirected;
        const string nothingToSend = "--publish has nothing to send: give -m or pipe lines on stdin.";
        // Each piped line is published as it arrives. A pipe that nobody closes (a log being followed, a CI
        // step) would otherwise hold back the connection, and what came through it, for ever.
        Task<string?>? line = null;
        if (publishTopic is not null && payloads.Count == 0)
        {
            if (interactive) throw new CliUsageException(nothingToSend);
            line = Task.Run(input.ReadLine);
            if (line.Wait(TimeSpan.FromMilliseconds(250)) && line.Result is null) throw new CliUsageException(nothingToSend);
        }

        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        var predicates = new TrustPredicates(state);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
        if (seconds is { } s) cts.CancelAfter(TimeSpan.FromSeconds(s));

        return RunAsync().GetAwaiter().GetResult();

        async Task<int> RunAsync()
        {
            Stream stream;
            WebSocketSession? session = null;
            try
            {
                if (!quiet) stderr.WriteLine($"connecting to {MarkdownSecrets.RedactUrl(broker.GetLeftPart(UriPartial.Path))} …");
                stream = await OpenAsync();
            }
            catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException
                                          or System.Security.Authentication.AuthenticationException
                                          or System.Net.WebSockets.WebSocketException or System.Net.Http.HttpRequestException
                                          or InvalidOperationException or OperationCanceledException)
            {
                stderr.WriteLine("error: " + OutputText.NoConnection(ex, cts.Token, services, broker.Authority, $"{seconds} s (--seconds)"));
                return ExitCodes.Failure;
            }

            await using var streamScope = stream;
            await using var sessionScope = session;
            var writeLock = new SemaphoreSlim(1, 1);
            async Task WriteAsync(byte[] packet)
            {
                await writeLock.WaitAsync(CancellationToken.None);
                try
                {
                    await stream.WriteAsync(packet, CancellationToken.None);
                    await stream.FlushAsync(CancellationToken.None);
                }
                finally { writeLock.Release(); }
            }

            int received = 0, published = 0;
            bool failed = false;
            // What this command still needs from the broker. --seconds running out before it came
            // is a failure, not the end of a session.
            string? unanswered = "the MQTT CONNECT";
            // The messages to publish go out whether or not anybody reads what this prints.
            bool listening = false;
            using var reader = OutputReader.StopWhenGone(stdout, cts, () => listening);
            var watch = Stopwatch.StartNew();
            ushort nextId = 0;
            ushort NextId() => nextId = (ushort)(nextId == ushort.MaxValue ? 1 : nextId + 1);

            string Why(MqttPacket? p) =>
                p is { Type: MqttCodec.Disconnect } && MqttCodec.DisconnectError(version, p) is { } why ? ": " + why : "";

            // One packet at a time is read ahead, while the next line of stdin is waited for.
            Task<MqttPacket?>? ahead = null;
            async Task<MqttPacket?> NextAsync()
            {
                var packet = ahead ?? MqttCodec.ReadAsync(stream, cts.Token);
                ahead = null;
                return await packet;
            }

            async Task OnPublishAsync(MqttPacket p)
            {
                var message = MqttCodec.DecodePublish(version, p, out var id);
                if (message.Qos == 1) await WriteAsync(MqttCodec.EncodePubAck(id));
                if (received >= count) return;   // more can arrive while another answer is waited for
                received++;
                stdout.WriteLine(json ? Json(message) : message.Topic + " " + Text(message.Payload));
                stdout.Flush();
            }

            // Wait for one answer, printing any messages that arrive first (retained messages often
            // arrive before the SUBACK has been read).
            async Task<MqttPacket?> WaitForAsync(int type, ushort id)
            {
                while (await NextAsync() is { } p)
                {
                    if (p.Type == MqttCodec.Publish) { await OnPublishAsync(p); continue; }
                    if (p.Type == type && (id == 0 || MqttCodec.PacketIdOf(p) == id)) return p;
                    if (p.Type == MqttCodec.Disconnect) return p;
                }
                // Over a WebSocket, running out of time reads as the end of the stream.
                cts.Token.ThrowIfCancellationRequested();
                return null;
            }

            try
            {
                await WriteAsync(MqttCodec.EncodeConnect(version, clientId, username, password, keepAlive, cleanStart: true));
                MqttPacket? connAck;
                try { connAck = await WaitForAsync(MqttCodec.ConnAck, 0).WaitAsync(services.StreamAnswerWithin, cts.Token); }
                catch (TimeoutException)
                {
                    stderr.WriteLine($"error: no answer to {unanswered} within {services.StreamAnswerWithin.TotalSeconds:0.###} s");
                    return ExitCodes.Failure;
                }
                if (connAck is null || connAck.Type != MqttCodec.ConnAck)
                {
                    stderr.WriteLine("error: the broker closed the connection before accepting it" +
                        (cert is null ? " (does it require a client certificate?)" : ""));
                    return ExitCodes.Failure;
                }
                int code = MqttCodec.ConnAckCode(connAck);
                if (code != 0)
                {
                    stderr.WriteLine($"error: the broker refused the connection: {MqttCodec.ConnAckReason(version, code)}");
                    return ExitCodes.Failure;
                }
                unanswered = topics.Count > 0 ? "the subscription" : publishTopic is not null ? "the publish" : null;
                if (!quiet) stderr.WriteLine($"connected as {clientId} (MQTT {(version == 5 ? "5.0" : "3.1.1")}).");

                if (keepAlive > 0)
                    _ = Task.Run(async () =>
                    {
                        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, keepAlive * 3 / 4)));
                        try
                        {
                            while (await timer.WaitForNextTickAsync(cts.Token))
                                await WriteAsync(MqttCodec.PingRequest);
                        }
                        catch { /* stopped */ }
                    });

                if (topics.Count > 0)
                {
                    ushort id = NextId();
                    await WriteAsync(MqttCodec.EncodeSubscribe(version, id, topics.Select(t => (t, qos))));
                    var subAck = await WaitForAsync(MqttCodec.SubAck, id);
                    if (subAck?.Type != MqttCodec.SubAck)
                    {
                        stderr.WriteLine("error: the broker closed the connection instead of answering the subscription" + Why(subAck));
                        return ExitCodes.Failure;
                    }
                    var codes = MqttCodec.SubAckCodes(version, subAck);
                    for (int i = 0; i < topics.Count; i++)
                    {
                        int granted = i < codes.Count ? codes[i] : 0x80;
                        if (granted >= 0x80)
                        {
                            failed = true;
                            stderr.WriteLine($"error: the broker refused the subscription to {topics[i]} (code 0x{granted:X2})");
                        }
                        else if (!quiet) stderr.WriteLine($"subscribed to {topics[i]} (QoS {granted}).");
                    }
                    if (failed && codes.All(c => c >= 0x80))
                    {
                        await WriteAsync(MqttCodec.DisconnectPacket);
                        return ExitCodes.Failure;
                    }
                }

                unanswered = publishTopic is not null ? "the publish" : null;
                foreach (var payload in payloads)
                    if (!await PublishAsync(publishTopic!, payload)) return ExitCodes.Failure;

                unanswered = null;
                bool any = false;
                while (line is not null)
                {
                    while (!line.IsCompleted && (count is null || received < count))
                    {
                        ahead ??= MqttCodec.ReadAsync(stream, cts.Token);
                        if (await Task.WhenAny(line, ahead) == line) break;
                        var p = await NextAsync();
                        if (p is null) cts.Token.ThrowIfCancellationRequested();
                        if (p is null || p.Type == MqttCodec.Disconnect)
                        {
                            // The end of the input may be there as well, and only not be read yet.
                            if (await Task.WhenAny(line, Task.Delay(250)) == line && await line is null) break;
                            stderr.WriteLine("error: the broker closed the connection before the input ended" + Why(p));
                            return ExitCodes.Failure;
                        }
                        if (p.Type == MqttCodec.Publish) await OnPublishAsync(p);
                    }
                    // With --count met, the lines that are there still go out, and an input that is only
                    // open does not hold the command up.
                    if (await Task.WhenAny(line, Task.Delay(250)) != line || await line is not { } text) break;
                    unanswered = "the publish";
                    if (!await PublishAsync(publishTopic!, InputText.ToBytes(text))) return ExitCodes.Failure;
                    unanswered = null;
                    any = true;
                    line = Task.Run(input.ReadLine);
                }
                if (line is { IsCompleted: true } && !any)
                {
                    stderr.WriteLine(nothingToSend);
                    return ExitCodes.Usage;
                }
                if (topics.Count > 0)
                {
                    listening = true;
                    while (count is null || received < count)
                    {
                        var p = await NextAsync();
                        if (p is null)
                        {
                            if (cts.IsCancellationRequested) break;
                            Ended("the broker closed the connection");
                            break;
                        }
                        if (p.Type == MqttCodec.Publish) await OnPublishAsync(p);
                        else if (p.Type == MqttCodec.Disconnect)
                        {
                            if (Why(p) is { Length: > 0 } why)
                            {
                                failed = true;
                                stderr.WriteLine("error: the broker disconnected" + why);
                            }
                            else Ended("the broker disconnected");
                            break;
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                if (services.Cancel.IsCancellationRequested)
                {
                    if (publishTopic is not null && !listening)
                    {
                        failed = true;
                        stderr.WriteLine($"error: cancelled before everything was published ({published} message{(published == 1 ? "" : "s")} published)");
                    }
                    else if (!quiet) stderr.WriteLine("cancelled.");
                }
                else if (unanswered is not null)
                {
                    failed = true;
                    stderr.WriteLine($"error: no answer to {unanswered} within {seconds} s (--seconds)");
                }
            }
            catch (Exception ex) when (ex is IOException or EndOfStreamException or InvalidDataException
                                          or System.Net.WebSockets.WebSocketException)
            {
                stderr.WriteLine("error: the connection broke: " + ex.Message);
                return ExitCodes.Failure;
            }

            try { await WriteAsync(MqttCodec.DisconnectPacket); } catch { /* already gone */ }
            if (session is not null) await session.CloseAsync(CancellationToken.None);
            if (!quiet && reader.Gone) stderr.WriteLine(OutputReader.Notice + ".");
            if (!quiet && topics.Count > 0)
                stderr.WriteLine($"done after {watch.Elapsed.TotalSeconds:F1} s ({received} message{(received == 1 ? "" : "s")}).");
            return failed ? ExitCodes.Failure : ExitCodes.Ok;

            // The broker ended the session without giving a reason. In MQTT 3.1.1 it has no way to give
            // one, so whoever asked for a number of messages and got fewer is told by the exit code.
            void Ended(string how)
            {
                if (count is not null)
                {
                    failed = true;
                    stderr.WriteLine($"error: {how} after {received} of {count} message{(count == 1 ? "" : "s")}");
                }
                else if (!quiet) stderr.WriteLine(how + ".");
            }

            // False when the connection ended. A refusal by the broker is reported, and the next message goes out.
            async Task<bool> PublishAsync(string topic, byte[] payload)
            {
                ushort id = qos > 0 ? NextId() : (ushort)0;
                await WriteAsync(MqttCodec.EncodePublish(version, topic, payload, qos, retain, id));
                if (qos > 0)
                {
                    var ack = await WaitForAsync(MqttCodec.PubAck, id);
                    if (ack?.Type != MqttCodec.PubAck)
                    {
                        stderr.WriteLine("error: the broker closed the connection instead of acknowledging the publish" + Why(ack));
                        return false;
                    }
                    // MQTT 5 puts a reason code after the packet id; 0x80 and above is a refusal.
                    if (version == 5 && ack.Body.Length >= 3 && ack.Body[2] >= 0x80)
                    {
                        failed = true;
                        stderr.WriteLine($"error: the broker refused the publish to {topic} (code 0x{ack.Body[2]:X2})");
                        return true;
                    }
                }
                published++;
                if (!quiet) stderr.WriteLine($"> {topic} ({payload.Length} bytes{(qos > 0 ? ", acknowledged" : "")})");
                return true;
            }

            async Task<Stream> OpenAsync()
            {
                switch (broker.Scheme)
                {
                    case "mqtts" or "ssl":
                        return await StreamTransport.OpenTlsAsync(broker.Host, broker.IsDefaultPort || broker.Port < 0 ? 8883 : broker.Port,
                            cert, transport, predicates.For(broker.Host), alpn.Count > 0 ? alpn : null, cts.Token,
                            services.StreamAnswerWithin);
                    case "mqtt" or "tcp":
                        return await StreamTransport.OpenPlainAsync(
                            broker.Host, broker.IsDefaultPort || broker.Port < 0 ? 1883 : broker.Port, transport, cts.Token,
                            services.StreamAnswerWithin);
                    default:
                        var wsUrl = broker.AbsolutePath == "/" ? new Uri(broker, "/mqtt") : broker;
                        session = new WebSocketSession { AnswerWithin = services.StreamAnswerWithin };
                        await session.ConnectAsync(wsUrl.AbsoluteUri, cert, null, insecure, transport,
                            predicates.For(broker.Host), cts.Token, subProtocols: new[] { "mqtt" });
                        return new WebSocketByteStream(session, cts.Token);
                }
            }
        }
    }

    internal static string Text(byte[] payload)
    {
        try { return new UTF8Encoding(false, true).GetString(payload); }
        catch (DecoderFallbackException) { return $"[binary {payload.Length} bytes]"; }
    }

    internal static string Json(MqttMessage m)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("topic", m.Topic);
            try { w.WriteString("payload", new UTF8Encoding(false, true).GetString(m.Payload)); }
            catch (DecoderFallbackException) { w.WriteString("payloadBase64", Convert.ToBase64String(m.Payload)); }
            w.WriteNumber("qos", m.Qos);
            w.WriteBoolean("retain", m.Retain);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static int? PositiveInt(string? raw, string flag)
    {
        if (raw is null) return null;
        if (!int.TryParse(raw, out var n) || n < 1)
            throw new CliUsageException($"{flag} expects a positive number, got '{raw}'.");
        return n;
    }
}
