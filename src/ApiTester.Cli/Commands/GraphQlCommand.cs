using System.Globalization;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary>First-class GraphQL CLI command (<c>certapi graphql introspect|query|subscribe</c>)
/// supporting mTLS schema introspection (summary / SDL), queries with variables/operationName/select,
/// and live subscriptions over RFC <c>graphql-transport-ws</c> and GraphQL-over-SSE.</summary>
public static class GraphQlCommand
{
    public static string Help => HelpText.For("graphql");

    // The server's text as it wrote it: é and <b>, not \u00E9 and \u003Cb\u003E.
    private static readonly JsonSerializerOptions AsWritten = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly JsonSerializerOptions AsWrittenIndented = new(AsWritten) { WriteIndented = true };

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        bool sdl = args.Flag("--sdl");
        string? outFile = args.Value("--out");
        string? varsArg = args.Value("--variables");
        string? operationName = args.Value("--operation");
        string? selectPath = args.Value("--select");
        string? protocolArg = args.Value("--protocol");
        string? maxEventsRaw = args.Value("--max-events");
        string? timeoutRaw = args.Value("--timeout");
        var headerLines = args.Values("-H", "--header");
        string? bearer = args.Value("--bearer");
        string? workspace = args.Value("--workspace");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        bool json = args.Flag("--json");

        var transportOverrides = TransportFlags.Parse(args, out bool showRedirects, environment: services.Environment, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);
        var positionals = args.Positionals();
        if (positionals.Count == 0) throw new CliUsageException(Help);

        string sub = positionals[0].ToLowerInvariant();
        if (sub is not ("introspect" or "query" or "subscribe"))
            throw new CliUsageException($"Unknown graphql subcommand '{positionals[0]}'. Use: introspect, query, subscribe.\n\n{Help}");
        if (sub != "introspect" && (sdl || outFile is not null))
            throw new CliUsageException($"--sdl and --out are only supported with 'certapi graphql introspect'.");
        if (sub == "introspect" && (varsArg is not null || operationName is not null || selectPath is not null || protocolArg is not null || maxEventsRaw is not null))
            throw new CliUsageException("'certapi graphql introspect' does not accept --variables, --operation, --select, --protocol, or --max-events.");
        if (sub == "query" && (protocolArg is not null || maxEventsRaw is not null))
            throw new CliUsageException("--protocol and --max-events are only supported with 'certapi graphql subscribe'.");
        if (sub == "subscribe" && selectPath is not null)
            throw new CliUsageException("--select is only supported with 'certapi graphql query'.");

        int timeoutSec = 100;
        if (timeoutRaw is not null && (!int.TryParse(timeoutRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out timeoutSec) || timeoutSec <= 0))
            throw new CliUsageException($"--timeout expects a positive integer number of seconds, got '{timeoutRaw}'.");
        else if (timeoutRaw is null && services.Profile?.Timeout is { } pt and > 0)
            timeoutSec = pt;

        var headers = BuildHeaders(headerLines, bearer, services.Profile);
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", headers) is { } overrides)
            throw new CliUsageException(overrides);
        var transport = transportOverrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure });
        var trustState = PeekWorkspacePins(workspace, services, stderr);
        var trustPredicates = trustState.TrustedServerCerts.Count > 0 ? new TrustPredicates(trustState) : null;

        return sub switch
        {
            "introspect" => RunIntrospect(positionals, sdl, outFile, json, headers, cert, transport, showRedirects, trustPredicates, timeoutSec, stdout, stderr, services),
            "query" => RunQuery(positionals, varsArg, operationName, selectPath, json, headers, cert, transport, showRedirects, trustPredicates, timeoutSec, input, stdout, stderr, services),
            "subscribe" => RunSubscribe(positionals, varsArg, operationName, protocolArg, maxEventsRaw, json, headers, cert, transport, showRedirects, trustPredicates, timeoutSec, input, stdout, stderr, services),
            _ => throw new CliUsageException($"Unknown graphql subcommand '{positionals[0]}'. Use: introspect, query, subscribe.\n\n{Help}")
        };
    }

    private static int RunIntrospect(
        IReadOnlyList<string> positionals, bool sdl, string? outFile, bool json,
        List<KeyValuePair<string, string>> headers, X509Certificate2? cert, TransportOptions transport,
        bool showRedirects, TrustPredicates? trustPredicates, int timeoutSec, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        if (positionals.Count != 2)
            throw new CliUsageException("Usage: certapi graphql introspect <url> [--sdl] [--out <file>] [--json]");
        string url = positionals[1];
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            throw new CliUsageException($"graphql introspect requires an absolute http:// or https:// URL, got '{url}'.");

        string body = GraphQL.BuildBody(GraphQL.IntrospectionQuery, null, "IntrospectionQuery");
        var req = new ApiRequest
        {
            Method = HttpMethod.Post,
            Url = url,
            Headers = headers,
            Body = body,
            ContentType = "application/json",
            Timeout = TimeSpan.FromSeconds(timeoutSec)
        };

        var resp = services.Client.SendAsync(req, cert, transport, trustPredicates?.For(uri.Host), cancellationToken: services.Cancel)
            .GetAwaiter().GetResult();
        if (showRedirects && resp.Redirects.Count > 0) stderr.WriteLine(OutputText.RedirectLines(resp.Redirects));
        if (resp.Error is not null)
        {
            stderr.WriteLine($"[x] graphql introspect failed: {resp.Error.Message}");
            return ExitCodes.Failure;
        }
        if ((resp.StatusCode ?? 0) >= 400)
        {
            stderr.WriteLine($"[x] graphql introspect returned HTTP {resp.StatusCode}{WhyIn(Encoding.UTF8.GetString(resp.Body ?? []))}");
            return ExitCodes.Failure;
        }

        string rawJson = Encoding.UTF8.GetString(resp.Body ?? Array.Empty<byte>()).TrimStart('\uFEFF');
        bool hasGraphQlErrors = false;
        string? errorsText = null;
        try
        {
            if (JsonNode.Parse(rawJson) is JsonObject obj && obj["errors"] is JsonArray errs && errs.Count > 0)
            {
                hasGraphQlErrors = true;
                errorsText = errs.ToJsonString(AsWritten);
            }
        }
        catch (JsonException ex)
        {
            stderr.WriteLine($"[x] Could not parse GraphQL introspection response: {ex.Message}");
            return ExitCodes.Failure;
        }

        string output;
        int cutTypes = 0;
        try
        {
            if (sdl) output = GraphQL.RenderSdl(rawJson, out cutTypes);
            else if (json) output = rawJson;
            else output = GraphQL.FormatIntrospectionSummary(rawJson);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            if (hasGraphQlErrors)
            {
                stderr.WriteLine($"[x] graphql introspect error: {errorsText}");
                return ExitCodes.Failure;
            }
            stderr.WriteLine($"[x] Could not parse GraphQL introspection response: {ex.Message}");
            return ExitCodes.Failure;
        }
        if (cutTypes > 0)
            stderr.WriteLine($"[!] {cutTypes} type(s) are lists nested deeper than the server described them, and are written as Any.");

        if (hasGraphQlErrors && !json)
            stderr.WriteLine($"[!] graphql introspect errors: {errorsText}");

        if (!string.IsNullOrWhiteSpace(outFile))
        {
            string? dir = Path.GetDirectoryName(Path.GetFullPath(outFile));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(outFile, output + "\n", new UTF8Encoding(false));
            stderr.WriteLine($"[ok] Wrote GraphQL introspection {(sdl ? "SDL" : "output")} to {outFile}.");
        }
        else
        {
            stdout.WriteLine(output);
        }
        return hasGraphQlErrors ? ExitCodes.Failure : ExitCodes.Ok;
    }

    private static int RunQuery(
        IReadOnlyList<string> positionals, string? varsArg, string? operationName, string? selectPath, bool json,
        List<KeyValuePair<string, string>> headers, X509Certificate2? cert, TransportOptions transport,
        bool showRedirects, TrustPredicates? trustPredicates, int timeoutSec, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        if (positionals.Count != 3)
            throw new CliUsageException("Usage: certapi graphql query <url> <query|@file|@-> [--variables <json|@file>] [--operation <name>] [--select <path>] [--json]");

        string url = positionals[1];
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            throw new CliUsageException($"graphql query requires an absolute http:// or https:// URL, got '{url}'.");

        string queryDoc = ReadTextOrAtFile(positionals[2], input, allowStdin: true, "query");
        string? varsJson = varsArg is null ? null : ReadTextOrAtFile(varsArg, input, allowStdin: false, "--variables");

        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("POST", queryDoc, operationName) is { } safeBlock)
            throw new CliUsageException(safeBlock);

        string body;
        try { body = GraphQL.BuildBody(queryDoc, varsJson, operationName); }
        catch (JsonException ex) { throw new CliUsageException(ex.Message); }

        var req = new ApiRequest
        {
            Method = HttpMethod.Post,
            Url = url,
            Headers = headers,
            Body = body,
            ContentType = "application/json",
            Timeout = TimeSpan.FromSeconds(timeoutSec)
        };

        var resp = services.Client.SendAsync(req, cert, transport, trustPredicates?.For(uri.Host), cancellationToken: services.Cancel)
            .GetAwaiter().GetResult();
        if (showRedirects && resp.Redirects.Count > 0) stderr.WriteLine(OutputText.RedirectLines(resp.Redirects));
        if (resp.Error is not null)
        {
            stderr.WriteLine($"[x] graphql query failed: {resp.Error.Message}");
            return ExitCodes.Failure;
        }

        string rawBody = Encoding.UTF8.GetString(resp.Body ?? Array.Empty<byte>());
        bool hasGraphQlErrors = false;
        JsonNode? parsed = null;
        try
        {
            parsed = JsonNode.Parse(rawBody.TrimStart('\uFEFF'));
            if (parsed is JsonObject obj && obj["errors"] is JsonArray errs && errs.Count > 0)
                hasGraphQlErrors = true;
        }
        catch (JsonException) { }

        string? selectError = null;
        if (!string.IsNullOrWhiteSpace(selectPath))
        {
            var selected = parsed is null ? null : SelectPath(parsed, selectPath!, out selectError);
            if (selected is JsonValue sv && sv.GetValueKind() == JsonValueKind.String && !json)
                stdout.WriteLine(sv.GetValue<string>());
            else if (parsed is not null && selectError is null)
                stdout.WriteLine(selected?.ToJsonString(AsWritten) ?? "null");
            // The selection does not show what the server said against the query.
            if (resp.StatusCode >= 400)
                stderr.WriteLine($"[x] graphql query returned HTTP {resp.StatusCode}{WhyIn(rawBody)}");
            else if (hasGraphQlErrors)
                stderr.WriteLine($"[x] graphql query error{WhyIn(rawBody)}");
        }
        else if (json || parsed is null)
        {
            stdout.WriteLine(rawBody);
        }
        else
        {
            stdout.WriteLine(parsed.ToJsonString(AsWrittenIndented));
        }

        if ((resp.StatusCode ?? 0) >= 400 || hasGraphQlErrors)
            return ExitCodes.Failure;
        // A login page with status 200, or JSON of some other kind: the query was not answered.
        if (parsed is not JsonObject answer || !(answer.ContainsKey("data") || answer.ContainsKey("errors")))
        {
            stderr.WriteLine("[x] graphql query: the server's answer is not a GraphQL response: it has neither data nor errors.");
            return ExitCodes.Failure;
        }
        if (selectError is not null)
        {
            stderr.WriteLine($"[x] graphql query --select: {selectError}");
            return ExitCodes.Failure;
        }
        return ExitCodes.Ok;
    }

    private static int RunSubscribe(
        IReadOnlyList<string> positionals, string? varsArg, string? operationName, string? protocolArg,
        string? maxEventsRaw, bool json, List<KeyValuePair<string, string>> headers, X509Certificate2? cert,
        TransportOptions transport, bool showRedirects, TrustPredicates? trustPredicates, int timeoutSec,
        TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        if (positionals.Count != 3)
            throw new CliUsageException("Usage: certapi graphql subscribe <url> <subscription|@file|@-> [--protocol ws|sse] [--max-events <n>] [--timeout <s>] [--json]");

        string rawUrl = positionals[1];
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https" or "ws" or "wss"))
            throw new CliUsageException($"graphql subscribe requires an http(s):// or ws(s):// URL, got '{rawUrl}'.");

        var httpForm = new UriBuilder(uri) { Scheme = uri.Scheme is "https" or "wss" ? "https" : "http", Port = uri.Port }.Uri;
        if (ApiClient.ValidateTransport(transport, httpForm.AbsoluteUri) is { } problem) throw new CliUsageException(problem);
        if (transport.ProxyHeaders.Count > 0) throw new CliUsageException("--proxy-header applies to 'graphql introspect' and 'graphql query' only.");
        if (transport.Version is HttpVersionMode.Http2 or HttpVersionMode.Http3)
            throw new CliUsageException("A subscription is read over HTTP/1.1: --http2 and --http3 apply to 'graphql introspect' and 'graphql query' only.");

        string subDoc = ReadTextOrAtFile(positionals[2], input, allowStdin: true, "subscription");
        string? varsJson = varsArg is null ? null : ReadTextOrAtFile(varsArg, input, allowStdin: false, "--variables");

        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("graphql subscribe"));

        int? maxEvents = null;
        if (maxEventsRaw is not null)
        {
            if (!int.TryParse(maxEventsRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int mv) || mv <= 0)
                throw new CliUsageException($"--max-events expects a positive integer, got '{maxEventsRaw}'.");
            maxEvents = mv;
        }

        string protocol;
        if (string.IsNullOrWhiteSpace(protocolArg))
            protocol = uri.Scheme is "ws" or "wss" ? "ws" : "sse";
        else
        {
            protocol = protocolArg.Trim().ToLowerInvariant();
            if (protocol is not ("ws" or "sse"))
                throw new CliUsageException($"--protocol must be 'ws' or 'sse', got '{protocolArg}'.");
        }

        string payloadJson;
        try { payloadJson = GraphQL.BuildBody(subDoc, varsJson, operationName); }
        catch (JsonException ex) { throw new CliUsageException(ex.Message); }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
        cts.CancelAfter(TimeSpan.FromSeconds(timeoutSec));
        using var reader = OutputReader.StopWhenGone(stdout, cts);

        return protocol == "ws"
            ? RunSubscribeWsAsync(uri, payloadJson, maxEvents, json, headers, cert, transport, trustPredicates, services, timeoutSec, stdout, stderr, cts.Token)
                .GetAwaiter().GetResult()
            : RunSubscribeSseAsync(uri, payloadJson, maxEvents, json, headers, cert, transport, showRedirects, trustPredicates, services, timeoutSec, stdout, stderr, cts.Token)
                .GetAwaiter().GetResult();
    }

    /// <summary>Implements RFC <c>graphql-transport-ws</c> over WebSocket:
    /// <c>connection_init</c> -> <c>connection_ack</c>, server <c>ping</c> -> <c>pong</c>,
    /// <c>subscribe</c> -> <c>next</c> / <c>error</c> / <c>complete</c>.</summary>
    private static async Task<int> RunSubscribeWsAsync(
        Uri uri, string payloadJson, int? maxEvents, bool json,
        List<KeyValuePair<string, string>> headers, X509Certificate2? cert, TransportOptions transport,
        TrustPredicates? trustPredicates, CliServices services, int timeoutSec, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        string wsUrl = uri.Scheme.ToLowerInvariant() switch
        {
            "http" => "ws://" + uri.Authority + uri.PathAndQuery,
            "https" => "wss://" + uri.Authority + uri.PathAndQuery,
            _ => uri.AbsoluteUri
        };

        await using var session = new WebSocketSession { AnswerWithin = services.StreamAnswerWithin };
        try
        {
            await session.ConnectAsync(
                wsUrl, cert, headers, transport.IgnoreServerCertificateErrors, transport,
                trustPredicates?.For(uri.Host), ct, subProtocols: ["graphql-transport-ws"]).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or HttpRequestException or OperationCanceledException or InvalidOperationException)
        {
            stderr.WriteLine($"[x] graphql-transport-ws handshake failed: {OutputText.NoConnection(ex, ct, services, uri.Authority, $"{timeoutSec} s (--timeout)")}");
            return ExitCodes.Failure;
        }

        bool acked = false;
        int received = 0;
        bool hadError = false;
        WebSocketMessage? close = null;
        string NotAcknowledged() =>
            $"[x] graphql-transport-ws {(services.Cancel.IsCancellationRequested ? "cancelled" : "timed out")} before connection_ack.";
        const string subId = "1";
        using var receiveCts = new CancellationTokenSource();
        var cancelSignal = Task.Delay(Timeout.Infinite, ct);

        try
        {
            // 1. Send connection_init
            await session.SendTextAsync("{\"type\":\"connection_init\"}", ct).ConfigureAwait(false);

            await using var enumerator = session.ReceiveAllAsync(receiveCts.Token).GetAsyncEnumerator(receiveCts.Token);
            while (true)
            {
                var moveTask = enumerator.MoveNextAsync().AsTask();
                var finished = await Task.WhenAny(moveTask, cancelSignal).ConfigureAwait(false);
                if (finished == cancelSignal)
                {
                    // Timeout / Ctrl+C fired while socket is still open: send graphql-transport-ws
                    // `complete` and a clean WebSocket close BEFORE canceling the receive loop
                    // (canceling ClientWebSocket.ReceiveAsync directly aborts the socket!).
                    if (acked)
                        await TeardownWsAsync(session, sendComplete: true, subId).ConfigureAwait(false);
                    receiveCts.Cancel();
                    try { await moveTask.ConfigureAwait(false); } catch { }
                    if (!acked)
                    {
                        stderr.WriteLine(NotAcknowledged());
                        return ExitCodes.Failure;
                    }
                    return hadError ? ExitCodes.Failure : ExitCodes.Ok;
                }

                if (!await moveTask.ConfigureAwait(false)) break;
                var msg = enumerator.Current;
                if (msg.IsClose) { close = msg; break; }
                if (!msg.IsText || string.IsNullOrWhiteSpace(msg.Text)) continue;

                JsonObject? frame;
                try { frame = JsonNode.Parse(msg.Text) as JsonObject; }
                catch (JsonException) { continue; }
                if (frame is null) continue;

                string? type = frame["type"] is JsonValue tv && tv.GetValueKind() == JsonValueKind.String
                    ? tv.GetValue<string>() : null;
                string? frameId = frame["id"] is JsonValue idv && idv.GetValueKind() == JsonValueKind.String
                    ? idv.GetValue<string>() : null;
                switch (type)
                {
                    case "ping":
                    {
                        var pong = new JsonObject { ["type"] = "pong" };
                        if (frame["payload"] is { } p) pong["payload"] = p.DeepClone();
                        await session.SendTextAsync(pong.ToJsonString(), ct).ConfigureAwait(false);
                        break;
                    }
                    case "pong":
                        break;

                    case "connection_ack":
                    {
                        if (!acked)
                        {
                            acked = true;
                            var subMsg = new JsonObject
                            {
                                ["id"] = subId,
                                ["type"] = "subscribe",
                                ["payload"] = JsonNode.Parse(payloadJson)
                            };
                            await session.SendTextAsync(subMsg.ToJsonString(), ct).ConfigureAwait(false);
                        }
                        break;
                    }

                    case "next":
                    {
                        if (!acked || !string.Equals(frameId, subId, StringComparison.Ordinal)) break;
                        var evPayload = frame["payload"];
                        bool eventHasError = evPayload is JsonObject evObj &&
                            evObj["errors"] is JsonArray evErrs && evErrs.Count > 0;
                        if (eventHasError) hadError = true;
                        if (json)
                            stdout.WriteLine(evPayload?.ToJsonString(AsWritten) ?? "null");
                        else
                            stdout.WriteLine($"{(eventHasError ? "[!]" : "[ok]")} event #{received + 1}: {evPayload?.ToJsonString(AsWritten) ?? "null"}");
                        stdout.Flush();
                        received++;
                        if (maxEvents is { } limit && received >= limit)
                        {
                            await TeardownWsAsync(session, sendComplete: true, subId).ConfigureAwait(false);
                            return hadError ? ExitCodes.Failure : ExitCodes.Ok;
                        }
                        break;
                    }

                    case "error":
                    {
                        if (!acked || !string.Equals(frameId, subId, StringComparison.Ordinal)) break;
                        hadError = true;
                        string errText = frame["payload"]?.ToJsonString(AsWritten) ?? "GraphQL subscription error";
                        if (json) stdout.WriteLine(frame.ToJsonString(AsWritten));
                        else stderr.WriteLine($"[x] graphql error: {errText}");
                        await TeardownWsAsync(session, sendComplete: false, subId).ConfigureAwait(false);
                        return ExitCodes.Failure;
                    }

                    case "complete":
                    {
                        if (!acked || !string.Equals(frameId, subId, StringComparison.Ordinal)) break;
                        await TeardownWsAsync(session, sendComplete: false, subId).ConfigureAwait(false);
                        return hadError ? ExitCodes.Failure : ExitCodes.Ok;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            if (acked)
            {
                await TeardownWsAsync(session, sendComplete: true, subId).ConfigureAwait(false);
                return hadError ? ExitCodes.Failure : ExitCodes.Ok;
            }
            stderr.WriteLine(NotAcknowledged());
            return ExitCodes.Failure;
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or InvalidOperationException)
        {
            stderr.WriteLine($"[x] graphql-transport-ws error: {ex.Message}");
            return ExitCodes.Failure;
        }

        if (session.Fault is { } fault)
        {
            stderr.WriteLine($"[x] graphql-transport-ws error: {fault}");
            return ExitCodes.Failure;
        }

        if (!acked)
        {
            stderr.WriteLine($"[x] graphql-transport-ws server closed before connection_ack{(close is null ? "" : $" ({close.CloseSummary})")}.");
            return ExitCodes.Failure;
        }
        if (close is { ClosedCleanly: false })
        {
            stderr.WriteLine($"[x] graphql-transport-ws server closed the connection: {close.CloseSummary}");
            return ExitCodes.Failure;
        }
        return hadError ? ExitCodes.Failure : ExitCodes.Ok;
    }

    private static async Task TeardownWsAsync(WebSocketSession session, bool sendComplete, string subId)
    {
        using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        if (sendComplete)
        {
            try { await session.SendTextAsync($"{{\"id\":\"{subId}\",\"type\":\"complete\"}}", closeCts.Token).ConfigureAwait(false); }
            catch { }
        }
        try { await session.CloseAsync(closeCts.Token).ConfigureAwait(false); }
        catch { }
    }

    /// <summary>Implements GraphQL-over-SSE (<c>POST</c> with <c>Accept: text/event-stream</c>). A
    /// redirect is followed as far as <c>sse</c> follows one: within the origin asked for.</summary>
    private static async Task<int> RunSubscribeSseAsync(
        Uri uri, string payloadJson, int? maxEvents, bool json,
        List<KeyValuePair<string, string>> headers, X509Certificate2? cert, TransportOptions transport,
        bool showRedirects, TrustPredicates? trustPredicates, CliServices services, int timeoutSec, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        if (uri.Scheme is "ws" or "wss")
            throw new CliUsageException("--protocol sse requires an http:// or https:// URL.");

        using var connection = new StreamConnection(cert, transport, trustPredicates?.For(uri.Host), uri)
        {
            ConnectWithin = services.StreamAnswerWithin,
            AnswerWithin = Timeout.InfiniteTimeSpan   // --timeout covers it, as it covers the whole subscription
        };
        using var http = new HttpClient(connection.Handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var current = uri;
        var method = HttpMethod.Post;
        HttpResponseMessage resp;
        for (int hops = 0; ; hops++)
        {
            using var req = new HttpRequestMessage(method, current);
            req.Headers.TryAddWithoutValidation("Accept", "text/event-stream");
            foreach (var h in headers)
                if (!SseClient.IsHostOfAnother(h.Key, uri, current)) req.Headers.TryAddWithoutValidation(h.Key, h.Value);
            if (AddressCredentials.Authorization(uri.OriginalString, headers) is { } signIn)
                req.Headers.TryAddWithoutValidation("Authorization", signIn);
            if (method == HttpMethod.Post)
                req.Content = new StringContent(payloadJson, Encoding.UTF8, "application/json");

            Uri next;
            int status;
            try
            {
                resp = await connection.AskAsync("the subscription",
                    () => http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct), ct).ConfigureAwait(false);
                status = (int)resp.StatusCode;
                if (status is not (301 or 302 or 303 or 307 or 308) || resp.Headers.Location is not { } location) break;
                next = new Uri(current, location);
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidOperationException or UriFormatException)
            {
                stderr.WriteLine($"[x] graphql SSE subscribe failed: {OutputText.NoConnection(ex, ct, services, current.Authority, $"{timeoutSec} s (--timeout)")}");
                return ExitCodes.Failure;
            }

            resp.Dispose();
            string to = MarkdownSecrets.RedactUrl(next.AbsoluteUri);
            string? refused =
                !transport.FollowRedirects ? $"to {to} was not followed (--no-redirect)."
                : !SseClient.SameOriginOrUpgrade(current, next)
                    ? $"to another origin ({to}) is not followed, because the subscription, the request's headers and the client " +
                      "certificate would go with it. Subscribe at that URL directly if it is the right one."
                : hops >= transport.MaxRedirects ? $"to {to} was not followed: it is more than {transport.MaxRedirects} (--max-redirs)."
                : null;
            if (refused is not null)
            {
                stderr.WriteLine($"[x] graphql SSE subscribe: the redirect ({status}) {refused}");
                return ExitCodes.Failure;
            }
            if (showRedirects)
                stderr.WriteLine(OutputText.RedirectLines([new RedirectHop(status, current.AbsoluteUri, next.AbsoluteUri, false, false)]));
            if (status is 301 or 302 or 303) method = HttpMethod.Get;
            current = next;
        }

        using (resp)
        {
            string? type = resp.Content.Headers.ContentType?.MediaType;
            bool isStream = string.Equals(type, "text/event-stream", StringComparison.OrdinalIgnoreCase);

            Stream stream;
            try { stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return ExitCodes.Ok; }
            using (stream)
            using (var reader = new StreamReader(stream, Encoding.UTF8))
            {
                string? curEvent = null;
                var dataLines = new List<string>();
                int received = 0;
                bool hadError = false, ended = false;
                var other = new StringBuilder();   // what is no part of an event stream

                if (!resp.IsSuccessStatusCode)
                {
                    stderr.WriteLine($"[x] graphql SSE subscribe returned HTTP {(int)resp.StatusCode}{await RefusalAsync(reader, ct).ConfigureAwait(false)}");
                    return ExitCodes.Failure;
                }

                var lines = new EventStreamLines();
                while (!ct.IsCancellationRequested)
                {
                    string? line;
                    try { while (!lines.Next(out line)) lines.Take(await reader.ReadAsync(lines.Buffer.AsMemory(), ct).ConfigureAwait(false)); }
                    catch (OperationCanceledException) { break; }
                    catch (Exception ex) when (ex is IOException or HttpRequestException)
                    {
                        stderr.WriteLine($"[x] graphql SSE stream interrupted: {ex.Message}");
                        return ExitCodes.Failure;
                    }

                    if (line is null)
                    {
                        ended = true;
                        if (dataLines.Count > 0)
                            EmitSseEvent(curEvent, dataLines, ref received, ref hadError, json, stdout, stderr);
                        break;
                    }
                    if (line.Length == 0)
                    {
                        if (string.Equals(curEvent, "complete", StringComparison.OrdinalIgnoreCase))
                            break;
                        if (dataLines.Count > 0)
                        {
                            EmitSseEvent(curEvent, dataLines, ref received, ref hadError, json, stdout, stderr);
                            dataLines.Clear();
                            if (maxEvents is { } limit && received >= limit)
                                break;
                        }
                        curEvent = null;
                        continue;
                    }
                    if (line.StartsWith(':')) { isStream = true; continue; }
                    if (line.StartsWith("event:", StringComparison.OrdinalIgnoreCase))
                        curEvent = line[6..].Trim();
                    else if (line.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                    {
                        string d = line[5..];
                        if (d.StartsWith(' ')) d = d[1..];
                        dataLines.Add(d);
                    }
                    else if (line.StartsWith("id:", StringComparison.OrdinalIgnoreCase) || line.StartsWith("retry:", StringComparison.OrdinalIgnoreCase))
                        isStream = true;
                    else if (other.Length < MaxRefusal)
                        other.Append(line).Append('\n');
                }

                // The server refused the subscription with an ordinary GraphQL answer, or something
                // else answered (a login page). What the body holds decides, not the content type
                // alone: events sent as text/plain are still events, and may still be to come when
                // the time is up.
                if (!isStream && curEvent is null && received == 0 && dataLines.Count == 0 &&
                    (other.Length > 0 || ended && type is not null))
                {
                    string text = other.ToString();
                    if (ErrorsIn(text) is { } errors)
                    {
                        if (json) stdout.WriteLine(JsonNode.Parse(text)!.ToJsonString(AsWritten));
                        else stderr.WriteLine($"[x] graphql error: {errors}");
                    }
                    else
                        stderr.WriteLine($"[x] graphql SSE subscribe: the server answered with {type ?? "a response without a content type"}, not an event stream" +
                                         (string.IsNullOrWhiteSpace(text) ? "" : ": " + StreamTransport.Excerpt(text)));
                    return ExitCodes.Failure;
                }
                return hadError ? ExitCodes.Failure : ExitCodes.Ok;
            }
        }
    }

    private const int MaxRefusal = 64 * 1024;

    /// <summary>The <c>errors</c> of a GraphQL answer as compact JSON, or null when it has none.</summary>
    private static string? ErrorsIn(string body)
    {
        try { return JsonNode.Parse(body) is JsonObject o && o["errors"] is JsonArray { Count: > 0 } errors ? errors.ToJsonString(AsWritten) : null; }
        catch (Exception ex) when (ex is JsonException or ArgumentException) { return null; }   // ArgumentException: a name given twice
    }

    /// <summary>What a body says went wrong: ": " and its GraphQL errors or the start of its text, or
    /// nothing.</summary>
    private static string WhyIn(string body)
    {
        string why = ErrorsIn(body.TrimStart('\uFEFF')) ?? StreamTransport.Excerpt(body);
        return why.Length == 0 ? "" : ": " + why;
    }

    /// <summary>Why a server refused, from the body of an error status. The status is the news, so a
    /// body that is slow to come holds it up for a few seconds at most.</summary>
    private static async Task<string> RefusalAsync(StreamReader body, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(3));
        var start = new char[MaxRefusal];
        int length = 0;
        try
        {
            while (length < start.Length && await body.ReadAsync(start.AsMemory(length), limit.Token).ConfigureAwait(false) is > 0 and var read)
                length += read;
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException) { /* what came will do */ }
        return WhyIn(new string(start, 0, length));
    }

    private static void EmitSseEvent(
        string? eventName, List<string> dataLines, ref int received, ref bool hadError,
        bool json, TextWriter stdout, TextWriter stderr)
    {
        string data = string.Join("\n", dataLines);
        bool eventHasError = false;
        try
        {
            if (JsonNode.Parse(data) is JsonObject obj && obj["errors"] is JsonArray errs && errs.Count > 0)
            {
                eventHasError = true;
                hadError = true;
            }
        }
        catch (JsonException) { }

        if (json)
            stdout.WriteLine(data);
        else
            stdout.WriteLine($"{(eventHasError ? "[!]" : "[ok]")} {(string.IsNullOrEmpty(eventName) ? "next" : eventName)} #{received + 1}: {data}");
        stdout.Flush();
        received++;
    }

    private static string ReadTextOrAtFile(string raw, TextReader stdin, bool allowStdin, string label)
    {
        if (raw == "@-")
        {
            if (!allowStdin) throw new CliUsageException($"{label} does not support @- stdin.");
            string text = stdin.ReadToEnd();
            if (string.IsNullOrWhiteSpace(text)) throw new CliDataException($"No {label} text received on stdin.");
            if (InputText.Problem(text, "The piped text") is { } problem) throw new CliDataException(problem);
            return text;
        }
        if (raw.StartsWith('@'))
        {
            string path = raw[1..];
            if (!File.Exists(path)) throw new CliDataException($"File not found for {label}: {path}");
            return InputFile.ReadText(path);
        }
        return raw;
    }

    private static List<KeyValuePair<string, string>> BuildHeaders(IReadOnlyList<string> headerLines, string? bearer, ConfigProfile? profile)
    {
        var list = new List<KeyValuePair<string, string>>();
        foreach (string line in headerLines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be 'Name: Value', got '{line}'.");
            string name = line[..colon].Trim();
            string value = line[(colon + 1)..].Trim();
            if (HeaderValues.Problem(name, value) is { } problem)
                throw new CliUsageException(problem);
            list.Add(new KeyValuePair<string, string>(name, value));
        }
        if (!string.IsNullOrWhiteSpace(bearer))
        {
            string bv = "Bearer " + bearer.Trim();
            if (HeaderValues.Problem("Authorization", bv) is { } problem)
                throw new CliUsageException(problem);
            AddressCredentials.Add(list, bv);
        }
        if (profile is not null)
        {
            var merged = profile.WithStandingHeaders(list);
            list = merged.ToList();
        }
        return list;
    }

    private static AppState PeekWorkspacePins(string? workspace, CliServices services, TextWriter stderr)
    {
        if (workspace is not null)
        {
            if (!WorkspaceStore.Exists(workspace))
                throw new CliDataException($"Workspace not found: {workspace}");
            try { return WorkspaceStore.PeekFrom(workspace); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or FormatException)
            {
                throw new CliDataException($"Could not read workspace '{workspace}': {ex.Message}");
            }
        }
        string path = services.LiveStatePath;
        if (!WorkspaceStore.Exists(path)) return new AppState();
        try { return WorkspaceStore.PeekFrom(path); }
        catch { return new AppState(); }
    }

    internal static JsonNode? SelectPath(JsonNode root, string select, out string? error)
    {
        error = null;
        string path = select.Trim();
        if (path == "$" || path.Length == 0) return root;
        if (path.StartsWith("$.", StringComparison.Ordinal)) path = path[2..];
        else if (path.StartsWith('$')) path = path[1..];

        JsonNode? cur = root;
        int i = 0;
        while (i < path.Length)
        {
            if (cur is null) { error = $"Path '{select}' hit null before end."; return null; }
            if (path[i] == '.') { i++; continue; }
            if (path[i] == '[')
            {
                int close = path.IndexOf(']', i + 1);
                if (close < 0) { error = $"Unclosed '[' in --select '{select}'."; return null; }
                string key = path[(i + 1)..close].Trim().Trim('\'', '"');
                if (cur is JsonArray arr && int.TryParse(key, NumberStyles.Integer, CultureInfo.InvariantCulture, out int idx))
                {
                    if (idx < 0 || idx >= arr.Count) { error = $"Index [{idx}] out of range."; return null; }
                    cur = arr[idx];
                }
                else if (cur is JsonObject obj && obj.TryGetPropertyValue(key, out cur)) { }
                else { error = $"Segment '[{key}]' not found."; return null; }
                i = close + 1;
                continue;
            }
            int next = path.IndexOfAny(['.', '['], i);
            string seg = next >= 0 ? path[i..next] : path[i..];
            i = next >= 0 ? next : path.Length;
            if (cur is JsonObject o && o.TryGetPropertyValue(seg, out cur)) { }
            else { error = $"Property '{seg}' not found."; return null; }
        }
        return cur;
    }
}
