using System.Diagnostics;
using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace ApiTester.Core;

public sealed class BatchFormatException : Exception
{
    public BatchFormatException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class BatchInputException : Exception
{
    public BatchInputException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class BatchSafeModeException : Exception
{
    public BatchSafeModeException(string message) : base(message) { }
}

public sealed record BatchItem(
    int Index,
    int LineNumber,
    string? Id,
    HttpMethod Method,
    string Url,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    string? Body,
    string? ContentType);

public sealed class BatchResult
{
    public int Index { get; set; }
    public string? Id { get; set; }
    public string Method { get; set; } = "GET";
    public string Url { get; set; } = "";
    public int? StatusCode { get; set; }
    public string? ReasonPhrase { get; set; }
    public double ElapsedMs { get; set; }
    public long BodyBytes { get; set; }
    public bool BodyTruncated { get; set; }
    public string? BodyPreview { get; set; }
    public bool Ok { get; set; }
    public string? Error { get; set; }
}

public sealed record BatchOptions(
    int Concurrency = 16,
    bool Ordered = false,
    bool FailFast = false,
    int MaxBodyBytes = 0,
    bool IncludeSecrets = false,
    TimeSpan? RequestTimeout = null,
    IReadOnlyList<KeyValuePair<string, string>>? DefaultHeaders = null,
    bool SafeMode = false);

public sealed record BatchSummary(
    int Total,
    int Succeeded,
    int Failed,
    TimeSpan Elapsed,
    double RequestsPerSecond,
    double MinMs,
    double P50Ms,
    double P90Ms,
    double P99Ms,
    double MaxMs)
{
    /// <summary>What ended the batch before its input did: a line that cannot be read or that safe
    /// mode blocks, input that fails, or output that cannot be written. Null when nothing did. The
    /// results emitted before it, and the counts here, stand.</summary>
    public Exception? StoppedBy { get; init; }

    /// <summary>True when the caller cancelled the batch.</summary>
    public bool Cancelled { get; init; }
}

/// <summary>High-throughput single-process batch &amp; pipeline HTTP runner. Streams plain URL lines
/// or NDJSON request objects through a bounded channel over one shared warm <see cref="ApiClient"/>
/// (pooled HTTP/1.1 &amp; multiplexed HTTP/2 connections + single Windows certificate lookup),
/// eliminating per-request process-launch overhead for scripted bursts.</summary>
public static class BatchRunner
{
    public const int MaxConcurrency = 256;
    public const int MaxAllowedBodyBytes = 4 * 1024 * 1024;

    public static string SerializeResultLine(BatchResult result) =>
        ReportWriter.Write(result, ReportJson.Batch, skipNulls: true);

    public static string FormatResultText(BatchResult result)
    {
        string prefix = result.Ok ? "[ok]" : "[x]";
        string idPart = string.IsNullOrEmpty(result.Id) ? $"#{result.Index + 1}" : SanitizeSingleLine(result.Id);
        if (result.Error is not null)
            return string.Create(CultureInfo.InvariantCulture,
                $"{prefix} {idPart} {result.Method} {result.Url} -> ERROR ({result.ElapsedMs:0.0} ms): {SanitizeSingleLine(result.Error)}");
        string reason = SanitizeSingleLine(result.ReasonPhrase ?? "");
        return string.Create(CultureInfo.InvariantCulture,
            $"{prefix} {idPart} {result.Method} {result.Url} -> {result.StatusCode} {reason} ({result.ElapsedMs:0.0} ms, {result.BodyBytes} B)");
    }

    /// <summary>What a request object in the input may say.</summary>
    private sealed class RequestObject
    {
        public string? Id, Method, Url, Body, ContentType;
        public Dictionary<string, string>? Headers;
    }

    private const string RequestProperties = "id, method, url, headers, body, contentType";

    /// <summary>Reads one NDJSON request object. Property names are matched in any case; one that means
    /// nothing here is passed to <paramref name="unknownProperty"/>, because a misspelled or unsupported
    /// name (<c>bodyFile</c>) otherwise sends a request without what it was meant to carry.</summary>
    private static RequestObject ReadObject(string json, int lineNumber, Action<string>? unknownProperty)
    {
        var read = new RequestObject();
        try
        {
            using var doc = JsonDocument.Parse(json);
            foreach (var p in doc.RootElement.EnumerateObject())
            {
                switch (p.Name.ToLowerInvariant())
                {
                    case "id": read.Id = Text(p, lineNumber); break;
                    case "method": read.Method = Text(p, lineNumber); break;
                    case "url": read.Url = Text(p, lineNumber); break;
                    case "body": read.Body = Text(p, lineNumber); break;
                    case "contenttype": read.ContentType = Text(p, lineNumber); break;
                    case "headers":
                        read.Headers = null;
                        if (p.Value.ValueKind == JsonValueKind.Null) break;
                        if (p.Value.ValueKind != JsonValueKind.Object)
                            throw new BatchFormatException($"Line {lineNumber}: \"headers\" must be an object of names and string values.");
                        read.Headers = new Dictionary<string, string>();
                        foreach (var h in p.Value.EnumerateObject()) read.Headers[h.Name] = Text(h, lineNumber) ?? "";
                        break;
                    default: unknownProperty?.Invoke(p.Name); break;
                }
            }
        }
        // InvalidOperationException: a string with half a surrogate pair, which has no text.
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new BatchFormatException($"Line {lineNumber}: invalid JSON: {ImportText.Reason(ex)}", ex);
        }
        return read;

        static string? Text(JsonProperty p, int lineNumber) => p.Value.ValueKind switch
        {
            JsonValueKind.String => p.Value.GetString(),
            JsonValueKind.Null => null,
            _ => throw new BatchFormatException($"Line {lineNumber}: \"{SanitizeSingleLine(p.Name)}\" must be a string.")
        };
    }

    /// <summary>Parses a single non-empty, non-comment input line as either NDJSON
    /// (<c>{"method":"POST","url":"..."}</c>) or plain text (<c>URL</c> / <c>METHOD URL</c>).</summary>
    public static BatchItem ParseLine(string rawLine, int index, int lineNumber,
        IReadOnlyList<KeyValuePair<string, string>>? defaultHeaders = null, Action<string>? unknownProperty = null)
    {
        string trimmed = rawLine.Trim();
        string? id = null;
        string methodRaw;
        string url;
        string? body = null;
        string? contentType = null;
        var itemHeaders = new List<KeyValuePair<string, string>>();

        if (trimmed.StartsWith('{'))
        {
            var obj = ReadObject(trimmed, lineNumber, unknownProperty);
            if (string.IsNullOrWhiteSpace(obj.Url))
                throw new BatchFormatException($"Line {lineNumber}: JSON object must include a non-empty \"url\" property.");

            id = string.IsNullOrWhiteSpace(obj.Id) ? null : obj.Id.Trim();
            if (id is not null && HeaderValues.HasLineBreak(id))
                throw new BatchFormatException($"Line {lineNumber}: id contains a line break or NUL character.");
            // A body with no method makes it a POST, as on send and in curl.
            methodRaw = !string.IsNullOrWhiteSpace(obj.Method) ? obj.Method.Trim().ToUpperInvariant()
                : string.IsNullOrEmpty(obj.Body) ? "GET" : "POST";
            url = obj.Url.Trim();
            if (HeaderValues.HasLineBreak(url))
                throw new BatchFormatException($"Line {lineNumber}: url contains a line break or NUL character.");
            body = obj.Body;
            contentType = string.IsNullOrWhiteSpace(obj.ContentType) ? null : obj.ContentType.Trim();

            if (contentType is not null && HeaderValues.HasLineBreak(contentType))
                throw new BatchFormatException($"Line {lineNumber}: contentType contains a line break or NUL character.");

            if (obj.Headers is not null)
            {
                foreach (var kv in obj.Headers)
                {
                    string name = kv.Key.Trim();
                    string val = kv.Value;
                    if (!IsValidToken(name))
                        throw new BatchFormatException($"Line {lineNumber}: invalid header name '{kv.Key}'.");
                    if (HeaderValues.HasLineBreak(val))
                        throw new BatchFormatException($"Line {lineNumber}: header '{name}' contains a line break or NUL character.");
                    if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                        contentType ??= val;
                    else
                        itemHeaders.Add(new KeyValuePair<string, string>(name, val));
                }
            }
        }
        else
        {
            if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                methodRaw = "GET";
                url = trimmed;
            }
            else
            {
                int sp = trimmed.IndexOfAny(new[] { ' ', '\t' });
                if (sp <= 0)
                    throw new BatchFormatException($"Line {lineNumber}: expected 'http(s)://...' or 'METHOD http(s)://...', got '{Truncate(MarkdownSecrets.RedactUrl(trimmed), 80)}'.");
                methodRaw = trimmed[..sp].Trim().ToUpperInvariant();
                url = trimmed[(sp + 1)..].Trim();
            }
        }

        if (!IsValidToken(methodRaw))
            throw new BatchFormatException($"Line {lineNumber}: invalid HTTP method '{methodRaw}'.");

        if (url.IndexOfAny(new[] { ' ', '\t', '\r', '\n', '\0' }) >= 0 ||
            !Uri.TryCreate(url, UriKind.Absolute, out var parsedUri) ||
            parsedUri.Scheme is not ("http" or "https"))
            throw new BatchFormatException($"Line {lineNumber}: only absolute http:// and https:// URLs are supported, got '{Truncate(MarkdownSecrets.RedactUrl(url), 80)}'.");

        // Merge standing default headers (item-level headers & contentType take precedence).
        if (defaultHeaders is { Count: > 0 })
        {
            var merged = new List<KeyValuePair<string, string>>(defaultHeaders.Count + itemHeaders.Count);
            var overridden = new HashSet<string>(itemHeaders.Select(h => h.Key), StringComparer.OrdinalIgnoreCase);
            if (contentType is not null) overridden.Add("Content-Type");
            foreach (var dh in defaultHeaders)
            {
                if (overridden.Contains(dh.Key)) continue;
                if (dh.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    contentType = dh.Value;
                    continue;
                }
                merged.Add(dh);
            }
            merged.AddRange(itemHeaders);
            itemHeaders = merged;
        }

        return new BatchItem(
            Index: index,
            LineNumber: lineNumber,
            Id: id,
            Method: ParseMethod(methodRaw),
            Url: url,
            Headers: itemHeaders,
            Body: body,
            ContentType: contentType ?? (string.IsNullOrEmpty(body) ? null : "application/json"));
    }

    /// <summary>What a request aborted by the caller's cancellation reports: it went out, so a script
    /// that sends the unanswered lines again has to know that this one may have been handled.</summary>
    internal const string CancelledMessage = "cancelled before the response arrived; the server may have handled the request";

    /// <summary>Sends every request of <paramref name="input"/> and reports each one that was sent
    /// through <paramref name="onResult"/>, whatever ends the batch: a failure under
    /// <see cref="BatchOptions.FailFast"/> or an unreadable line stops the scheduling, and the requests
    /// already sent finish. Only the caller's cancellation, or output that can no longer be written,
    /// aborts those. How it ended is in the summary; nothing is thrown for it.</summary>
    /// <param name="onExchange">Called with every response that arrived, before its result, from the
    /// worker that received it. When set, bodies are read whole whatever
    /// <see cref="BatchOptions.MaxBodyBytes"/> says, which then only limits the preview.</param>
    /// <param name="warn">Called for something in the input that has no effect.</param>
    public static async Task<BatchSummary> RunAsync(
        TextReader input,
        ApiClient client,
        X509Certificate2? clientCertificate,
        TransportOptions transport,
        BatchOptions options,
        Action<BatchResult> onResult,
        Func<string, Func<X509Certificate2?, bool>?>? trustForHost = null,
        Action<BatchItem, ApiRequest, ApiResponse>? onExchange = null,
        Action<string>? warn = null,
        CancellationToken ct = default)
    {
        int concurrency = Math.Clamp(options.Concurrency, 1, MaxConcurrency);
        int maxBody = Math.Clamp(options.MaxBodyBytes, 0, MaxAllowedBodyBytes);
        TimeSpan timeout = options.RequestTimeout ?? TimeSpan.FromSeconds(100);
        int reorderLimit = Math.Max(concurrency * 4, 1024);

        var effectiveTransport = maxBody > 0 && onExchange is null
            ? transport with { MaxResponseBytes = maxBody }
            : transport;

        var channel = Channel.CreateBounded<BatchItem>(new BoundedChannelOptions(Math.Clamp(concurrency * 2, 16, 512))
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait
        });

        // Two ways to end early. "stop" ends the reading and the scheduling; "abort" also gives up on
        // requests in flight, which only the caller (Ctrl+C) or broken output asks for.
        var stopCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var stopToken = stopCts.Token;
        using var abortCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        // Bounded reorder window when --ordered is active so workers stall instead of growing RAM unboundedly.
        var reorderSlots = options.Ordered ? new SemaphoreSlim(reorderLimit, reorderLimit) : null;
        var reorderBuffer = options.Ordered ? new Dictionary<int, BatchResult>() : null;
        int nextEmitIndex = 0;

        var emitLock = new object();
        var histLock = new object();
        var histogram = new HdrHistogram();
        int succeeded = 0;
        int failed = 0;
        Exception? producerError = null;
        Exception? workerError = null;

        var totalSw = Stopwatch.StartNew();

        void EmitResult(BatchResult result)
        {
            if (result.Ok) Interlocked.Increment(ref succeeded);
            else Interlocked.Increment(ref failed);

            lock (histLock) histogram.RecordMs(result.ElapsedMs);

            if (options.Ordered)
            {
                lock (emitLock)
                {
                    reorderBuffer![result.Index] = result;
                    while (reorderBuffer.Remove(nextEmitIndex, out var ready))
                    {
                        nextEmitIndex++;
                        reorderSlots!.Release();
                        onResult(ready);
                    }
                }
            }
            else
            {
                lock (emitLock) onResult(result);
            }

            if (options.FailFast && !result.Ok) stopCts.Cancel();
        }

        var producer = Task.Run(async () =>
        {
            int lineNo = 0;
            int idx = 0;
            HashSet<string>? unknown = null;
            Action<string>? unknownProperty = warn is null ? null : name =>
            {
                // Once per name: every line of a generated file has the same ones.
                if ((unknown ??= new(StringComparer.OrdinalIgnoreCase)).Add(name))
                    warn($"line {lineNo}: \"{SanitizeSingleLine(name)}\" is not something a batch request has, so it is ignored (known: {RequestProperties})");
            };
            try
            {
                while (!stopToken.IsCancellationRequested)
                {
                    string? line = await input.ReadLineAsync(stopToken).AsTask().WaitAsync(stopToken).ConfigureAwait(false);
                    if (line is null) break;
                    lineNo++;
                    if (line.Contains(InputText.BadByte))
                        throw new BatchFormatException($"Line {lineNo} is not UTF-8 text. Save the list as UTF-8.");
                    string trimmed = line.Trim();
                    if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;

                    var item = ParseLine(trimmed, idx, lineNo, options.DefaultHeaders, unknownProperty);
                    if (options.SafeMode && SafeModePolicy.DescribeHttpBlock(item.Method.Method, item.Headers) is { } safeBlock)
                        throw new BatchSafeModeException($"Line {lineNo}: {safeBlock}");
                    if (reorderSlots is not null)
                        await reorderSlots.WaitAsync(stopToken).ConfigureAwait(false);
                    await channel.Writer.WriteAsync(item, stopToken).ConfigureAwait(false);
                    idx++;
                }
            }
            catch (OperationCanceledException) { /* fail-fast, worker fault, or user cancel */ }
            catch (ChannelClosedException) when (stopToken.IsCancellationRequested) { /* worker fault cancelled run */ }
            catch (Exception ex)
            {
                producerError = ex is IOException ? new BatchInputException($"Failed reading batch input: {ex.Message}", ex) : ex;
                stopCts.Cancel();
            }
            finally
            {
                channel.Writer.TryComplete();
            }
        }, CancellationToken.None);

        var workers = new Task[concurrency];
        for (int w = 0; w < concurrency; w++)
        {
            workers[w] = Task.Run(async () =>
            {
                var reader = channel.Reader;
                try
                {
                    while (await reader.WaitToReadAsync(stopToken).ConfigureAwait(false))
                    {
                        while (reader.TryRead(out var item))
                        {
                            // The token that cuts off what is under way can fire before the one that stops
                            // the workers: a request not sent yet has no result.
                            if (stopToken.IsCancellationRequested || abortCts.IsCancellationRequested) return;
                            var (result, request, response) = await ExecuteOneAsync(
                                item, client, clientCertificate, effectiveTransport, timeout,
                                maxBody, keepBody: onExchange is not null, options.IncludeSecrets, trustForHost, abortCts.Token).ConfigureAwait(false);
                            if (response is not null) onExchange?.Invoke(item, request, response);
                            EmitResult(result);
                        }
                    }
                }
                catch (OperationCanceledException) when (stopToken.IsCancellationRequested) { /* fail-fast or cancel */ }
                catch (Exception ex)
                {
                    Interlocked.CompareExchange(ref workerError, ex, null);
                    stopCts.Cancel();
                    abortCts.Cancel();
                }
            }, CancellationToken.None);
        }

        await Task.WhenAll(workers).ConfigureAwait(false);
        // A read of piped input cannot be interrupted, and its writer may never write again, so once
        // the batch has stopped the reader is left behind instead of waited for.
        if (!stopToken.IsCancellationRequested) await producer.ConfigureAwait(false);
        _ = producer.ContinueWith(_ => { stopCts.Dispose(); reorderSlots?.Dispose(); }, TaskScheduler.Default);
        totalSw.Stop();

        // If --fail-fast or cancellation stopped mid-stream with --ordered (and no output fault occurred),
        // flush any buffered completed results in order.
        if (workerError is null && options.Ordered && reorderBuffer is { Count: > 0 })
        {
            try
            {
                foreach (var key in reorderBuffer.Keys.OrderBy(k => k))
                    onResult(reorderBuffer[key]);
            }
            catch (Exception ex) { workerError = ex; }
        }

        int completed = succeeded + failed;
        double rps = totalSw.Elapsed.TotalSeconds > 0 ? completed / totalSw.Elapsed.TotalSeconds : 0;
        return new BatchSummary(
            Total: completed,
            Succeeded: succeeded,
            Failed: failed,
            Elapsed: totalSw.Elapsed,
            RequestsPerSecond: rps,
            MinMs: histogram.TotalCount > 0 ? histogram.MinMs : 0,
            P50Ms: histogram.TotalCount > 0 ? histogram.PercentileMs(50) : 0,
            P90Ms: histogram.TotalCount > 0 ? histogram.PercentileMs(90) : 0,
            P99Ms: histogram.TotalCount > 0 ? histogram.PercentileMs(99) : 0,
            MaxMs: histogram.TotalCount > 0 ? histogram.MaxMs : 0)
        {
            StoppedBy = workerError ?? producerError,
            Cancelled = ct.IsCancellationRequested
        };
    }

    /// <summary>Sends one request. The response is null when none arrived.</summary>
    private static async Task<(BatchResult Result, ApiRequest Request, ApiResponse? Response)> ExecuteOneAsync(
        BatchItem item,
        ApiClient client,
        X509Certificate2? cert,
        TransportOptions transport,
        TimeSpan timeout,
        int maxBody,
        bool keepBody,
        bool includeSecrets,
        Func<string, Func<X509Certificate2?, bool>?>? trustForHost,
        CancellationToken ct)
    {
        var req = new ApiRequest
        {
            Method = item.Method,
            Url = item.Url,
            Headers = item.Headers,
            Body = item.Body,
            ContentType = item.ContentType,
            Timeout = timeout,
            DiscardBody = maxBody == 0 && !keepBody
        };

        string displayUrl = includeSecrets ? item.Url : MarkdownSecrets.RedactUrl(item.Url);
        long started = Stopwatch.GetTimestamp();
        try
        {
            Func<X509Certificate2?, bool>? trust = null;
            if (trustForHost is not null && Uri.TryCreate(item.Url, UriKind.Absolute, out var u))
                trust = trustForHost(u.Host);

            var resp = await client.SendAsync(req, cert, transport, trust, cookies: null, wireLog: null, ct).ConfigureAwait(false);
            double ms = resp.Elapsed > TimeSpan.Zero
                ? resp.Elapsed.TotalMilliseconds
                : Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            bool ok = resp.Error is null && resp.StatusCode is >= 200 and < 400;

            string? preview = null;
            if (maxBody > 0 && resp.Body.Length > 0)
            {
                int take = Math.Min(resp.Body.Length, maxBody);
                preview = Encoding.UTF8.GetString(resp.Body, 0, take);
            }

            // The client reports a cancelled request as an error of no kind.
            string? errText = resp.Error is { Kind: ApiErrorKind.None } && ct.IsCancellationRequested
                ? CancelledMessage : resp.Error?.Message;
            if (errText is not null && !includeSecrets)
                errText = MarkdownSecrets.RedactUrl(errText);

            // A body kept whole is reported as --max-body reports it, so recording a batch does not
            // change its output.
            bool cut = maxBody > 0 && resp.BodyLength > maxBody;
            return (new BatchResult
            {
                Index = item.Index,
                Id = item.Id,
                Method = item.Method.Method,
                Url = displayUrl,
                StatusCode = resp.StatusCode,
                ReasonPhrase = resp.ReasonPhrase,
                ElapsedMs = Math.Round(ms, 3),
                BodyBytes = cut ? maxBody : resp.BodyLength,
                BodyTruncated = cut || resp.BodyTruncated,
                BodyPreview = preview,
                Ok = ok,
                Error = errText
            }, req, resp.Error is null ? resp : null);
        }
        catch (Exception ex)
        {
            string errText = ex is OperationCanceledException && ct.IsCancellationRequested ? CancelledMessage
                : includeSecrets ? ex.Message : MarkdownSecrets.RedactUrl(ex.Message);
            return (new BatchResult
            {
                Index = item.Index,
                Id = item.Id,
                Method = item.Method.Method,
                Url = displayUrl,
                ElapsedMs = Math.Round(Stopwatch.GetElapsedTime(started).TotalMilliseconds, 3),
                Ok = false,
                Error = errText
            }, req, null);
        }
    }

    public static bool IsValidToken(string s)
    {
        if (string.IsNullOrEmpty(s)) return false;
        foreach (char c in s)
        {
            if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9') continue;
            if ("!#$%&'*+-.^_`|~".IndexOf(c) >= 0) continue;
            return false;
        }
        return true;
    }

    private static string SanitizeSingleLine(string s) =>
        s.Replace('\r', ' ').Replace('\n', ' ').Replace('\0', ' ');

    private static HttpMethod ParseMethod(string m) => m switch
    {
        "GET" => HttpMethod.Get,
        "POST" => HttpMethod.Post,
        "PUT" => HttpMethod.Put,
        "PATCH" => HttpMethod.Patch,
        "DELETE" => HttpMethod.Delete,
        "HEAD" => HttpMethod.Head,
        "OPTIONS" => HttpMethod.Options,
        _ => new HttpMethod(m)
    };

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "...";
}
