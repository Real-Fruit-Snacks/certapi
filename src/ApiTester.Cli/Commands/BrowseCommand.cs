using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class BrowseCommand
{
    public static string Help => HelpText.For("browse");

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? screenshot = args.Value("--screenshot");
        bool fullPage = args.Flag("--full-page");
        string? pdf = args.Value("--pdf");
        bool landscape = args.Flag("--landscape");
        string? html = args.Value("--html");
        string? script = args.Value("--script");
        int waitMs = NonNegative(args.Value("--wait"), "--wait") ?? 500;
        string? waitFor = args.Value("--wait-for");
        int timeout = NonNegative(args.Value("--timeout"), "--timeout") is { } t and > 0 ? t : 30;
        int width = NonNegative(args.Value("--width"), "--width") ?? 1280;
        int height = NonNegative(args.Value("--height"), "--height") ?? 800;
        string? userAgent = args.Value("--user-agent");
        var headers = args.Values("-H", "--header");
        string? bearer = args.Value("--bearer");
        bool show = args.Flag("--show");
        string? keptData = args.Value("--user-data");
        bool listRequests = args.Flag("-v", "--requests");
        bool quiet = args.Flag("-q", "--quiet");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        var transport = TransportFlags.ParseStreamSubset(args, insecure, environment: null, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        if (!Uri.TryCreate(positionals[0], UriKind.Absolute, out var start) || start.Scheme is not ("http" or "https"))
            throw new CliUsageException($"browse needs an http:// or https:// URL, got '{positionals[0]}'.");
        if (width is < 100 or > 8000 || height is < 100 or > 8000)
            throw new CliUsageException("--width and --height must be between 100 and 8000 pixels.");
        if (fullPage && screenshot is null) throw new CliUsageException("--full-page needs --screenshot <file>.");
        if (landscape && pdf is null) throw new CliUsageException("--landscape needs --pdf <file>.");
        if (services.SafeMode && script is not null)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("browse --script"));
        if (script is not null && script.StartsWith('@')) script = InputFile.ReadText(script[1..]);
        if (!OperatingSystem.IsWindows())
        {
            stderr.WriteLine("error: certapi browse needs Windows (it renders with Microsoft Edge WebView2).");
            return ExitCodes.Failure;
        }
#if CERTAPI_PORTABLE
        stderr.WriteLine("error: certapi browse requires the Windows build (it renders with Microsoft Edge WebView2).");
        return ExitCodes.Failure;
    }
#else

        var ownHeaders = new List<KeyValuePair<string, string>>();
        foreach (var raw in headers)
        {
            int colon = raw.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
            ownHeaders.Add(new(raw[..colon].Trim(), raw[(colon + 1)..].Trim()));
        }
        if (bearer is not null) AddressCredentials.Add(ownHeaders, "Bearer " + bearer);
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", ownHeaders) is { } blocked) throw new CliUsageException(blocked);

        var state = CliWorkspace.Load(services.Profile?.Workspace, services.LiveStatePath, stderr);
        var predicates = new TrustPredicates(state);

        var handler = StreamTransport.CreateHandler(cert, transport, predicates.For(start.Host), start);
        handler.AutomaticDecompression = DecompressionMethods.All;
        // The browser keeps its own cookie jar and sends it on every request; a second jar here
        // would send each cookie twice.
        handler.UseCookies = false;
        handler.AllowAutoRedirect = false;
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(Math.Max(timeout, 30)) };

        string userData = keptData ?? Path.Combine(Path.GetTempPath(), "certapi-browse-" + Guid.NewGuid().ToString("N")[..8]);
        int requests = 0, failures = 0;

        // The browser answers a folder it cannot write to with a dialog of its own, off-screen, and
        // waits for someone to click it.
        if (WhyUnusable(userData) is { } why)
            throw new CliFailureException($"the browser cannot keep its data in {userData}: {why} " +
                (keptData is null ? "Set TEMP to a folder you can write to, or give one with --user-data <dir>." : "Give another folder with --user-data <dir>."));

        // Runs out while the browser starts and the page loads, and then once more for each thing
        // that is done with the page; --wait is not counted.
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
        var limit = TimeSpan.FromSeconds(timeout);
        cts.CancelAfter(limit);
        string pending = "the browser did not start";

        try
        {
            return Win32Host.Run(width, height, show, "certapi browse — " + start.Host, host => RunAsync(host));
        }
        catch (EdgeRuntimeMissingException)
        {
            stderr.WriteLine("error: the Microsoft Edge WebView2 Runtime is not installed. Get it from https://go.microsoft.com/fwlink/p/?LinkId=2124703");
            return ExitCodes.Failure;
        }
        catch (OperationCanceledException) when (services.Cancel.IsCancellationRequested)
        {
            throw new CliFailureException("stopped before the page was done.");
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            throw new CliFailureException($"{pending} within {timeout} s.");
        }
        finally
        {
            if (keptData is null) TryDelete(userData);
        }

        // One more thing done with the loaded page, given up like the load is: a page whose script
        // never ends answers nothing any more.
        async Task<T> Limited<T>(Func<Task<T>> step, string what)
        {
            pending = what;
            cts.CancelAfter(limit);
            var result = await step().WaitAsync(cts.Token);
            cts.CancelAfter(Timeout.InfiniteTimeSpan);
            return result;
        }

        async Task<int> RunAsync(Win32Host host)
        {
            var watch = Stopwatch.StartNew();
            var view = await StartedAsync(EdgeView.OpenAsync(host.Window, width, height, Path.GetFullPath(userData), "--disable-gpu"),
                opened => opened.Close(), cts.Token);
            try
            {
                if (userAgent is not null) view.SetUserAgent(userAgent);
                view.AnswerRequests(FulfilAsync);

                if (!quiet) stderr.WriteLine($"loading {MarkdownSecrets.RedactUrl(start.ToString())} …");
                pending = "the page did not finish loading";
                EdgeNavigation done = await view.NavigateAsync(start.ToString(), cts.Token);

                int status = done.Status;
                bool ok = done.Ok && (status == 0 || status < 400);
                if (!done.Ok)
                    stderr.WriteLine($"error: navigation failed: {done.Error}");

                if (waitFor is not null)
                {
                    pending = $"nothing matched {waitFor}";
                    string probe = $"!!document.querySelector({CliJson.Quote(waitFor)})";
                    while (await view.RunScriptAsync(probe).WaitAsync(cts.Token) != "true")
                        await Task.Delay(100, cts.Token);
                }
                cts.CancelAfter(Timeout.InfiniteTimeSpan);
                if (waitMs > 0) await Task.Delay(waitMs, services.Cancel);

                string title = view.Title;
                string final = view.Address;

                if (screenshot is not null)
                {
                    await Limited(async () => { await SaveScreenshotAsync(view, screenshot, fullPage); return true; }, "the screenshot was not taken");
                    if (!quiet) stderr.WriteLine($"saved {screenshot}");
                }
                if (pdf is not null)
                {
                    if (!await Limited(() => view.PrintToPdfAsync(Path.GetFullPath(pdf), landscape), "the page was not printed"))
                    {
                        stderr.WriteLine($"error: could not print the page to {pdf}");
                        ok = false;
                    }
                    else if (!quiet) stderr.WriteLine($"saved {pdf}");
                }
                if (html is not null)
                {
                    string encoded = await Limited(() => view.RunScriptAsync("document.documentElement.outerHTML"), "the page did not give its HTML");
                    string dom = "<!DOCTYPE html>\n" + (CliJson.Unquote(encoded) ?? "");
                    if (html == "-") stdout.Write(dom);
                    else
                    {
                        await File.WriteAllTextAsync(html, dom);
                        if (!quiet) stderr.WriteLine($"saved {html}");
                    }
                }
                if (script is not null)
                {
                    string result = await Limited(() => view.RunScriptAsync(script), "the script did not finish");
                    stdout.WriteLine(result);
                }
                if (screenshot is null && pdf is null && html is null && script is null)
                {
                    stdout.WriteLine($"status   {(status == 0 ? "(not reported)" : status.ToString(System.Globalization.CultureInfo.InvariantCulture))}");
                    stdout.WriteLine($"url      {MarkdownSecrets.RedactUrl(final)}");
                    stdout.WriteLine($"title    {title}");
                    stdout.WriteLine($"requests {requests}{(failures > 0 ? $" ({failures} failed)" : "")}");
                    stdout.WriteLine($"time     {watch.Elapsed.TotalSeconds:F1} s");
                }
                else if (!quiet)
                    stderr.WriteLine($"{(status == 0 ? "" : status + " · ")}{requests} request{(requests == 1 ? "" : "s")}{(failures > 0 ? $" ({failures} failed)" : "")} · {watch.Elapsed.TotalSeconds:F1} s");
                return ok ? ExitCodes.Ok : ExitCodes.Failure;
            }
            finally
            {
                view.Close();
            }
        }

        async Task FulfilAsync(EdgeView.Request request)
        {
            string method = request.Method;
            var uri = new Uri(request.Address);
            try
            {
                // Only the web: data:, blob: and the browser's own schemes stay with the browser.
                if (uri.Scheme is not ("http" or "https")) return;
                if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method, request.Headers) is { } safeBlock)
                {
                    byte[] blockedBytes = System.Text.Encoding.UTF8.GetBytes(safeBlock);
                    request.Respond(blockedBytes, 403, "Forbidden",
                        "Content-Type: text/plain; charset=utf-8");
                    return;
                }
                using var message = new HttpRequestMessage(new HttpMethod(method), uri);
                byte[]? body = request.Body;
                var contentHeaders = new List<KeyValuePair<string, string>>();
                foreach (var h in request.Headers)
                {
                    if (h.Key is "Host" or "Connection" or "Content-Length") continue;
                    if (h.Key.StartsWith("Content-", StringComparison.OrdinalIgnoreCase)) { contentHeaders.Add(new(h.Key, h.Value)); continue; }
                    message.Headers.TryAddWithoutValidation(h.Key, h.Value);
                }
                if (SameOrigin(uri, start))
                    foreach (var h in ownHeaders)
                    {
                        message.Headers.Remove(h.Key);
                        message.Headers.TryAddWithoutValidation(h.Key, h.Value);
                    }
                if (body is not null || ContentHeaders.NeedContent(contentHeaders))
                {
                    message.Content = new ByteArrayContent(body ?? []);
                    foreach (var h in contentHeaders) message.Content.Headers.TryAddWithoutValidation(h.Key, h.Value);
                }

                using var response = await http.SendAsync(ApiClient.SentOnce(message), cts.Token);
                var answered = MtlsGateway.HeadersAsSent(response);
                byte[] bytes = await response.Content.ReadAsByteArrayAsync(cts.Token);
                requests++;
                if ((int)response.StatusCode >= 400) failures++;
                if (listRequests) stderr.WriteLine($"{(int)response.StatusCode} {method} {MarkdownSecrets.RedactUrl(uri.ToString())}");

                var lines = new List<string>();
                foreach (var h in answered)
                    if (h.Key is not ("Content-Length" or "Content-Encoding")) lines.Add($"{h.Key}: {h.Value}");
                request.Respond(bytes, (int)response.StatusCode,
                    string.IsNullOrEmpty(response.ReasonPhrase) ? response.StatusCode.ToString() : response.ReasonPhrase,
                    string.Join("\r\n", lines));
            }
            catch (Exception ex)
            {
                requests++;
                failures++;
                if (listRequests || !quiet) stderr.WriteLine($"failed {method} {MarkdownSecrets.RedactUrl(uri.ToString())}: {ex.Message}");
                request.Respond([], 502, "Bad Gateway", "");
            }
            finally { request.Finish(); }
        }
    }

    /// <summary>Why the browser could not keep its data in this folder, or null when it can.</summary>
    internal static string? WhyUnusable(string folder)
    {
        string probe = Path.Combine(folder, "certapi-" + Guid.NewGuid().ToString("N")[..8] + ".tmp");
        try
        {
            Directory.CreateDirectory(folder);
            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return ex.Message; }
    }

    private static async Task SaveScreenshotAsync(EdgeView view, string path, bool fullPage)
    {
        bool jpeg = path.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase);
        if (!fullPage)
        {
            await File.WriteAllBytesAsync(path, await view.CaptureAsync(jpeg));
            return;
        }
        // The whole page: ask the engine for the content size, then capture beyond the viewport.
        using var metrics = JsonDocument.Parse(await view.DevToolsAsync("Page.getLayoutMetrics", "{}"));
        var size = metrics.RootElement.TryGetProperty("cssContentSize", out var css) ? css : metrics.RootElement.GetProperty("contentSize");
        double w = size.GetProperty("width").GetDouble(), h = size.GetProperty("height").GetDouble();
        string request = CliJson.WriteCompact(jw =>
        {
            jw.WriteStartObject();
            jw.WriteString("format", jpeg ? "jpeg" : "png");
            jw.WriteBoolean("captureBeyondViewport", true);
            jw.WriteStartObject("clip");
            jw.WriteNumber("x", 0);
            jw.WriteNumber("y", 0);
            jw.WriteNumber("width", w);
            jw.WriteNumber("height", h);
            jw.WriteNumber("scale", 1);
            jw.WriteEndObject();
            jw.WriteEndObject();
        });
        using var shot = JsonDocument.Parse(await view.DevToolsAsync("Page.captureScreenshot", request));
        await File.WriteAllBytesAsync(path, Convert.FromBase64String(shot.RootElement.GetProperty("data").GetString()!));
    }
#endif

    internal static bool SameOrigin(Uri a, Uri b) =>
        a.Scheme.Equals(b.Scheme, StringComparison.OrdinalIgnoreCase) &&
        a.Host.Equals(b.Host, StringComparison.OrdinalIgnoreCase) && a.Port == b.Port;

    /// <summary>Waits for the browser to start. A start that is given up goes on all the same, so what it
    /// ends with is closed here: nothing else would end that browser, which keeps the folder in use.</summary>
    internal static async Task<T> StartedAsync<T>(Task<T> starting, Action<T> close, CancellationToken cancel) where T : class
    {
        try { return await starting.WaitAsync(cancel); }
        catch (OperationCanceledException)
        {
            // Awaited like the first time, on the thread whose message loop the start needs.
            T? late = null;
            try { late = await starting.WaitAsync(TimeSpan.FromSeconds(5)); }
            catch { /* it did not start, or not in time */ }
            if (late is not null) close(late);
            throw;
        }
    }

    private static void TryDelete(string folder)
    {
        // A browser that was closed while it was starting takes seconds to end, and lets go of its files then.
        for (int attempt = 0; attempt < 50 && Directory.Exists(folder); attempt++)
        {
            try { Directory.Delete(folder, recursive: true); }
            catch (IOException) { Thread.Sleep(200); }
            catch (UnauthorizedAccessException) { Thread.Sleep(200); }
        }
    }

    private static int? NonNegative(string? raw, string flag)
    {
        if (raw is null) return null;
        if (!int.TryParse(raw, out var n) || n < 0)
            throw new CliUsageException($"{flag} expects a non-negative number, got '{raw}'.");
        return n;
    }
}
