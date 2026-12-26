using System.Collections.Concurrent;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary>`certapi crawl <url>`: walk a site's links with the client certificate, reporting each
/// page's status — and, with --mirror, keeping a copy.</summary>
public static class CrawlCommand
{
    public static string Help => HelpText.For("crawl");

    private sealed record Found(Uri Url, Uri? From, int Depth);

    internal sealed record Visit(string Url, string? From, int? Status, long Bytes, double Ms, string? ContentType, string? Location, string? Error);

    /// <summary>One line of <c>--json</c>.</summary>
    internal static string JsonLine(Visit visit) => ReportWriter.Write(visit, static (w, v) =>
    {
        w.Text("Url", Shown(v.Url));
        w.Text("From", v.From is null ? null : Shown(v.From));
        w.Number("Status", v.Status);
        w.Number("Bytes", v.Bytes);
        w.Real("Ms", v.Ms);
        w.Text("ContentType", v.ContentType);
        w.Text("Location", v.Location is null ? null : Shown(v.Location));
        w.Text("Error", v.Error);
    });

    /// <summary>An address without the credentials in it, in its query as well as before its host.</summary>
    private static string Shown(string url) => MarkdownSecrets.RedactUrl(MarkdownSecrets.ReplaceUserInfo(url, null));

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? depthRaw = args.Value("--depth");
        string? maxRaw = args.Value("--max-pages");
        string scope = (args.Value("--scope") ?? "path").ToLowerInvariant();
        var includes = args.Values("--include").Select(r => Pattern(r, "--include")).ToList();
        var excludes = args.Values("--exclude").Select(r => Pattern(r, "--exclude")).ToList();
        string? parallelRaw = args.Value("--parallel");
        string? delayRaw = args.Value("--delay");
        bool noRobots = args.Flag("--no-robots");
        string? mirror = args.Value("--mirror");
        bool json = args.Flag("--json");
        var headerSpecs = args.Values("-H", "--header");
        string? bearer = args.Value("--bearer");
        string? basic = args.Value("--basic");
        var cookieSpecs = args.Values("--cookie");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        var overrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);
        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        if (!Uri.TryCreate(positionals[0], UriKind.Absolute, out var start) || start.Scheme is not ("http" or "https"))
            throw new CliUsageException($"crawl needs an http(s) URL, got '{positionals[0]}'.");

        if (mirror is not null && File.Exists(mirror)) throw new CliDataException($"--mirror {mirror} is a file; name a folder.");
        int depth = Int(depthRaw, 3, "--depth", 0), maxPages = Int(maxRaw, 500, "--max-pages", 1);
        int parallel = Int(parallelRaw, 4, "--parallel", 1), delay = Int(delayRaw, 0, "--delay", 0);
        if (parallel > 32) throw new CliUsageException("--parallel is at most 32: a crawl should not become a load test.");
        if (scope is not ("path" or "origin" or "host")) throw new CliUsageException($"--scope is path, origin or host, got '{scope}'.");

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var raw in headerSpecs)
        {
            int colon = raw.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
            headers.Add(new(raw[..colon].Trim(), raw[(colon + 1)..].Trim()));
        }
        if (bearer is not null) AddressCredentials.Add(headers, "Bearer " + bearer);
        else if (basic is not null) AddressCredentials.Add(headers, "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(basic)));
        var cookies = cookieSpecs.Select(c => c.Contains('=') ? c : NetscapeCookies.HeaderFor(c, start.AbsoluteUri, stderr)).Where(c => c.Length > 0).ToList();
        if (cookies.Count > 0) headers.Add(new("Cookie", string.Join("; ", cookies)));
        headers.Add(new("User-Agent", "certapi-crawl"));
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", headers) is { } blocked) throw new CliUsageException(blocked);

        // Every hop is reported and queued, never followed silently: a redirect off the site would
        // otherwise carry the client certificate somewhere the scope says not to go.
        var transport = overrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure }) with { FollowRedirects = false };
        if (ApiClient.ValidateTransport(transport, start.AbsoluteUri) is { } problem) throw new CliUsageException(problem);
        AppState state;
        try { state = CliWorkspace.LoadLight(services.Profile?.Workspace, services.LiveStatePath); } catch (CliDataException) { state = new AppState(); }
        var predicates = new TrustPredicates(state);   // one per site, so its requests share connections
        string scopePath = start.AbsolutePath.EndsWith('/') ? start.AbsolutePath : start.AbsolutePath[..(start.AbsolutePath.LastIndexOf('/') + 1)];

        bool InScope(Uri u)
        {
            bool ok = scope switch
            {
                "host" => u.Host.Equals(start.Host, StringComparison.OrdinalIgnoreCase),
                "origin" => u.Scheme == start.Scheme && u.Host.Equals(start.Host, StringComparison.OrdinalIgnoreCase) && u.Port == start.Port,
                _ => u.Scheme == start.Scheme && u.Host.Equals(start.Host, StringComparison.OrdinalIgnoreCase) && u.Port == start.Port &&
                     u.AbsolutePath.StartsWith(scopePath, StringComparison.Ordinal)
            };
            // A pattern may be copied from the output, or typed as people read an address.
            string sent = u.AbsoluteUri, read = u.ToString();
            bool Matches(List<Regex> patterns) => patterns.Any(r => r.IsMatch(sent) || r.IsMatch(read));
            return ok && (includes.Count == 0 || Matches(includes)) && !Matches(excludes);
        }

        var robots = new ConcurrentDictionary<string, RobotsRules>(StringComparer.OrdinalIgnoreCase);
        async Task<RobotsRules> RobotsFor(Uri u)
        {
            string origin = u.GetLeftPart(UriPartial.Authority);
            if (robots.TryGetValue(origin, out var known)) return known;
            var response = await Send(new Uri(origin + "/robots.txt"));
            var rules = response.Error is null && response.StatusCode == 200 ? RobotsRules.Parse(Encoding.UTF8.GetString(response.Body)) : RobotsRules.Parse("");
            return robots.GetOrAdd(origin, rules);
        }

        Task<ApiResponse> Send(Uri u) => services.Client.SendAsync(new ApiRequest
        {
            // Not ToString, which decodes: a space at the end of a path would be lost.
            Method = HttpMethod.Get, Url = u.AbsoluteUri, Headers = headers, Timeout = TimeSpan.FromSeconds(30)
        }, cert, transport, predicates.For(u.Host), cancellationToken: services.Cancel);

        var seen = new ConcurrentDictionary<string, bool>(StringComparer.Ordinal);
        var mirrored = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);   // as Windows compares file names
        var visits = new ConcurrentBag<Visit>();
        var level = new List<Found> { new(start, null, 0) };
        seen[start.AbsoluteUri] = true;
        int fetched = 0, unsaved = 0, failed = 0;
        // Pages are read side by side.
        var output = TextWriter.Synchronized(stdout);
        stderr = TextWriter.Synchronized(stderr);
        if (!json) stderr.WriteLine($"crawling {MarkdownSecrets.RedactUrl(start.AbsoluteUri)} (depth {depth}, scope {scope}{(noRobots ? ", robots.txt ignored" : "")}) …");

        while (level.Count > 0 && fetched < maxPages && !services.Cancel.IsCancellationRequested)
        {
            var next = new ConcurrentBag<Found>();
            using var gate = new SemaphoreSlim(parallel);
            var tasks = level.Select(async item =>
            {
                await gate.WaitAsync(services.Cancel);
                try
                {
                    if (Interlocked.Increment(ref fetched) > maxPages) return;
                    if (!noRobots && !(await RobotsFor(item.Url)).Allows(item.Url))
                    {
                        Report(new Visit(item.Url.AbsoluteUri, item.From?.AbsoluteUri, null, 0, 0, null, null, "skipped: robots.txt"));
                        return;
                    }
                    var clock = System.Diagnostics.Stopwatch.StartNew();
                    var response = await Send(item.Url);
                    if (services.Cancel.IsCancellationRequested && response.Error is { Kind: ApiErrorKind.None }) return;
                    string? location = response.Headers.FirstOrDefault(h => h.Key.Equals("Location", StringComparison.OrdinalIgnoreCase)).Value;
                    var visit = new Visit(item.Url.AbsoluteUri, item.From?.AbsoluteUri, response.StatusCode, response.Body.LongLength,
                        Math.Round(clock.Elapsed.TotalMilliseconds), response.ContentType, location, response.Error?.Message);
                    Report(visit);
                    if (mirror is not null && response.Error is null && response.StatusCode is >= 200 and < 300 &&
                        !Save(mirror, item.Url, response, mirrored, stderr))
                        Interlocked.Increment(ref unsaved);

                    var links = new List<Uri>();
                    if (location is not null && Uri.TryCreate(item.Url, location, out var target)) links.Add(target);
                    bool html = response.ContentType?.Contains("html", StringComparison.OrdinalIgnoreCase) == true;
                    bool css = response.ContentType?.Contains("css", StringComparison.OrdinalIgnoreCase) == true;
                    if (response.Error is null && response.StatusCode is >= 200 and < 300 && (html || css) && item.Depth < depth)
                        links.AddRange(LinkExtractor.Extract(LinkExtractor.Decode(response.Body, response.ContentType), item.Url, css));
                    foreach (var link in links)
                    {
                        if (seen.ContainsKey(link.AbsoluteUri)) continue;
                        bool wanted;
                        try { wanted = InScope(link); }
                        catch (RegexMatchTimeoutException)
                        {
                            // Whether it was to be left out is not known, so it is not fetched; and not
                            // passed over either, or the crawl would be called complete.
                            if (seen.TryAdd(link.AbsoluteUri, true))
                                Report(new Visit(link.AbsoluteUri, item.Url.AbsoluteUri, null, 0, 0, null, null,
                                    "not fetched: an --include or --exclude pattern took longer than a second on this address"));
                            continue;
                        }
                        if (wanted && seen.TryAdd(link.AbsoluteUri, true))
                            next.Add(new Found(link, item.Url, item.Depth + 1));
                    }
                    if (delay > 0) await Task.Delay(delay, services.Cancel);
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref failed);
                    stderr.WriteLine($"error: could not read {MarkdownSecrets.RedactUrl(item.Url.AbsoluteUri)}: {ex.Message}");
                }
                finally { gate.Release(); }
            }).ToList();
            // Ctrl+C ends the ones still waiting for their turn; anything else that went wrong is said above.
            try { Task.WaitAll(tasks.ToArray()); }
            catch (AggregateException ex) when (ex.InnerExceptions.All(e => e is OperationCanceledException)) { }
            level = next.OrderBy(f => f.Url.AbsoluteUri, StringComparer.Ordinal).ToList();
        }

        void Report(Visit v)
        {
            visits.Add(v);
            if (json) output.WriteLine(JsonLine(v));
            else output.WriteLine($"{(v.Status?.ToString() ?? (v.Error?.StartsWith("skipped") == true ? "skip" : "ERR")),-4} {v.Ms,6:0} ms {OutputText.Size(v.Bytes),9}  {MarkdownSecrets.RedactUrl(v.Url)}" +
                                  (v.Location is not null ? $"  -> {ApiResponse.PrintableText(MarkdownSecrets.RedactUrl(v.Location))}" : ""));
        }

        int left = seen.Count - visits.Count;   // found and not visited
        bool cancelled = left > 0 && services.Cancel.IsCancellationRequested;
        string cutShort = cancelled ? $", cancelled with {left} found URL(s) not visited"
            : left > 0 && fetched >= maxPages ? $", stopped at --max-pages {maxPages}" : "";
        var broken = visits.Where(v => v.Error is { } e && !e.StartsWith("skipped") || v.Status >= 400).OrderBy(v => v.Url).ToList();
        if (!json)
        {
            stderr.WriteLine();
            stderr.WriteLine($"{visits.Count} URL(s): {visits.Count(v => v.Status is >= 200 and < 300)} ok, " +
                             $"{visits.Count(v => v.Status is >= 300 and < 400)} redirected, {broken.Count} broken" +
                             (failed > 0 ? $", {failed} not read" : "") +
                             (unsaved > 0 ? $", {unsaved} not saved" : "") +
                             cutShort);
            foreach (var b in broken)
                stderr.WriteLine($"  {(b.Status?.ToString() ?? "ERR")}  {MarkdownSecrets.RedactUrl(b.Url)}" + (b.From is not null ? $"  (linked from {MarkdownSecrets.RedactUrl(b.From)})" : "") +
                                 (b.Error is not null ? $"  {b.Error}" : ""));
        }
        else if (cancelled) stderr.WriteLine($"{visits.Count} URL(s){cutShort}");
        return broken.Count == 0 && failed == 0 && unsaved == 0 && !cancelled ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static bool Save(string root, Uri url, ApiResponse response, ConcurrentDictionary<string, bool> taken, TextWriter stderr)
    {
        try
        {
            string path = MirrorPath.For(root, url, response.ContentType);
            if (!taken.TryAdd(path, true) && !taken.TryAdd(path = MirrorPath.Beside(path, url), true))
                throw new IOException($"another page was saved as '{path}'.");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, response.Body);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            stderr.WriteLine($"error: could not save {MarkdownSecrets.RedactUrl(url.AbsoluteUri)}: {ex.Message}");
            return false;
        }
    }

    private static Regex Pattern(string raw, string option)
    {
        try { return new Regex(raw, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)); }
        catch (ArgumentException ex) { throw new CliUsageException($"{option} '{raw}' is not a valid pattern: {ex.Message}"); }
    }

    private static int Int(string? raw, int fallback, string option, int min)
    {
        if (raw is null) return fallback;
        if (!int.TryParse(raw, out int n) || n < min) throw new CliUsageException($"{option} expects a whole number of at least {min}, got '{raw}'.");
        return n;
    }
}
