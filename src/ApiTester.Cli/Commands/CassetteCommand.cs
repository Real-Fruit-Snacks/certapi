using System.Net.Http;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi cassette</c>: record, inspect, replay, diff, and export self-contained
/// time-travel <c>.certsnap</c> session cassettes with default secret redaction.</summary>
public static class CassetteCommand
{
    public static string Help => HelpText.For("cassette");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? fromHar = args.Value("--from-har");
        var urls = args.Values("--url");
        string method = (args.Value("-X", "--method") ?? "GET").ToUpperInvariant();
        var headerLines = args.Values("-H", "--header");
        string? data = args.Value("-d", "--data");
        string? contentType = args.Value("--content-type");
        bool includeSecrets = args.Flag("--include-secrets");
        bool noCompress = args.Flag("--no-compress");
        string? entryRaw = args.Value("--entry");
        string? baseUrl = args.Value("--base-url");
        bool diff = args.Flag("--diff");
        bool failOnDiff = args.Flag("--fail-on-diff");
        string? htmlReport = args.Value("--html-report");
        string? outFile = args.Value("-o", "--output");
        string? timeoutRaw = args.Value("--timeout");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        bool json = args.Flag("--json");

        var transportOverrides = TransportFlags.Parse(args, out _, environment: services.Environment, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count < 2)
            throw new CliUsageException(Help);

        string sub = positionals[0].ToLowerInvariant();
        if (htmlReport is not null && sub != "diff")
            throw new CliUsageException("--html-report is written by `certapi cassette diff <left.certsnap> <right.certsnap>` only.");
        return sub switch
        {
            "record" => RunRecord(positionals, fromHar, urls, method, headerLines, data, contentType,
                includeSecrets, noCompress, timeoutRaw, workspace, insecure, json, transportOverrides, cert, stdout, stderr, services),
            "inspect" => RunInspect(positionals, entryRaw, includeSecrets, json, stdout),
            "replay" => RunReplay(positionals, entryRaw, baseUrl, diff, failOnDiff, headerLines, timeoutRaw,
                workspace, insecure, json, transportOverrides, cert, stdout, stderr, services),
            "diff" => RunDiff(positionals, htmlReport, json, stdout, stderr),
            "export-har" => RunExportHar(positionals, outFile, includeSecrets, stdout, stderr),
            _ => throw new CliUsageException($"Unknown cassette subcommand '{positionals[0]}'.\n" + Help)
        };
    }

    private static int RunRecord(
        IReadOnlyList<string> positionals,
        string? fromHar,
        IReadOnlyList<string> urls,
        string method,
        IReadOnlyList<string> headerLines,
        string? data,
        string? contentType,
        bool includeSecrets,
        bool noCompress,
        string? timeoutRaw,
        string? workspace,
        bool insecure,
        bool json,
        TransportOverrides transportOverrides,
        System.Security.Cryptography.X509Certificates.X509Certificate2? cert,
        TextWriter stdout,
        TextWriter stderr,
        CliServices services)
    {
        if (positionals.Count != 2)
            throw new CliUsageException("Usage: certapi cassette record <file.certsnap> (--from-har <har> | --url <url>...)");
        string outPath = positionals[1];

        bool hasHar = !string.IsNullOrWhiteSpace(fromHar);
        bool hasUrls = urls.Count > 0;
        if (hasHar == hasUrls)
            throw new CliUsageException("cassette record requires either --from-har <har> or one or more --url <url> arguments (not both).");

        if (includeSecrets)
            stderr.WriteLine("[!] --include-secrets active: credentials will be written unredacted into the cassette archive.");

        CassetteDocument doc;
        string? failed = null;   // a request that failed after others were recorded
        if (hasHar)
        {
            if (!File.Exists(fromHar!))
                throw new CliDataException($"HAR file not found: {fromHar}");
            try
            {
                using var harStream = File.OpenRead(fromHar!);
                var har = HarReader.Parse(harStream);
                doc = CassetteArchive.FromHar(har, includeSecrets, CliApp.ProductVersion);
            }
            catch (Exception ex) when (ex is HarFormatException or FormatException or IOException or UnauthorizedAccessException)
            {
                throw new CliDataException($"Could not read HAR '{fromHar}': {ex.Message}");
            }
        }
        else
        {
            if (services.SafeMode)
            {
                string? block = SafeModePolicy.DescribeHttpBlock(method, ParseHeaders(headerLines));
                if (block is not null)
                    throw new CliUsageException(block);
            }

            foreach (string u in urls)
                if (!Uri.TryCreate(u, UriKind.Absolute, out var address) || address.Scheme is not ("http" or "https"))
                    throw new CliUsageException($"--url expects an absolute http(s) URL, got '{u}'.");

            int timeoutSec = ParseTimeout(timeoutRaw, services);
            var headers = ParseHeaders(headerLines);
            var transport = transportOverrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure });
            var trustState = PeekWorkspacePins(workspace, services, stderr);
            var trustPredicates = trustState.TrustedServerCerts.Count > 0 ? new TrustPredicates(trustState) : null;

            doc = new CassetteDocument
            {
                ToolVersion = CliApp.ProductVersion,
                SecretsIncluded = includeSecrets
            };

            int idx = 0;
            foreach (string u in urls)
            {
                var req = new ApiRequest
                {
                    Method = new HttpMethod(method),
                    Url = u,
                    Headers = headers,
                    Body = data,
                    ContentType = data is not null ? (contentType ?? "application/json") : null,
                    Timeout = TimeSpan.FromSeconds(timeoutSec)
                };

                var resp = services.Client.SendAsync(
                    req, cert, transport,
                    trustServerCertificate: trustPredicates?.For(new Uri(u).Host),
                    cancellationToken: services.Cancel).GetAwaiter().GetResult();

                if (resp.Error is not null)
                {
                    failed = $"Request to {HarWriter.RecordedUrl(u, false)} failed: {resp.Error}";
                    if (doc.Entries.Count == 0) throw new CliFailureException(failed);
                    break;
                }

                doc.Entries.Add(CassetteArchive.FromExchange(idx++, req, resp, includeSecrets));
            }
        }

        try
        {
            CassetteArchive.Save(doc, outPath, compress: !noCompress);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            throw new CliFailureException($"Could not write cassette '{outPath}': {ex.Message}");
        }

        if (json)
            stdout.WriteLine(CassetteArchive.SerializeJson(doc));
        else
            stdout.WriteLine($"[ok] recorded {doc.Entries.Count} entry(ies) to {outPath}");
        if (!includeSecrets && CassetteArchive.UnreadBodiesNote(doc.Entries) is { } unread) stderr.WriteLine(unread);
        if (failed is not null) throw new CliFailureException(failed);
        return ExitCodes.Ok;
    }

    private static int RunInspect(IReadOnlyList<string> positionals, string? entryRaw, bool includeSecrets, bool json, TextWriter stdout)
    {
        if (positionals.Count != 2)
            throw new CliUsageException("Usage: certapi cassette inspect <file.certsnap> [--entry <n>] [--include-secrets] [--json]");

        int? entryIdx = ParseOptionalNonNegative(entryRaw, "--entry");
        var doc = LoadCassetteOrThrow(positionals[1]);

        if (entryIdx is { } i && (i < 0 || i >= doc.Entries.Count))
            throw new CliDataException($"Entry index {i} out of range (cassette has {doc.Entries.Count} entry(ies)).");

        if (!includeSecrets && doc.SecretsIncluded)
            doc = CassetteArchive.RedactDocument(doc);

        if (json)
        {
            if (entryIdx is { } idx)
            {
                var single = new CassetteDocument
                {
                    SchemaVersion = doc.SchemaVersion,
                    Format = doc.Format,
                    ToolVersion = doc.ToolVersion,
                    CreatedUtc = doc.CreatedUtc,
                    SecretsIncluded = doc.SecretsIncluded,
                    Entries = [doc.Entries[idx]]
                };
                stdout.WriteLine(CassetteArchive.SerializeJson(single));
            }
            else
            {
                stdout.WriteLine(CassetteArchive.SerializeJson(doc));
            }
        }
        else
        {
            stdout.WriteLine(CassetteArchive.FormatInspectText(doc, entryIdx, includeSecrets));
        }
        return ExitCodes.Ok;
    }

    private static int RunReplay(
        IReadOnlyList<string> positionals,
        string? entryRaw,
        string? baseUrl,
        bool diff,
        bool failOnDiff,
        IReadOnlyList<string> headerLines,
        string? timeoutRaw,
        string? workspace,
        bool insecure,
        bool json,
        TransportOverrides transportOverrides,
        System.Security.Cryptography.X509Certificates.X509Certificate2? cert,
        TextWriter stdout,
        TextWriter stderr,
        CliServices services)
    {
        if (positionals.Count != 2)
            throw new CliUsageException("Usage: certapi cassette replay <file.certsnap> [--entry <n>] [--base-url <url>] [--diff] [--fail-on-diff] [--json]");

        if (failOnDiff && !diff)
            throw new CliUsageException("--fail-on-diff requires --diff.");

        Uri? baseUri = null;
        if (!string.IsNullOrWhiteSpace(baseUrl))
        {
            if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out baseUri) || baseUri.Scheme is not ("http" or "https"))
                throw new CliUsageException($"--base-url expects an absolute http(s) URL, got '{baseUrl}'.");
        }

        int? entryIdx = ParseOptionalNonNegative(entryRaw, "--entry");
        var doc = LoadCassetteOrThrow(positionals[1]);

        List<CassetteEntry> selected;
        if (entryIdx is { } idx)
        {
            if (idx < 0 || idx >= doc.Entries.Count)
                throw new CliDataException($"Entry index {idx} out of range (cassette has {doc.Entries.Count} entry(ies)).");
            var chosen = doc.Entries[idx];
            if (chosen.Protocol is "ws" or "sse")
                throw new CliDataException($"Entry #{idx} is a {chosen.Protocol} stream entry; replay it deterministically with 'certapi twin --cassette {positionals[1]}' instead of HTTP replay.");
            if (IsOtherScheme(chosen.Url))
                throw new CliDataException($"Entry #{idx} cannot be replayed: '{Shown(chosen.Url)}' is not an http(s) address.");
            selected = [chosen];
        }
        else
        {
            selected = doc.Entries.Where(e => e.Protocol is not ("ws" or "sse")).ToList();
            // A browser also records what it made itself (data:, blob:, an extension's files).
            var others = selected.Where(e => IsOtherScheme(e.Url)).ToList();
            if (others.Count > 0 && others.Count == selected.Count)
                throw new CliDataException("Nothing to replay: no entry of the cassette has an http(s) address.");
            foreach (var e in others)
                stderr.WriteLine($"note: entry #{e.Index} is not replayed: '{Shown(e.Url)}' is not an http(s) address.");
            selected.RemoveAll(e => IsOtherScheme(e.Url));
        }

        // Before the first request, so that a cassette that needs --base-url sends nothing without it.
        foreach (var e in selected)
            if (!Uri.TryCreate(RewriteUrl(e.Url, baseUri), UriKind.Absolute, out var address) || address.Scheme is not ("http" or "https"))
                throw new CliDataException($"Entry #{e.Index} URL '{Shown(e.Url)}' is not an absolute http(s) URL (pass --base-url).");

        var overrideHeaders = ParseHeaders(headerLines);
        // Enforce --safe-mode BEFORE firing a single request
        if (services.SafeMode)
        {
            foreach (var e in selected)
            {
                string? block = SafeModePolicy.DescribeHttpBlock(e.Method, HeadersToSend(e, overrideHeaders));
                if (block is not null)
                    throw new CliUsageException(block);
            }
        }

        int timeoutSec = ParseTimeout(timeoutRaw, services);
        var transport = transportOverrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure });
        // A recorded redirect is compared with the redirect. A recording that followed it holds the final
        // answer instead, and is followed again.
        var redirectAsRecorded = transportOverrides.FollowAsked ? transport : transport with { FollowRedirects = false };
        var trustState = PeekWorkspacePins(workspace, services, stderr);
        var trustPredicates = trustState.TrustedServerCerts.Count > 0 ? new TrustPredicates(trustState) : null;

        var diffReport = new CassetteDiffReport
        {
            LeftSource = positionals[1],
            RightSource = baseUrl is null ? "live" : HarWriter.RecordedUrl(baseUrl, includeSecrets: false),
            TotalCompared = selected.Count
        };
        int failures = 0;

        foreach (var e in selected)
        {
            string targetUrl = RewriteUrl(e.Url, baseUri);
            var uri = new Uri(targetUrl);

            var hdrs = HeadersToSend(e, overrideHeaders);

            byte[] reqBytes = CassetteArchive.DecodeRequestBodyBytes(e);
            ApiRequest req = reqBytes.Length > 0 && string.Equals(e.RequestBodyEncoding, "base64", StringComparison.OrdinalIgnoreCase)
                ? new ApiRequest
                {
                    Method = new HttpMethod(e.Method),
                    Url = targetUrl,
                    Headers = hdrs,
                    BodyBytes = reqBytes,
                    ContentType = e.RequestContentType ?? "application/octet-stream",
                    Timeout = TimeSpan.FromSeconds(timeoutSec)
                }
                : new ApiRequest
                {
                    Method = new HttpMethod(e.Method),
                    Url = targetUrl,
                    Headers = hdrs,
                    Body = e.RequestBody,
                    ContentType = e.RequestContentType,
                    Timeout = TimeSpan.FromSeconds(timeoutSec)
                };

            var resp = reqBytes.Length == 0 && e.RequestContentType?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true
                ? new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, "not sent: the cassette does not hold the body of this form upload") }
                : services.Client.SendAsync(
                    req, cert, e.StatusCode is >= 300 and < 400 ? redirectAsRecorded : transport,
                    trustServerCertificate: trustPredicates?.For(uri.Host),
                    cancellationToken: services.Cancel).GetAwaiter().GetResult();
            if (services.Cancel.IsCancellationRequested && resp.Error is { Kind: ApiErrorKind.None }) break;

            if (resp.Error is not null)
            {
                failures++;
                diffReport.DifferentCount++;
                diffReport.Entries.Add(new CassetteEntryDiff
                {
                    Index = e.Index,
                    Method = e.Method,
                    Url = HarWriter.RecordedUrl(targetUrl, false),
                    Identical = false,
                    LeftStatus = e.StatusCode,
                    Differences = [$"Transport error: {resp.Error}"]
                });
                if (!json)
                    stdout.WriteLine($"[x] [{e.Index}] {e.Method} {HarWriter.RecordedUrl(targetUrl, false)} -> error: {resp.Error}");
                continue;
            }

            var entryDiff = CassetteArchive.CompareWithLive(e, resp, secretsIncluded: doc.SecretsIncluded, url: targetUrl);
            diffReport.Entries.Add(entryDiff);
            if (entryDiff.Identical) diffReport.IdenticalCount++;
            else diffReport.DifferentCount++;

            if (!json)
            {
                string tok = !diff ? "[ok]" : (entryDiff.Identical ? "[ok]" : "[!]");
                stdout.WriteLine($"{tok} [{e.Index}] {e.Method} {HarWriter.RecordedUrl(targetUrl, false)} -> {resp.StatusCode} ({resp.Elapsed.TotalMilliseconds:0.#} ms)");
                if (diff && !entryDiff.Identical)
                {
                    foreach (var d in entryDiff.Differences)
                        stdout.WriteLine($"      - {d}");
                }
            }
        }

        int left = selected.Count - diffReport.Entries.Count;
        diffReport.TotalCompared -= left;
        if (json)
            stdout.WriteLine(CassetteArchive.SerializeDiffJson(diffReport));
        if (left > 0) stderr.WriteLine($"error: cancelled: {left} of {selected.Count} entries were not replayed");

        if (failures > 0 || left > 0) return ExitCodes.Failure;
        if (failOnDiff && !diffReport.Identical) return ExitCodes.Failure;
        return ExitCodes.Ok;
    }

    /// <summary>The headers a recorded request is sent again with: its own, with the typed ones in place
    /// of those of the same name.</summary>
    private static List<KeyValuePair<string, string>> HeadersToSend(CassetteEntry e, List<KeyValuePair<string, string>> typed)
    {
        var headers = new List<KeyValuePair<string, string>>();
        foreach (var h in e.RequestHeaders)
        {
            if (h.Name.StartsWith(':') ||   // HTTP/2's :method, :path and so on, as browsers list them
                DigitalTwinEngine.IsHopByHopHeader(h.Name) ||
                h.Name.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                h.Value == "[redacted]")
                continue;
            headers.Add(new KeyValuePair<string, string>(h.Name, h.Value));
        }
        foreach (var oh in typed)
        {
            headers.RemoveAll(x => x.Key.Equals(oh.Key, StringComparison.OrdinalIgnoreCase));
            headers.Add(oh);
        }
        return headers;
    }

    private static int RunDiff(
        IReadOnlyList<string> positionals,
        string? htmlReport,
        bool json,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (positionals.Count != 3)
            throw new CliUsageException("Usage: certapi cassette diff <left.certsnap> <right.certsnap> [--json] [--html-report <file>]");

        var left = LoadCassetteOrThrow(positionals[1]);
        var right = LoadCassetteOrThrow(positionals[2]);
        var report = CassetteArchive.Diff(left, right, Path.GetFileName(positionals[1]), Path.GetFileName(positionals[2]));

        if (json)
            stdout.WriteLine(CassetteArchive.SerializeDiffJson(report));
        else
            stdout.WriteLine(CassetteArchive.FormatDiffText(report));

        if (!string.IsNullOrWhiteSpace(htmlReport))
            HtmlReportOutput.Write(htmlReport, CassetteArchive.RenderDiffHtml(report, CliApp.ProductVersion), stderr);

        return report.Identical ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static int RunExportHar(
        IReadOnlyList<string> positionals,
        string? outFile,
        bool includeSecrets,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (positionals.Count != 2)
            throw new CliUsageException("Usage: certapi cassette export-har <file.certsnap> -o <out.har> [--include-secrets]");
        if (string.IsNullOrWhiteSpace(outFile))
            throw new CliUsageException("cassette export-har requires -o <out.har>.");
        if (includeSecrets)
            stderr.WriteLine("[!] --include-secrets active: credentials will be preserved in exported HAR.");

        var doc = LoadCassetteOrThrow(positionals[1]);
        var har = CassetteArchive.ExportHar(doc, includeSecrets, CliApp.ProductVersion);
        string harJson = HarWriter.Write(har.Log.Entries, CliApp.ProductVersion);

        try
        {
            if (Path.GetDirectoryName(Path.GetFullPath(outFile)) is { Length: > 0 } dir)
                Directory.CreateDirectory(dir);
            File.WriteAllText(outFile, harJson, new UTF8Encoding(false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CliFailureException($"Could not write HAR '{outFile}': {ex.Message}");
        }

        stdout.WriteLine($"[ok] exported {har.Log.Entries.Count} entry(ies) to {outFile}");
        return ExitCodes.Ok;
    }

    private static CassetteDocument LoadCassetteOrThrow(string path)
    {
        try
        {
            return CassetteArchive.Load(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or FormatException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            throw new CliDataException($"Could not load cassette '{path}': {ex.Message}");
        }
    }

    private static string RewriteUrl(string recordedUrl, Uri? baseUri) =>
        baseUri is null ? recordedUrl : EnvironmentDriftRunner.RewriteUrlOntoBase(recordedUrl, baseUri.AbsoluteUri);

    /// <summary>Whether an address names a scheme that is not http(s). A path, which needs --base-url, does
    /// not; "//host/path" reads as a file share here, and is one too.</summary>
    internal static bool IsOtherScheme(string url) =>
        !url.StartsWith("//", StringComparison.Ordinal) && Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme is not ("http" or "https");

    /// <summary>An address for a message: a data: one holds a whole picture.</summary>
    private static string Shown(string url)
    {
        string safe = HarWriter.RecordedUrl(url, includeSecrets: false);
        return safe.Length <= 80 ? safe : safe[..80] + "...";
    }

    private static int ParseTimeout(string? raw, CliServices services)
    {
        int def = services.Profile?.Timeout is int pt && pt > 0 ? pt : 100;
        if (raw is null) return def;
        if (!int.TryParse(raw, out int t) || t < 1 || t > 86400)
            throw new CliUsageException($"--timeout expects an integer between 1 and 86400, got '{raw}'.");
        return t;
    }

    private static int? ParseOptionalNonNegative(string? raw, string flag)
    {
        if (raw is null) return null;
        if (!int.TryParse(raw, out int v) || v < 0)
            throw new CliUsageException($"{flag} expects a non-negative integer, got '{raw}'.");
        return v;
    }

    private static List<KeyValuePair<string, string>> ParseHeaders(IReadOnlyList<string> lines)
    {
        var list = new List<KeyValuePair<string, string>>();
        foreach (string line in lines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0)
                throw new CliUsageException($"--header expects 'Name: Value', got '{line}'.");
            list.Add(new KeyValuePair<string, string>(line[..colon].Trim(), line[(colon + 1)..].Trim()));
        }
        return list;
    }

    private static AppState PeekWorkspacePins(string? workspace, CliServices services, TextWriter stderr)
    {
        string path = workspace ?? services.LiveStatePath;
        if (!WorkspaceStore.Exists(path))
        {
            if (workspace is not null)
                throw new CliDataException($"Workspace not found: {workspace}");
            return new AppState();
        }
        try { return WorkspaceStore.PeekFrom(path); }
        catch (Exception ex) when (workspace is not null)
        {
            throw new CliDataException($"Could not read workspace '{workspace}': {ex.Message}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"[!] could not read live workspace (continuing without pinned server certs): {ex.Message}");
            return new AppState();
        }
    }
}
