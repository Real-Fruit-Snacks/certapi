using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary>`certapi cors <url> --origin <o>`: would a browser on that origin be allowed to make
/// this request and read the answer?</summary>
public static class CorsCommand
{
    public static string Help => HelpText.For("cors");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        var originSpecs = args.Values("--origin");
        var methodSpecs = args.Values("-X", "--method");
        var headerSpecs = args.Values("-H", "--header");
        string? data = args.Value("-d", "--data");
        string? contentType = args.Value("--content-type");
        bool credentials = args.Flag("--credentials");
        bool actual = args.Flag("--actual");
        bool preflightOnly = args.Flag("--preflight-only");
        bool audit = args.Flag("--audit");
        bool privateNetwork = args.Flag("--private-network");
        string? fromHar = args.Value("--from-har");
        string? fromOpenApi = args.Value("--from-openapi");
        string? baseUrlOverride = args.Value("--base-url");
        string? diffUrl = args.Value("--diff");
        bool live = args.Flag("--live");
        bool suggest = args.OptionalValue(out var suggestFor, "--suggest");
        string? maxAgeRaw = args.Value("--max-age");
        int maxAge = 600;
        if (maxAgeRaw is not null && (!int.TryParse(maxAgeRaw, out maxAge) || maxAge < 0))
            throw new CliUsageException($"--max-age expects a whole number of seconds (0 or more), got '{maxAgeRaw}'.");
        bool preflightWithoutCert = args.Flag("--preflight-without-cert");
        bool json = args.Flag("--json");
        bool quiet = args.Flag("-q", "--quiet");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        var overrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);

        if (suggestFor is not null && !CorsSuggest.Frameworks.Contains(suggestFor, StringComparer.OrdinalIgnoreCase))
            throw new CliUsageException($"--suggest takes one of {string.Join(", ", CorsSuggest.Frameworks)} (or nothing, for all of them), got '{suggestFor}'.");
        if (live && fromHar is null) throw new CliUsageException("--live re-checks the requests of a capture, so it needs --from-har <file>.");
        if (baseUrlOverride is not null && fromOpenApi is null)
            throw new CliUsageException("--base-url only applies with --from-openapi <file>.");
        if (fromHar is not null && fromOpenApi is not null)
            throw new CliUsageException("--from-har and --from-openapi cannot be used together.");
        if (diffUrl is not null && (fromHar is not null || fromOpenApi is not null || audit))
            throw new CliUsageException("--diff compares two URLs, so it cannot be combined with --audit, --from-har or --from-openapi.");
        if (diffUrl is not null && suggest)
            throw new CliUsageException("--suggest writes the settings one URL needs, so it cannot be combined with --diff.");
        var positionals = args.Positionals();
        if (fromHar is not null)
        {
            if (positionals.Count != 0) throw new CliUsageException("--from-har takes the requests from the capture: give no URL.");
            if (audit || methodSpecs.Count > 0 || data is not null || actual || preflightOnly)
                throw new CliUsageException("--from-har checks the requests the capture holds; --audit, -X, -d, --actual and --preflight-only do not apply.");
        }
        else if (fromOpenApi is not null)
        {
            if (positionals.Count != 0) throw new CliUsageException("--from-openapi takes the endpoints from the spec: give no URL (use --base-url to override the server).");
            if (audit || methodSpecs.Count > 0 || data is not null)
                throw new CliUsageException("--from-openapi sweeps the spec's own operations; --audit, -X and -d do not apply.");
        }
        else if (positionals.Count != 1) throw new CliUsageException(Help);
        string url = fromHar is null && fromOpenApi is null ? positionals[0] : "";
        Uri target = new("http://localhost/");
        if (fromHar is null && fromOpenApi is null && (!Uri.TryCreate(url, UriKind.Absolute, out target!) || target.Scheme is not ("http" or "https" or "ws" or "wss")))
            throw new CliUsageException($"cors needs an http://, https://, ws:// or wss:// URL, got '{url}'.");
        if (diffUrl is not null && (!Uri.TryCreate(diffUrl, UriKind.Absolute, out var diffTarget) || diffTarget.Scheme is not ("http" or "https")))
            throw new CliUsageException($"--diff expects an http:// or https:// URL, got '{diffUrl}'.");
        bool webSocket = target.Scheme is "ws" or "wss";
        if (webSocket && (methodSpecs.Count > 0 || data is not null || credentials || actual || preflightOnly || privateNetwork || suggest || preflightWithoutCert || diffUrl is not null))
            throw new CliUsageException("A WebSocket handshake has no CORS: -X, -d, --credentials, --actual, --preflight-only, --private-network, --suggest, --diff and --preflight-without-cert do not apply to a ws:// or wss:// URL.");
        var origins = originSpecs.SelectMany(o => o.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Select(o => NormalizeOrigin(o)).Distinct(StringComparer.Ordinal).ToList();
        var methods = methodSpecs.SelectMany(m => m.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Select(m => m.ToUpperInvariant()).Distinct(StringComparer.Ordinal).ToList();
        if (methods.Count == 0) methods.Add("GET");
        if (actual && preflightOnly) throw new CliUsageException("--actual and --preflight-only contradict each other; give one.");
        if (services.SafeMode && actual)
        {
            foreach (var m in methods)
                if (SafeModePolicy.DescribeHttpBlock(m) is { } safeBlock)
                    throw new CliUsageException($"--actual: {safeBlock}");
        }
        foreach (var m in methods)
            if (m.Any(c => char.IsWhiteSpace(c) || !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
                throw new CliUsageException($"-X expects a method name, got '{m}'.");
        if (audit)
        {
            if (origins.Count > 1) throw new CliUsageException("--audit takes one --origin: the origin the API is meant to trust.");
            if (methodSpecs.Count > 0 || data is not null || actual || preflightOnly || privateNetwork || credentials)
                throw new CliUsageException("--audit sends its own GET and OPTIONS probes, so -X, -d, --credentials, --actual, --preflight-only and --private-network do not apply.");
        }
        else if (origins.Count == 0 && fromHar is null)
            throw new CliUsageException("cors needs --origin: the origin of the page making the request, e.g. https://app.example.com (or --audit to probe for misconfigurations).");
        if (data is not null && data.StartsWith('@'))
        {
            string path = data[1..];
            if (!File.Exists(path)) throw new CliDataException($"-d: file not found: {path}");
            data = InputFile.ReadText(path);
        }

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var raw in headerSpecs)
        {
            int colon = raw.IndexOf(':');
            if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
            headers.Add(new(raw[..colon].Trim(), raw[(colon + 1)..].Trim()));
        }
        if (contentType is not null)
        {
            headers.RemoveAll(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
            headers.Add(new("Content-Type", contentType));
        }
        else if (data is not null && !headers.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)))
            headers.Add(new("Content-Type", "application/json"));

        var parsed = overrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure });
        int maxRedirects = parsed.FollowRedirects ? parsed.MaxRedirects : 0;
        // Redirects are followed here, one hop at a time, the way a browser follows them — never by
        // the HTTP stack, which would hide each hop's CORS answer.
        var transport = parsed with { FollowRedirects = false };
        if (fromHar is null && fromOpenApi is null && !webSocket && ApiClient.ValidateTransport(transport, url) is { } problem) throw new CliUsageException(problem);
        var state = CliWorkspace.LoadLight(services.Profile?.Workspace, services.LiveStatePath);
        var predicates = new TrustPredicates(state);
        // --preflight-without-cert: a preflight goes without the client certificate, as the Fetch
        // standard sends it — the test for a server that demands one during the handshake.
        Task<ApiResponse> Send(ApiRequest r)
        {
            if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(r.Method.Method, r.Headers) is { } safeBlock)
                throw new CliUsageException(safeBlock);
            bool isPreflight = r.Method == HttpMethod.Options && r.Headers.Any(h => h.Key.Equals("Access-Control-Request-Method", StringComparison.OrdinalIgnoreCase));
            return services.Client.SendAsync(r, preflightWithoutCert && isPreflight ? null : cert, transport,
                predicates.For(new Uri(r.Url).Host), cancellationToken: services.Cancel);
        }
        Task<ApiResponse> SendNoCert(ApiRequest r) =>
            services.Client.SendAsync(r, null, transport, predicates.For(new Uri(r.Url).Host), cancellationToken: services.Cancel);

        if (webSocket && services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", headers) is { } blocked)
            throw new CliUsageException(blocked);
        if (webSocket)
            return RunWebSocket(url, target, origins, audit, headers, cert, transport, predicates.For(target.Host), json, quiet, stdout, services);
        if (fromHar is not null)
            return RunHar(fromHar, origins, credentials, privateNetwork, live, suggest, suggestFor, maxAge, json, quiet, Send, stdout, stderr);
        if (fromOpenApi is not null)
            return RunOpenApi(fromOpenApi, baseUrlOverride, origins, headers, credentials, privateNetwork, actual, preflightOnly, maxRedirects, suggest, suggestFor, maxAge, json, quiet, Send, stdout, services.SafeMode);

        if (audit)
        {
            var trusted = origins.Count == 1 ? new Uri(origins[0]) : new Uri(target.GetLeftPart(UriPartial.Authority));
            bool includeDev = !TargetIsPrivate(target);
            Func<ApiRequest, Task<ApiResponse>>? auditNoCert = preflightWithoutCert ? SendNoCert : null;
            var result = CorsAudit.RunAsync(url, trusted, headers, Send, TimeSpan.FromSeconds(100), includeDev, auditNoCert).GetAwaiter().GetResult();
            string? suggestion = suggest
                ? CorsSuggest.For(new CorsNeeds(new[] { result.BaseOrigin }, new[] { "GET" }, Array.Empty<string>(), Array.Empty<string>(), true, false), suggestFor, maxAge)
                : null;
            if (json) stdout.WriteLine(AuditJson(result, MarkdownSecrets.RedactUrl(url), suggestion));
            else if (quiet) Say(stdout, result.Worst is { } w ? $"{w.ToString().ToUpperInvariant()}: {result.Findings[0].Title}" : result.Incomplete is { } why ? "incomplete: " + why : "no findings");
            else Say(stdout, CorsAudit.Describe(result, MarkdownSecrets.RedactUrl(url)));
            if (suggestion is not null && !json)
                Say(stdout, "\n" + suggestion);
            return result.Incomplete is not null || result.Worst is CorsSeverity.High or CorsSeverity.Medium ? ExitCodes.Failure : ExitCodes.Ok;
        }

        if (diffUrl is not null)
            return RunDiff(url, diffUrl, origins, methods, headers, data, contentType, credentials, privateNetwork, actual, preflightOnly, maxRedirects, json, quiet, Send, stdout);

        // A public page reaching a private or loopback address is what Private Network Access is
        // about; the check is on when asked for, and the case is pointed out when it is not.
        bool targetPrivate = TargetIsPrivate(target);
        var results = new List<(CorsRequest Request, CorsProbeResult Result)>();
        foreach (var origin in origins)
            foreach (var method in methods)
            {
                var request = new CorsRequest(origin, method, headers, credentials) { PrivateNetwork = privateNetwork };
                var result = CorsProbe.RunAsync(url, request, data, contentType, preflightOnly ? false : actual ? true : null,
                    Send, TimeSpan.FromSeconds(100), maxRedirects).GetAwaiter().GetResult();
                if (!privateNetwork && targetPrivate && !AddressSpace.IsLocalOrigin(origin))
                    result = result with
                    {
                        Verdict = result.Verdict with
                        {
                            Notes = result.Verdict.Notes.Append(
                                $"{target.Host} is a private or loopback address and {origin} is not: current Chrome asks the user for permission to reach the local network (earlier versions sent a Private Network Access preflight, which --private-network checks)").ToList()
                        }
                    };
                results.Add((request, result));
            }

        string? suggestText = suggest
            ? CorsSuggest.For(CorsNeeds.From(results.Select(r => (r.Request, (CorsProbeResult?)r.Result))), suggestFor, maxAge)
            : null;

        string shownUrl = MarkdownSecrets.RedactUrl(url);
        if (results.Count == 1)
        {
            var (request, result) = results[0];
            if (json) stdout.WriteLine(Json(result, request, shownUrl, suggestText));
            else if (quiet) Say(stdout, CorsProbe.Verdict(result, request));
            else Say(stdout, CorsProbe.Describe(Shown(result), request, shownUrl));
            if (suggestText is not null && !json) Say(stdout, "\n" + suggestText);
            return result.Verdict.Allowed ? ExitCodes.Ok : ExitCodes.Failure;
        }

        if (json)
        {
            if (suggestText is not null)
                stdout.WriteLine(MatrixJson(results, shownUrl, suggestText));
            else
                stdout.WriteLine("[" + string.Join(",\n", results.Select(r => Json(r.Result, r.Request, shownUrl))) + "]");
        }
        else
        {
            int width = Math.Max(6, origins.Max(o => o.Length));
            Say(stdout, $"{"origin".PadRight(width)}  {"method",-7} {"preflight",-9} {"status",-6} verdict");
            foreach (var (request, result) in results)
            {
                var v = result.Verdict;
                string preflight = !v.PreflightNeeded ? "-" : result.Preflight is { Error: null } p ? p.StatusCode.ToString()! : "failed";
                string status = result.Response is { Error: null } r ? r.StatusCode.ToString()! : result.NotSent is not null ? "unsent" : "-";
                string verdict = v.Allowed ? (result.Response is null ? "preflight ok" : "allowed") : (result.NothingChecked ? "" : "BLOCKED: ") + v.Problems[0];
                Say(stdout, $"{request.Origin.PadRight(width)}  {request.Method,-7} {preflight,-9} {status,-6} {verdict}");
            }
            if (!quiet && results.Any(r => r.Result.NotSent is not null && r.Result.Verdict.Allowed))
                Say(stdout, "(preflight ok: the request itself was not sent, so the response was not checked; --actual sends it)");
            if (suggestText is not null)
                Say(stdout, "\n" + suggestText +
                    "\nnote       every --origin given is in the allow-list above; take out any you checked in order to keep it out");
        }
        return results.All(r => r.Result.Verdict.Allowed) ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>The result with the credentials in the addresses of its hops left out.</summary>
    private static CorsProbeResult Shown(CorsProbeResult result) => result with
    {
        Hops = result.Hops.Select(h => h with
        {
            Url = MarkdownSecrets.RedactUrl(h.Url),
            RedirectTo = h.RedirectTo is null ? null : MarkdownSecrets.RedactUrl(h.RedirectTo)
        }).ToList()
    };

    private static int RunWebSocket(string url, Uri target, List<string> origins, bool audit, List<KeyValuePair<string, string>> headers,
        System.Security.Cryptography.X509Certificates.X509Certificate2? cert, TransportOptions transport,
        Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trust, bool json, bool quiet, TextWriter stdout, CliServices services)
    {
        async Task<(bool, int?, string?)> Connect(string origin)
        {
            await using var session = new WebSocketSession();
            var sent = headers.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase)).Append(new("Origin", origin)).ToList();
            try
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(services.Cancel);
                limit.CancelAfter(TimeSpan.FromSeconds(30));
                await session.ConnectAsync(url, cert, sent, transport.IgnoreServerCertificateErrors, transport, trust, limit.Token);
                await session.CloseAsync(CancellationToken.None);
                return (true, 101, null);
            }
            catch (Exception ex) when (ex is System.Net.WebSockets.WebSocketException or HttpRequestException or OperationCanceledException or InvalidOperationException)
            {
                return (false, session.HandshakeStatus, ex.Message);
            }
        }

        var trusted = origins.Count == 1 ? new Uri(origins[0]) : new Uri((target.Scheme == "wss" ? "https://" : "http://") + target.Authority);
        var list = audit ? CorsAudit.ProbesFor(trusted) : origins.Select(o => ("origin", o)).ToList();
        var probes = WebSocketOrigins.ProbeAsync(list, Connect).GetAwaiter().GetResult();
        var findings = audit ? WebSocketOrigins.Grade(probes) : null;
        string? incomplete = audit ? WebSocketOrigins.Incomplete(probes) : null;
        if (json)
            stdout.WriteLine(WebSocketJson(MarkdownSecrets.RedactUrl(url), probes, findings));
        else if (quiet)
            Say(stdout, findings is not null
                ? findings.Count == 0 ? incomplete is null ? "no findings" : "incomplete: " + incomplete : $"{findings[0].Severity.ToString().ToUpperInvariant()}: {findings[0].Title}"
                : string.Join("\n", probes.Select(p => $"{p.Origin}: {(p.Accepted ? "accepted" : "refused")}")));
        else Say(stdout, WebSocketOrigins.Describe(probes, findings, MarkdownSecrets.RedactUrl(url)));
        if (audit) return incomplete is not null || findings!.Any(f => f.Severity is CorsSeverity.High or CorsSeverity.Medium) ? ExitCodes.Failure : ExitCodes.Ok;
        return probes.All(p => p.Accepted) ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static int RunHar(string file, List<string> origins, bool credentials, bool privateNetwork, bool live, bool suggest, string? suggestFor, int maxAge,
        bool json, bool quiet, Func<ApiRequest, Task<ApiResponse>> send, TextWriter stdout, TextWriter stderr)
    {
        if (origins.Count > 1) throw new CliUsageException("--from-har takes at most one --origin (to judge every request as if from that page).");
        if (!File.Exists(file)) throw new CliDataException($"--from-har: file not found: {file}");
        Har har;
        try { har = HarReader.ParseFile(file); }
        catch (HarFormatException ex) { throw new CliDataException($"--from-har: {file} is not a HAR file: {ex.Message}"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new CliDataException($"--from-har: could not read {file}: {ex.Message}"); }
        var rows = CorsHar.Check(har, origins.FirstOrDefault(), credentials);
        var liveResults = new List<(CorsRequest Request, CorsProbeResult Result, string Url)>();
        if (live)
        {
            // Each distinct request once, as `cors` would check it: only GET and HEAD are sent in
            // full; anything else is preflighted only.
            foreach (var group in rows.GroupBy(r => (r.Method, r.Url, r.Origin)))
            {
                var row = group.First();
                var entry = har.Log.Entries.First(e => e.Request.Url == row.Url && e.Request.Method.Equals(row.Method, StringComparison.OrdinalIgnoreCase));
                var requestHeaders = entry.Request.Headers.Where(h => !h.Name.StartsWith(':') && !h.Name.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                    .Select(h => new KeyValuePair<string, string>(h.Name, h.Value)).ToList();
                var request = new CorsRequest(row.Origin, row.Method, requestHeaders, row.Credentials) { PrivateNetwork = privateNetwork };
                var result = CorsProbe.RunAsync(row.Url, request, null, null, null, send, TimeSpan.FromSeconds(100)).GetAwaiter().GetResult();
                liveResults.Add((request, result, row.Url));
            }
        }
        string? suggestion = suggest
            ? CorsSuggest.For(CorsNeeds.From(rows.Select(r => (
                new CorsRequest(r.Origin, r.Method, har.Log.Entries.First(e => e.Request.Url == r.Url).Request.Headers
                    .Where(h => !h.Name.StartsWith(':')).Select(h => new KeyValuePair<string, string>(h.Name, h.Value)).ToList(), r.Credentials),
                (CorsProbeResult?)null))), suggestFor, maxAge)
            : null;

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("file", file);
                w.WriteStartArray("recorded");
                foreach (var r in rows)
                {
                    w.WriteStartObject();
                    w.WriteString("method", r.Method);
                    w.WriteString("url", MarkdownSecrets.RedactUrl(r.Url));
                    w.WriteString("origin", r.Origin);
                    w.WriteBoolean("credentials", r.Credentials);
                    w.WriteNumber("status", r.Status);
                    CliJson.WriteNullableString(w, "preflightReason", r.PreflightReason);
                    w.WriteBoolean("preflightRecorded", r.PreflightRecorded);
                    w.WriteBoolean("allowed", r.Allowed);
                    CliJson.WriteStringArray(w, "problems", r.Problems);
                    CliJson.WriteStringArray(w, "notes", r.Notes);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                if (!live) w.WriteNull("live");
                else
                {
                    w.WriteStartArray("live");
                    foreach (var l in liveResults)
                    {
                        w.WriteStartObject();
                        w.WriteString("method", l.Request.Method);
                        w.WriteString("url", MarkdownSecrets.RedactUrl(l.Url));
                        w.WriteString("origin", l.Request.Origin);
                        w.WriteBoolean("allowed", l.Result.Verdict.Allowed);
                        CliJson.WriteStringArray(w, "problems", l.Result.Verdict.Problems);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                }
                CliJson.WriteNullableString(w, "suggestion", suggestion);
                w.WriteEndObject();
            }));
        }
        else
        {
            if (rows.Count == 0) Say(stdout, $"no cross-origin requests in {file} (requests with an Origin header that differs from their own origin{(origins.Count == 0 ? "; --origin judges every request as if from that page" : "")})");
            foreach (var r in rows)
            {
                if (quiet && r.Allowed) continue;
                Say(stdout, $"{(r.Allowed ? "ok     " : "BLOCKED")}  {r.Status,3}  {r.Method,-7} {MarkdownSecrets.RedactUrl(r.Url)}  (from {r.Origin}{(r.Credentials ? ", credentials" : "")}{(r.PreflightReason is null ? "" : r.PreflightRecorded ? ", preflighted" : ", preflight not captured")})");
                foreach (var p in r.Problems) Say(stdout, "           " + p);
                if (!quiet) foreach (var n in r.Notes) Say(stdout, "           note: " + n);
            }
            if (rows.Count > 0)
                Say(stdout, $"{rows.Count(r => r.Allowed)} of {rows.Count} cross-origin request(s) allowed, as recorded");
            if (live)
            {
                stdout.WriteLine();
                Say(stdout, "live re-check:");
                foreach (var l in liveResults)
                {
                    Say(stdout, $"{(l.Result.Verdict.Allowed ? "ok     " : l.Result.NothingChecked ? "unsent " : "BLOCKED")}  {l.Request.Method,-7} {MarkdownSecrets.RedactUrl(l.Url)}  (from {l.Request.Origin})");
                    foreach (var p in l.Result.Verdict.Problems) Say(stdout, "           " + p);
                }
            }
            if (suggestion is not null)
                Say(stdout, "\n" + suggestion);
        }
        // A recorded request that is never sent again keeps the verdict of its recording.
        bool ok = rows.All(r => r.Allowed) && liveResults.All(l => l.Result.Verdict.Allowed || l.Result.NothingChecked);
        return ok ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static int RunOpenApi(string file, string? baseUrlOverride, List<string> origins, List<KeyValuePair<string, string>> headers,
        bool credentials, bool privateNetwork, bool actual, bool preflightOnly, int maxRedirects,
        bool suggest, string? suggestFor, int maxAge, bool json, bool quiet,
        Func<ApiRequest, Task<ApiResponse>> send, TextWriter stdout, bool safeMode = false)
    {
        if (!File.Exists(file)) throw new CliDataException($"--from-openapi: file not found: {file}");
        ParsedCollection spec;
        try { spec = OpenApiImporter.Parse(InputFile.ReadText(file)); }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            throw new CliDataException($"--from-openapi: could not parse {file}: {ex.Message}");
        }

        string? baseUrl = baseUrlOverride ?? spec.BaseUrl;
        if (string.IsNullOrWhiteSpace(baseUrl) || !Uri.TryCreate(baseUrl, UriKind.Absolute, out var baseUri) || baseUri.Scheme is not ("http" or "https"))
            throw new CliUsageException("--from-openapi: the spec has no absolute http(s):// server URL; pass --base-url <url>.");

        var ops = spec.Folders.SelectMany(f => f.Requests).Concat(spec.Requests)
            // An operation can have a server of its own; --base-url stands for all of them.
            .Select(r => (Method: r.Method.ToUpperInvariant(), Root: (baseUrlOverride ?? (r.BaseUrl is { Length: > 0 } own ? own : baseUrl)).TrimEnd('/'), Path: System.Text.RegularExpressions.Regex.Replace(r.Url, @"\{[^}]+\}", "1")))
            .Distinct()
            .ToList();
        if (ops.Count == 0) throw new CliDataException($"--from-openapi: {file} defines no operations under \"paths\".");
        if (safeMode && actual)
        {
            foreach (var op in ops)
                if (SafeModePolicy.DescribeHttpBlock(op.Method) is { } safeBlock)
                    throw new CliUsageException($"--from-openapi --actual ({op.Method} {op.Path}): {safeBlock}");
        }

        var checks = new List<(string Url, CorsRequest Request, CorsProbeResult Result)>();
        foreach (var op in ops)
        {
            string fullUrl = op.Path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || op.Path.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                ? op.Path
                : op.Root + (op.Path.StartsWith('/') ? op.Path : "/" + op.Path);
            foreach (var origin in origins)
            {
                var opHeaders = headers.ToList();
                if (op.Method is "POST" or "PUT" or "PATCH" &&
                    !opHeaders.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)))
                    opHeaders.Add(new("Content-Type", "application/json"));
                var req = new CorsRequest(origin, op.Method, opHeaders, credentials) { PrivateNetwork = privateNetwork };
                var res = CorsProbe.RunAsync(fullUrl, req, null, null, preflightOnly ? false : actual ? true : null,
                    send, TimeSpan.FromSeconds(100), maxRedirects).GetAwaiter().GetResult();
                checks.Add((fullUrl, req, res));
            }
        }

        string? suggestion = suggest
            ? CorsSuggest.For(CorsNeeds.From(checks.Select(c => (c.Request, (CorsProbeResult?)c.Result))), suggestFor, maxAge)
            : null;

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("file", file);
                w.WriteString("baseUrl", MarkdownSecrets.RedactUrl(baseUrl.TrimEnd('/')));
                w.WriteStartArray("checks");
                foreach (var c in checks)
                {
                    w.WriteStartObject();
                    w.WriteString("url", MarkdownSecrets.RedactUrl(c.Url));
                    w.WriteString("origin", c.Request.Origin);
                    w.WriteString("method", c.Request.Method);
                    w.WriteBoolean("allowed", c.Result.Verdict.Allowed);
                    w.WriteBoolean("preflightNeeded", c.Result.Verdict.PreflightNeeded);
                    CliJson.WriteNullableInt(w, "preflightStatus", c.Result.Preflight?.StatusCode);
                    CliJson.WriteNullableInt(w, "status", c.Result.Response?.StatusCode);
                    CliJson.WriteNullableString(w, "notSent", c.Result.NotSent);
                    CliJson.WriteStringArray(w, "problems", c.Result.Verdict.Problems);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                CliJson.WriteNullableString(w, "suggestion", suggestion);
                w.WriteEndObject();
            }));
        }
        else
        {
            int oWidth = Math.Max(6, origins.Max(o => o.Length));
            int uWidth = Math.Max(8, checks.Max(c => MarkdownSecrets.RedactUrl(c.Url).Length));
            if (!quiet) Say(stdout, $"{"method",-7} {"url".PadRight(uWidth)}  {"origin".PadRight(oWidth)}  verdict");
            foreach (var (u, req, res) in checks)
            {
                if (quiet && res.Verdict.Allowed) continue;
                string verdict = res.Verdict.Allowed
                    ? (res.Response is null ? "preflight ok" : "allowed")
                    : (res.NothingChecked ? "" : "BLOCKED: ") + res.Verdict.Problems[0];
                Say(stdout, $"{req.Method,-7} {MarkdownSecrets.RedactUrl(u).PadRight(uWidth)}  {req.Origin.PadRight(oWidth)}  {verdict}");
            }
            Say(stdout, $"{checks.Count(c => c.Result.Verdict.Allowed)} of {checks.Count} operation check(s) allowed");
            if (suggestion is not null) Say(stdout, "\n" + suggestion);
        }
        // With --preflight-only a sweep judges the operations that have a preflight.
        return checks.All(c => c.Result.Verdict.Allowed || preflightOnly && c.Result.NothingChecked) && checks.Any(c => c.Result.Verdict.Allowed)
            ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static int RunDiff(string leftUrl, string rightUrl, List<string> origins, List<string> methods,
        List<KeyValuePair<string, string>> headers, string? data, string? contentType,
        bool credentials, bool privateNetwork, bool actual, bool preflightOnly, int maxRedirects,
        bool json, bool quiet, Func<ApiRequest, Task<ApiResponse>> send, TextWriter stdout)
    {
        var allDiffs = new List<CorsDiffEntry>();
        foreach (var origin in origins)
            foreach (var method in methods)
            {
                var req = new CorsRequest(origin, method, headers, credentials) { PrivateNetwork = privateNetwork };
                bool? sendActual = preflightOnly ? false : actual ? true : null;
                var left = CorsProbe.RunAsync(leftUrl, req, data, contentType, sendActual, send, TimeSpan.FromSeconds(100), maxRedirects).GetAwaiter().GetResult();
                var right = CorsProbe.RunAsync(rightUrl, req, data, contentType, sendActual, send, TimeSpan.FromSeconds(100), maxRedirects).GetAwaiter().GetResult();
                allDiffs.AddRange(CorsDiff.Compare(req, left, right));
            }

        if (json)
        {
            stdout.WriteLine(DiffJson(MarkdownSecrets.RedactUrl(leftUrl), MarkdownSecrets.RedactUrl(rightUrl), allDiffs));
        }
        else if (quiet)
        {
            Say(stdout, allDiffs.Count == 0 ? "identical" : $"{allDiffs.Count} difference(s)");
        }
        else
        {
            Say(stdout, CorsDiff.Describe(MarkdownSecrets.RedactUrl(leftUrl), MarkdownSecrets.RedactUrl(rightUrl), allDiffs));
        }
        return allDiffs.Count == 0 ? ExitCodes.Ok : ExitCodes.Failure;
    }

    internal static bool TargetIsPrivate(Uri target)
    {
        string host = target.Host.Trim('[', ']');
        if (System.Net.IPAddress.TryParse(host, out var ip)) return AddressSpace.IsPrivate(ip);
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        try
        {
            var addresses = System.Net.Dns.GetHostAddresses(host);
            return addresses.Length > 0 && addresses.All(AddressSpace.IsPrivate);
        }
        catch (System.Net.Sockets.SocketException) { return false; }
    }

    internal static string MatrixJson(IEnumerable<(CorsRequest Request, CorsProbeResult Result)> results, string url, string? suggestion) =>
        CliJson.WriteIndented(w =>
        {
            w.WriteStartObject();
            w.WriteStartArray("results");
            foreach (var r in results)
                CliJson.WriteRawJson(w, Json(r.Result, r.Request, url));
            w.WriteEndArray();
            CliJson.WriteNullableString(w, "suggestion", suggestion);
            w.WriteEndObject();
        });

    internal static string WebSocketJson(string url, IReadOnlyList<WebSocketOriginProbe> probes, IReadOnlyList<CorsFinding>? findings) =>
        CliJson.WriteIndented(w =>
        {
            w.WriteStartObject();
            w.WriteString("url", url);
            CliJson.WriteNullableString(w, "worst", findings is null || findings.Count == 0 ? null : findings.Max(f => f.Severity).ToString().ToLowerInvariant());
            if (findings is not null) CliJson.WriteNullableString(w, "incomplete", WebSocketOrigins.Incomplete(probes));
            if (findings is null) w.WriteNull("findings");
            else
            {
                w.WriteStartArray("findings");
                foreach (var f in findings)
                {
                    w.WriteStartObject();
                    w.WriteString("severity", f.Severity.ToString().ToLowerInvariant());
                    w.WriteString("title", f.Title);
                    w.WriteString("detail", f.Detail);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            w.WriteStartArray("probes");
            foreach (var p in probes)
            {
                w.WriteStartObject();
                w.WriteString("kind", p.Kind);
                w.WriteString("origin", p.Origin);
                w.WriteBoolean("accepted", p.Accepted);
                CliJson.WriteNullableInt(w, "status", p.Status);
                CliJson.WriteNullableString(w, "error", p.Error);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        });

    internal static string DiffJson(string leftUrl, string rightUrl, IReadOnlyList<CorsDiffEntry> diffs) =>
        CliJson.WriteIndented(w =>
        {
            w.WriteStartObject();
            w.WriteString("leftUrl", leftUrl);
            w.WriteString("rightUrl", rightUrl);
            w.WriteBoolean("identical", diffs.Count == 0);
            w.WriteStartArray("differences");
            foreach (var d in diffs)
            {
                w.WriteStartObject();
                w.WriteString("origin", d.Origin);
                w.WriteString("method", d.Method);
                w.WriteString("field", d.Field);
                CliJson.WriteNullableString(w, "left", d.Left);
                CliJson.WriteNullableString(w, "right", d.Right);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        });

    internal static string AuditJson(CorsAuditResult result, string url, string? suggestion = null) =>
        CliJson.WriteIndented(w =>
        {
            w.WriteStartObject();
            w.WriteString("url", url);
            w.WriteString("trustedOrigin", result.BaseOrigin);
            CliJson.WriteNullableString(w, "worst", result.Worst?.ToString().ToLowerInvariant());
            CliJson.WriteNullableString(w, "incomplete", result.Incomplete);
            w.WriteStartArray("findings");
            foreach (var f in result.Findings)
            {
                w.WriteStartObject();
                w.WriteString("severity", f.Severity.ToString().ToLowerInvariant());
                w.WriteString("title", f.Title);
                w.WriteString("detail", f.Detail);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteStartArray("probes");
            foreach (var p in result.Probes)
            {
                w.WriteStartObject();
                w.WriteString("kind", p.Kind);
                w.WriteString("origin", p.Origin);
                CliJson.WriteNullableInt(w, "status", p.Status);
                CliJson.WriteNullableString(w, "allowOrigin", p.AllowOrigin);
                w.WriteBoolean("allowCredentials", p.AllowCredentials);
                w.WriteBoolean("allowed", p.Reflected);
                CliJson.WriteNullableString(w, "error", p.Error);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            CliJson.WriteNullableString(w, "suggestion", suggestion);
            w.WriteEndObject();
        });

    /// <summary>An origin is scheme://host[:port] with nothing after it; a trailing slash or a path
    /// typed by habit is dropped, because a browser never sends one.</summary>
    internal static string NormalizeOrigin(string raw, string option = "--origin") =>
        OriginOf(raw) ?? throw new CliUsageException($"{option} expects scheme://host[:port] (or null), got '{raw}'.");

    /// <summary>As above, and null for anything that is not an http(s) origin or <c>null</c>.</summary>
    internal static string? OriginOf(string raw) =>
        raw == "null" ? raw :
        Uri.TryCreate(raw, UriKind.Absolute, out var u) && u.Scheme is "http" or "https" && u.Host.Length > 0
            ? u.GetLeftPart(UriPartial.Authority) : null;

    internal static string Json(CorsProbeResult result, CorsRequest request, string url, string? suggestion = null)
    {
        result = Shown(result);
        var v = result.Verdict;
        static void WriteExchange(Utf8JsonWriter w, string name, ApiResponse? r)
        {
            if (r is null) { w.WriteNull(name); return; }
            w.WriteStartObject(name);
            CliJson.WriteNullableInt(w, "status", r.Error is null ? r.StatusCode : null);
            CliJson.WriteNullableString(w, "error", r.Error?.Message);
            w.WriteStartArray("headers");
            foreach (var h in r.Headers.Where(h => h.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase) || h.Key.Equals("Vary", StringComparison.OrdinalIgnoreCase)))
            {
                w.WriteStartObject();
                w.WriteString("name", h.Key);
                w.WriteString("value", h.Value);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return CliJson.WriteIndented(w =>
        {
            w.WriteStartObject();
            w.WriteString("url", url);
            w.WriteString("origin", request.Origin);
            w.WriteString("method", request.Method);
            w.WriteBoolean("credentials", request.Credentials);
            w.WriteBoolean("allowed", v.Allowed);
            w.WriteBoolean("preflightNeeded", v.PreflightNeeded);
            CliJson.WriteNullableString(w, "preflightReason", v.PreflightReason);
            WriteExchange(w, "preflight", result.Preflight);
            WriteExchange(w, "response", result.Response);
            CliJson.WriteNullableString(w, "notSent", result.NotSent);
            w.WriteStartArray("hops");
            foreach (var h in result.Hops)
            {
                w.WriteStartObject();
                w.WriteString("url", h.Url);
                w.WriteString("origin", h.Origin);
                w.WriteString("method", h.Method);
                CliJson.WriteNullableInt(w, "preflightStatus", h.Preflight?.StatusCode);
                CliJson.WriteNullableInt(w, "status", h.Response?.StatusCode);
                CliJson.WriteNullableString(w, "redirectTo", h.RedirectTo);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            CliJson.WriteStringArray(w, "passed", v.Passed);
            CliJson.WriteStringArray(w, "problems", v.Problems);
            CliJson.WriteStringArray(w, "notes", v.Notes);
            CliJson.WriteStringArray(w, "readableHeaders", v.Readable);
            CliJson.WriteStringArray(w, "hiddenHeaders", v.Hidden);
            CliJson.WriteNullableString(w, "suggestion", suggestion);
            w.WriteEndObject();
        });
    }

    /// <summary>A verdict quotes the headers of the answer, and goes to a terminal.</summary>
    private static void Say(TextWriter stdout, string text) => stdout.WriteLine(ApiResponse.PrintableText(text));
}
