using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

/// <summary>The run-wide choices and sinks one request needs: the flags that change how it is sent
/// and recorded, the two sinks shared by a whole run (the cookie jar and the HAR log), and the
/// front end's own seams — where certificates come from, where notes go. Bundled so the per-request
/// path can be shared without a twenty-argument signature.</summary>
public sealed class RequestRunContext
{
    public required AppState State { get; init; }
    public required ApiClient Client { get; init; }
    public required TrustPredicates Predicates { get; init; }
    /// <summary>Resolves a saved request's stored thumbprint to a certificate. Null answers nothing,
    /// which fails that request the way a missing certificate does.</summary>
    public Func<string, X509Certificate2?>? FindCertificate { get; init; }
    /// <summary>The certificate for a request that names no thumbprint of its own. Null — every
    /// existing caller — keeps today's behavior: no thumbprint, no certificate. The MCP server sets
    /// it to the certificate the operator pinned at launch, so a saved request that never chose a
    /// certificate still presents the session's identity.</summary>
    public X509Certificate2? DefaultCertificate { get; init; }
    /// <summary>Refuses a resolved URL before anything touches the network — the problem string to
    /// report, or null to proceed. Null — every existing caller — allows everything. The MCP server
    /// sets it to its host allowlist; checked per request, after variables resolve, so a chain step
    /// whose URL comes from an earlier step's capture is still gated.</summary>
    public Func<string, string?>? AllowUrl { get; init; }
    /// <summary>Refuses a method, or a header that asks for another one, once their variables have values and
    /// before anything is sent: the problem to report, or null to proceed. Null allows everything.</summary>
    public Func<string, IReadOnlyList<KeyValuePair<string, string>>, string?>? RefuseMethod { get; init; }
    /// <summary>The variables a request would resolve against without the caller's own overrides.
    /// When set, a request whose resolved scheme, host or port differs from what these give is
    /// refused: a caller may fill values into a saved request but not choose where it — with its
    /// saved credentials — is sent. Null (every existing caller) applies no such check.</summary>
    public Func<Dictionary<string, string>>? BaselineVariables { get; init; }
    /// <summary>Refuse a <c>Host</c> header that names a different authority than the URL. Set by
    /// the MCP server, whose allow-list judges the URL.</summary>
    public bool RefuseHostOverride { get; init; }
    public bool NoAutoToken { get; init; }
    public bool StrictVars { get; init; }
    public bool Record { get; init; }
    public bool ShowRedirects { get; init; }
    public bool HarIncludeSecrets { get; init; }
    public System.Net.CookieContainer? Cookies { get; init; }
    /// <summary>Applied over each saved request's own transport settings — the command line's flags
    /// override only what they name. Null leaves the saved request's settings alone.</summary>
    public Func<TransportOptions, TransportOptions>? TransportOverride { get; init; }

    /// <summary>Headers the configuration profile adds to every request — applied after the saved
    /// request's own headers, and only for names the request does not set itself.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> StandingHeaders { get; init; } =
        Array.Empty<KeyValuePair<string, string>>();
    /// <summary>When set (e.g. by <c>certapi run --origin &lt;o&gt; --cors-preflight</c>), also send
    /// and verify the browser OPTIONS preflight for every non-simple cross-origin request.</summary>
    public string? CorsPreflightOrigin { get; init; }
    /// <summary>Whether the CORS preflight check requires <c>Access-Control-Allow-Credentials: true</c>.</summary>
    public bool CorsPreflightCredentials { get; init; }
    /// <summary>Keep every exchange for a HAR file, in <see cref="RequestOutcome.HarEntries"/>.</summary>
    public bool Har { get; init; }
    /// <summary>Per-request notes, already formatted, delivered synchronously at the moment they
    /// happen so a caller writing them to a stream keeps them in the order they occurred.</summary>
    public Action<string>? Note { get; init; }
    /// <summary>Verbose diagnostics, same delivery contract as <see cref="Note"/>.</summary>
    public Action<string>? Debug { get; init; }
    /// <summary>Called with each request that was sent, as it was sent, and what came back.</summary>
    public Action<ApiRequest, ApiResponse>? Sent { get; init; }
    /// <summary>Where <c>{{env:NAME}}</c> is read from. Null is the process's own environment.</summary>
    public Func<string, string?>? EnvironmentLookup { get; init; }
}

/// <summary>What a saved request would send: the request and its certificate with every variable filled
/// in, and the names of those that have no value. Without a request, <paramref name="problem"/> says why
/// it would not be sent.</summary>
public sealed class RequestPreview(
    ApiRequest? request, X509Certificate2? certificate, IReadOnlyList<string> unresolved, string? problem = null)
{
    public ApiRequest? Request => request;
    public X509Certificate2? Certificate => certificate;
    public IReadOnlyList<string> Unresolved => unresolved;
    public string? Problem => problem;
}

/// <summary>The variables a run resolves against, and the means of re-reading them from the state a
/// capture just wrote into. That reassignment is what makes a token captured by one request visible
/// to the next, and it is the mechanism the whole chain feature rests on.</summary>
public sealed class RunVariables
{
    private readonly Func<Dictionary<string, string>> _rebuild;
    public RunVariables(Func<Dictionary<string, string>> rebuild)
    {
        _rebuild = rebuild;
        Current = rebuild();
    }
    public Dictionary<string, string> Current { get; private set; }
    public void Rebuild() => Current = _rebuild();
}

/// <summary>What one request of a run did: what was sent, what came back, whether it passed, and
/// what it captured.</summary>
public sealed record RequestOutcome(
    string Label, CollectionNode Node, RequestModel Request, string Url, ApiResponse Response,
    bool Passed, IReadOnlyList<(string Variable, bool Ok, string? Error)> Captures, bool CapturedTokens,
    IReadOnlyList<AssertionResult>? Assertions = null)
{
    /// <summary>True when capture rules produced any outcome at all, successful or not — the signal
    /// a caller uses to decide the run changed saved state.</summary>
    public bool CapturedValues => Captures.Count > 0;

    /// <summary>The method it was sent with, its variables filled in.</summary>
    public string Method { get; init; } = Request.Method;

    /// <summary>The request and every redirect hop, when the run keeps a HAR. Each request has its own
    /// list, so requests that go out side by side do not share one, and the archive is in the order of
    /// the run whatever order they ended in.</summary>
    public IReadOnlyList<HarEntry>? HarEntries { get; init; }

    /// <summary>The size of the response body, kept by <see cref="WithoutBody"/>.</summary>
    public long BodyBytes { get; init; } = Response.Body.LongLength;

    /// <summary>The outcome as a report needs it. A run holds every outcome until its end, and with
    /// the bodies that would be everything it downloaded.</summary>
    public RequestOutcome WithoutBody() => this with { Response = Response with { Body = Array.Empty<byte>() } };
}

/// <summary>The per-request path shared by a collection run and a chain: send it, capture what it
/// yields, record the result, and report its assertions. Extracted out of <c>certapi run</c> so a
/// chain step cannot drift from a suite entry — the whole point of a chain is that it runs the same
/// way, in a stated order.</summary>
public static class RequestRunner
{
    /// <summary>The method of a saved request with its variables filled in, or null when that is none. A
    /// request saved without one is a GET. What a variable stands for may be a secret, and a method is shown
    /// in every report and message, so one from a variable has to be a method that is known.</summary>
    internal static string? MethodOf(string? saved, Func<string, string> resolve)
    {
        if (string.IsNullOrWhiteSpace(saved)) return "GET";
        string method = resolve(saved).Trim();
        bool known = saved.Contains("{{", StringComparison.Ordinal) ? SafeModePolicy.IsKnownMethod(method) : RawHttp2BenchWorker.IsHttpToken(method);
        return known ? method : null;
    }

    /// <summary>Names the method as it is saved: the value of a variable may be a secret.</summary>
    internal static string NoMethod(string? saved) => $"the saved method '{saved?.Trim()}' is not an HTTP method" +
        (saved?.Contains("{{", StringComparison.Ordinal) == true ? " certapi knows with the values its variables have here" : "");

    /// <summary>One request of a run: send it, capture what it yields, record the result, and report its
    /// assertions. Shared by a collection run and a chain so a step cannot drift from a suite entry —
    /// the whole point of a chain is that it runs the same way, in a stated order.
    /// <para><paramref name="vars"/> rebuilds itself after a successful capture: that reassignment is
    /// what makes a token captured here visible to the next request, and it is the mechanism the whole
    /// chain feature rests on.</para></summary>
    public static async Task<RequestOutcome> RunAsync(
        string label, CollectionNode node, RequestRunContext ctx, RunVariables vars, CancellationToken ct)
    {
        var rules = AssertionEvaluator.Resolve(node.Request!.Assertions, vars.Current);
        var har = ctx.Har ? new List<HarEntry>() : null;
        string method = MethodOf(node.Request!.Method, s => VariableResolver.Resolve(s, vars.Current, ctx.EnvironmentLookup).Result) ?? node.Request!.Method;
        var (response, url, preflightCheck, extraCorsResponses) = await ExecuteAsync(label, node.Request!, rules, ctx, vars.Current, har, ct).ConfigureAwait(false);
        bool tokensCaptured = false;
        if (!ctx.NoAutoToken && response.Error is null &&
            TokenService.Capture(ctx.State, response.FinalUrl(url), response.Body, response.ContentType, response.Headers) is { } captured)
        {
            ctx.Note?.Invoke($"{label}: captured bearer token for {TokenService.HostOf(url)} ({captured.Source})");
            tokensCaptured = true;
        }
        if (ctx.Record) node.RecordResult(response.Error is null ? response.StatusCode : null, DateTime.UtcNow,
                                          KnownGoodSnapshot(response));
        List<AssertionResult>? evaluated = null;
        if (rules.Any(a => a.Enabled))
        {
            evaluated = AssertionEvaluator.Evaluate(rules, response, extraCorsResponses).ToList();
        }
        if (preflightCheck is not null)
        {
            evaluated ??= new List<AssertionResult>();
            evaluated.Add(preflightCheck);
        }
        if (evaluated is not null)
            foreach (var ar in evaluated)
                if (!ar.Passed) ctx.Note?.Invoke($"{label}: assertion failed — {ar.Description} (got {ApiResponse.PrintableText(ar.Actual) ?? "∅"})");
        var captures = new List<(string Variable, bool Ok, string? Error)>();
        if (response.Error is null && node.Request!.Captures.Count > 0)
        {
            var outcome = CaptureApplier.Apply(ctx.State, node.Request!.Captures, response.Body, response.ContentType, response.Headers);
            if (outcome.Count > 0)
            {
                captures.AddRange(outcome);
                var okVars = outcome.Where(o => o.Ok).Select(o => o.Variable).ToList();
                if (okVars.Count > 0) ctx.Note?.Invoke($"{label}: captured " + string.Join(", ", okVars));
                foreach (var b in outcome.Where(o => !o.Ok)) ctx.Note?.Invoke($"{label}: capture '{b.Variable}' failed: {b.Error}");
                vars.Rebuild();
            }
        }
        bool passed = evaluated is not null
            ? response.Error is null && evaluated.All(a => a.Passed)
            : response.Error is null && response.StatusCode is >= 200 and < 300;
        return new RequestOutcome(label, node, node.Request!, url, response,
            passed, captures, tokensCaptured, evaluated) { HarEntries = har, Method = method };
    }

    /// <summary>The request <see cref="RunAsync"/> would send, made by the same steps, which end just
    /// before anything goes out.</summary>
    public static async Task<RequestPreview> PreviewAsync(
        string label, CollectionNode node, RequestRunContext ctx, Dictionary<string, string> vars)
    {
        RequestPreview? preview = null;
        var rules = AssertionEvaluator.Resolve(node.Request!.Assertions, vars);
        var (refusal, _, _, _) = await ExecuteAsync(label, node.Request!, rules, ctx, vars, har: null, default, p => preview = p).ConfigureAwait(false);
        return preview ?? new RequestPreview(null, null, [], refusal.Error!.Message);
    }

    private static async Task<(ApiResponse Response, string Url, AssertionResult? PreflightCheck, Dictionary<string, ApiResponse>? ExtraCors)> ExecuteAsync(
        string path, RequestModel m, List<AssertionRule> rules, RequestRunContext ctx, Dictionary<string, string> vars, List<HarEntry>? har, CancellationToken ct,
        Action<RequestPreview>? preview = null)
    {
        var unresolved = new List<string>();
        string R(string s)
        {
            var (resolved, missing) = VariableResolver.Resolve(s ?? "", vars, ctx.EnvironmentLookup);
            foreach (var x in missing) if (!unresolved.Contains(x)) unresolved.Add(x);
            return resolved;
        }

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var h in m.Headers)
            if (h.Enabled && !string.IsNullOrWhiteSpace(h.Name))
                headers.Add(new(R(h.Name.Trim()), R(h.Value ?? "")));
        switch (m.AuthType)
        {
            case "Bearer" when !string.IsNullOrWhiteSpace(m.AuthSecret):
                headers.Add(new("Authorization", "Bearer " + R(m.AuthSecret!.Trim())));
                break;
            case "Basic":
                headers.Add(new("Authorization", "Basic " +
                    Convert.ToBase64String(Encoding.UTF8.GetBytes($"{R(m.AuthUser ?? "")}:{R(m.AuthSecret ?? "")}"))));
                break;
        }
        string url = m.EffectiveUrl(R);
        string? method = MethodOf(m.Method, R);
        var (winAuth, awsAuth, hmacAuth) = SavedAuth.For(m, R, url, out var authProblem);
        if (authProblem is not null)
            return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, authProblem) }, url, null, null);
        string host = TokenService.HostOf(url);
        string? body = string.IsNullOrEmpty(m.Body) ? null : R(m.Body!);

        // Checked before anything is attached or sent: a saved request's secrets go where the
        // operator saved it to send them, whatever values the caller fills in.
        if (ctx.BaselineVariables is { } baselineOf)
        {
            var savedVars = baselineOf();
            string savedUrl = m.EffectiveUrl(t => VariableResolver.Resolve(t ?? "", savedVars).Result);
            if (RequestGuards.OriginChanged(savedUrl, url) is { } moved)
                return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, moved) }, url, null, null);
        }

        // Gated before the auto-token attach below, not just before the send: a captured token
        // must never even be offered to a host the gate refuses.
        if (ctx.AllowUrl?.Invoke(url) is { } refused)
            return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, refused) }, url, null, null);
        if (ctx.RefuseHostOverride && RequestGuards.HostHeaderMismatch(url, headers) is { } hostProblem)
            return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, hostProblem) }, url, null, null);

        if (!ctx.NoAutoToken && m.AuthType == "Auto" &&
            TokenService.AutoAttach(ctx.State, url, headers, out _) is { } used)
        {
            ctx.Note?.Invoke($"{path}: using captured token for {TokenService.HostOf(url)}");
            ctx.Debug?.Invoke($"{path}: auto token attached for {used.Origin} ({used.Source})");
        }

        if (unresolved.Count > 0 && preview is null)
        {
            var tokens = string.Join(", ", unresolved.Select(u => "{{" + u + "}}"));
            if (ctx.StrictVars)
                return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, $"unresolved variables: {tokens}") }, url, null, null);
            ctx.Note?.Invoke($"warning: unresolved variables: {tokens}");
        }
        if (method is null)
            return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, NoMethod(m.Method)) }, url, null, null);

        X509Certificate2? cert = ctx.DefaultCertificate;
        if (!string.IsNullOrEmpty(m.CertThumbprint))
        {
            cert = ctx.FindCertificate?.Invoke(m.CertThumbprint!);
            if (cert is null)
                return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, $"certificate {m.CertThumbprint} not found in the store") }, url, null, null);
        }

        // The saved request's own transport settings are the baseline; a command-line flag overrides
        // only what it names. An unusable combination fails this request the way a missing
        // certificate does — one bad request must not abort the suite.
        var baseline = m.Transport.ToOptions(m.IgnoreServerCert);
        var transport = ctx.TransportOverride is { } apply ? apply(baseline) : baseline;
        if (ApiClient.ValidateTransport(transport, url) is { } transportProblem)
            return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, transportProblem) }, url, null, null);

        // A CORS assertion asks how a page on its origin would see the answer, which needs the
        // request to come from that origin.
        if (AssertionEvaluator.CorsOrigin(rules, headers) is { } corsOrigin)
            headers.Add(new("Origin", corsOrigin));

        if (ctx.StandingHeaders.Count > 0)
        {
            var named = new HashSet<string>(headers.Select(h => h.Key), StringComparer.OrdinalIgnoreCase);
            foreach (var h in ctx.StandingHeaders)
                if (named.Add(h.Key)) headers.Add(h);
        }
        if (ctx.RefuseMethod?.Invoke(method, HmacOptions.Beside(headers, hmacAuth)) is { } methodRefused)
            return (new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, methodRefused) }, url, null, null);

        var request = new ApiRequest
        {
            Method = new HttpMethod(method),
            Url = url,
            Headers = headers,
            Body = m.IsMultipart ? null : body,
            Parts = m.IsMultipart
                ? m.EnabledParts().Select(p => p with { Name = R(p.Name), Value = p.Value is null ? null : R(p.Value) }).ToList()
                : null,
            ContentType = m.IsMultipart || body is null ? null : m.ContentType == "(none)" ? "" : m.ContentType,
            WindowsAuth = winAuth,
            AwsSigV4 = awsAuth,
            Hmac = hmacAuth,
            Timeout = TimeSpan.FromSeconds(m.TimeoutSeconds)
        };
        if (preview is not null)
        {
            var refusal = ApiClient.Refusal(request, transport);
            if (refusal is null) preview(new RequestPreview(request, cert, unresolved));
            return (new ApiResponse { Error = refusal }, url, null, null);
        }
        AssertionResult? preflightCheck = null;
        if (ctx.CorsPreflightOrigin is { } pfOrigin &&
            Uri.TryCreate(url, UriKind.Absolute, out var pfTarget) &&
            !(Uri.TryCreate(pfOrigin, UriKind.Absolute, out var pfOriginUri) && CorsProbe.SameOrigin(pfOriginUri, pfTarget)))
        {
            var corsHeaders = headers.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase)).ToList();
            if (!m.IsMultipart && body is not null && m.ContentType != "(none)" &&
                !corsHeaders.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)))
                corsHeaders.Add(new("Content-Type", m.ContentType));
            var corsReq = new CorsRequest(pfOrigin, method.ToUpperInvariant(), corsHeaders, ctx.CorsPreflightCredentials);
            if (CorsRules.PreflightReason(corsReq) is not null)
            {
                var pfResp = await ctx.Client.SendAsync(new ApiRequest
                {
                    Method = HttpMethod.Options,
                    Url = url,
                    Headers = CorsRules.PreflightHeaders(corsReq).ToList(),
                    Timeout = TimeSpan.FromSeconds(m.TimeoutSeconds)
                }, cert, transport with { FollowRedirects = false }, ctx.Predicates.For(host), cancellationToken: ct).ConfigureAwait(false);
                if (pfResp.Error is { } pfErr)
                    preflightCheck = new AssertionResult(false, $"CORS preflight for {pfOrigin}", "preflight error: " + pfErr.Message);
                else if (pfResp.StatusCode is >= 300 and < 400)
                    preflightCheck = new AssertionResult(false, $"CORS preflight for {pfOrigin}", $"redirect ({pfResp.StatusCode})");
                else
                {
                    var (pfProblems, _, _) = CorsRules.CheckPreflight(corsReq, pfResp.StatusCode ?? 0, pfResp.Headers);
                    preflightCheck = pfProblems.Count == 0
                        ? new AssertionResult(true, $"CORS preflight for {pfOrigin}", $"allowed ({pfResp.StatusCode})")
                        : new AssertionResult(false, $"CORS preflight for {pfOrigin}", pfProblems[0]);
                }
            }
        }

        // Attach any browser-captured session cookies for this origin, on top of the optional
        // shared --cookies jar (honors --no-auto-token and the workspace's AutoCookies switch).
        var effectiveJar = ctx.Cookies ?? CookieJarFile.NewContainer();
        if (!ctx.NoAutoToken) CookieService.SeedContainer(ctx.State, url, effectiveJar);
        // A pinned thumbprint for this host lets the request through even without the request's
        // own IgnoreServerCert bypass (which trusts anything and is untouched above).
        var response = await ctx.Client.SendAsync(request, cert,
            transport: transport,
            trustServerCertificate: ctx.Predicates.For(host),
            cookies: effectiveJar, cancellationToken: ct).ConfigureAwait(false);
        ctx.Sent?.Invoke(request, response);
        ctx.Debug?.Invoke($"{path}: " + (response.Error is null
            ? $"{response.StatusCode} · {response.Elapsed.TotalMilliseconds:F0} ms"
            : $"[{response.Error.Kind}] {response.Error.Message}"));
        if (response.Error is null && response.Connection?.ServerCertificateThumbprint is { } thumb &&
            TrustService.IsTrusted(ctx.State, host, thumb))
            ctx.Note?.Invoke($"{path}: trusting pinned certificate for {host}");
        if (response.Error is null && response.Connection?.RevocationStatus == RevocationStatus.Unknown)
            ctx.Note?.Invoke($"{path}: {RevocationCheck.UnknownNote}");
        if (response.Error is null && response.Connection is { ClientCertificateWithheld: true, ClientCertificateSubject: { } unsent })
            ctx.Note?.Invoke($"{path}: {ApiClient.CertificateWithheldMessage(unsent)}");
        har?.AddRange(HarWriter.FromExchangeWithRedirects(request, response, ctx.HarIncludeSecrets));
        // Each hop line already starts with two spaces, so the request path prefixes it the way the
        // other per-request notes on stderr do.
        if (ctx.ShowRedirects && response.Redirects.Count > 0)
            foreach (var line in RedirectReport.Lines(response.Redirects).Split('\n'))
                ctx.Note?.Invoke($"{path}:{line}");

        Dictionary<string, ApiResponse>? extraCors = null;
        string? sentOrigin = headers.LastOrDefault(h => h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase)).Value;
        bool isSafeMethod = method.Equals("GET", StringComparison.OrdinalIgnoreCase) || method.Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        if (response.Error is null && isSafeMethod &&
            AssertionEvaluator.ExtraCorsOrigins(rules, sentOrigin) is { Count: > 0 } extraOrigins)
        {
            extraCors = new Dictionary<string, ApiResponse>(StringComparer.Ordinal);
            foreach (var extraOrigin in extraOrigins)
            {
                var probeHeaders = headers.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                    .Append(new KeyValuePair<string, string>("Origin", extraOrigin)).ToList();
                var probeReq = new ApiRequest
                {
                    Method = new HttpMethod(method),
                    Url = url,
                    Headers = probeHeaders,
                    WindowsAuth = winAuth,
                    AwsSigV4 = awsAuth,
                    Hmac = hmacAuth,
                    Timeout = TimeSpan.FromSeconds(m.TimeoutSeconds)
                };
                extraCors[extraOrigin] = await ctx.Client.SendAsync(probeReq, cert, transport: transport,
                    trustServerCertificate: ctx.Predicates.For(host), cookies: effectiveJar, cancellationToken: ct).ConfigureAwait(false);
            }
        }
        return (response, url, preflightCheck, extraCors);
    }

    /// <summary>The snapshot to keep as this request's known-good baseline, or null when the body is too
    /// large to belong in state.json — a settings file is not a blob store, and a baseline nobody can
    /// load is worse than no baseline. <see cref="CollectionNode.RecordResult"/> already refuses
    /// anything that isn't a 2xx, so that check is not repeated here.</summary>
    private static ResponseSnapshot? KnownGoodSnapshot(ApiResponse response) =>
        response.Error is not null || response.Body.LongLength > MaxKnownGoodBody
            ? null
            : ResponseSnapshot.From(response);

    private const long MaxKnownGoodBody = 1024 * 1024;   // 1 MiB
}
