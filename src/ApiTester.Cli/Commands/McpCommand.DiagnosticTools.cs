using System.Diagnostics;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiTester.Cli.Mcp;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static partial class McpCommand
{
    /// <summary>What is wrong with a host, a certificate or a token.</summary>
    private sealed partial class Session
    {
        // ---- list_certificates ----
        private ToolDef ListCertificatesTool() => new("list_certificates",
            "List client certificates in the Windows store (subject, thumbprint, expiry).",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{"filter":{"type":"string"}}}"""u8)!,
            a =>
            {
                string? filter = Str(a, "filter");
                var certs = services.ListCertificates(includeLocalMachine)
                    .Where(c => filter is null ||
                                c.Subject.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                c.Issuer.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                                c.Thumbprint.Contains(filter, StringComparison.OrdinalIgnoreCase));
                return new ToolResult(CliJson.WriteCompact(w =>
                {
                    w.WriteStartObject();
                    w.WriteStartArray("certificates");
                    foreach (var c in certs)
                    {
                        w.WriteStartObject();
                        w.WriteString("subject", c.Subject);
                        w.WriteString("issuer", c.Issuer);
                        w.WriteString("thumbprint", c.Thumbprint);
                        w.WriteString("notAfter", c.NotAfter);
                        w.WriteBoolean("expired", c.IsExpired());
                        w.WriteBoolean("clientAuthEku", c.HasClientAuthEku);
                        w.WriteEndObject();
                    }
                    w.WriteEndArray();
                    w.WriteEndObject();
                }), false);
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"certificates":{"type":"array","items":{"type":"object","properties":{
                  "subject":{"type":"string"},"issuer":{"type":"string"},"thumbprint":{"type":"string"},
                  "notAfter":{"type":"string"},"expired":{"type":"boolean"},"clientAuthEku":{"type":"boolean"}}}}}}
                """u8)!
        };

        // ---- cors_check ----
        private ToolDef CorsCheckTool() => new("cors_check",
            "Check whether a browser page on `origin` (or `origins`) may make this request to an allowed host and read the response: sends the preflight a browser would (when one is needed) and the request itself with an Origin header, with the pinned certificate, and judges both against the CORS rules (including cross-site Set-Cookie, CORP/COEP/COOP, and Timing-Allow-Origin). Supports http(s):// and ws(s):// (WebSocket Origin / CSWSH checks), multi-origin × multi-method matrices, preflightOnly, preflightWithoutCert, diffUrl policy comparison, server config suggestions (`suggest`), and security auditing (`audit`).",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// or ws(s):// URL on an allowed host"},
                  "origin":{"type":"string","description":"The page's origin, e.g. https://app.example.com (optional when origins is given or audit is true)"},
                  "origins":{"type":"array","items":{"type":"string"},"description":"Multiple origins to check as a matrix"},
                  "method":{"type":"string","description":"The method the page's script uses (default GET)"},
                  "methods":{"type":"array","items":{"type":"string"},"description":"Multiple methods to check as a matrix"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"},"description":"Headers the script sets"},
                  "body":{"type":"string"},
                  "contentType":{"type":"string","description":"The body's type (default application/json when there is a body)"},
                  "credentials":{"type":"boolean","description":"The page sends cookies / credentials: 'include' (default false)"},
                  "sendActual":{"type":"boolean","description":"Also send the request itself for an unsafe method (default false)"},
                  "preflightOnly":{"type":"boolean","description":"Never send the request itself (default false)"},
                  "preflightWithoutCert":{"type":"boolean","description":"Send preflights without the client certificate, as Fetch does (default false)"},
                  "privateNetwork":{"type":"boolean","description":"Also check Private Network Access, for a public page calling a private address (default false)"},
                  "audit":{"type":"boolean","description":"Probe for misconfigurations instead (arbitrary origin, null, look-alikes, plain http, dev origins, missing Vary); only GET and OPTIONS are sent"},
                  "suggest":{"type":"string","description":"Include server CORS config fix for one framework (aspnet, nginx, express, spring, iis, apigateway, apim, yarp, cloudflare, caddy, traefik, apache, fastapi, go) or 'all'"},
                  "maxAge":{"type":"integer","description":"Preflight max-age seconds for suggest (default 600)"},
                  "diffUrl":{"type":"string","description":"Second allowed http(s):// URL to compare CORS policies against"}}}
                """u8)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (!Uri.TryCreate(url, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https" or "ws" or "wss"))
                    return Err("url must be an absolute http://, https://, ws:// or wss:// URL");
                bool webSocket = target.Scheme is "ws" or "wss";
                if ((webSocket ? StreamGate(url!) : Gate(url!)) is { } refused) return PolicyErr(refused);

                var origins = new List<string>();
                if (Str(a, "origin") is { } singleOrigin && !string.IsNullOrWhiteSpace(singleOrigin))
                {
                    try { origins.Add(CorsCommand.NormalizeOrigin(singleOrigin)); }
                    catch (CliUsageException ex) { return Err(ex.Message); }
                }
                if (a.TryGetProperty("origins", out var originsEl) && originsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in originsEl.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString())) continue;
                        try
                        {
                            var norm = CorsCommand.NormalizeOrigin(item.GetString()!);
                            if (!origins.Contains(norm, StringComparer.Ordinal)) origins.Add(norm);
                        }
                        catch (CliUsageException ex) { return Err(ex.Message); }
                    }
                }
                bool audit = a.TryGetProperty("audit", out var au) && au.ValueKind == JsonValueKind.True;
                if (!audit && origins.Count == 0) return Err("origin (or origins) is required unless audit is true");

                var methods = new List<string>();
                if (Str(a, "method") is { } singleMethod && !string.IsNullOrWhiteSpace(singleMethod))
                    methods.Add(singleMethod.ToUpperInvariant());
                if (a.TryGetProperty("methods", out var methodsEl) && methodsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in methodsEl.EnumerateArray())
                        if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                        {
                            var m = item.GetString()!.Trim().ToUpperInvariant();
                            if (!methods.Contains(m, StringComparer.Ordinal)) methods.Add(m);
                        }
                }
                if (methods.Count == 0) methods.Add("GET");
                foreach (var m in methods)
                    if (m.Length == 0 || m.Any(char.IsWhiteSpace)) return Err(MethodOption.Describe("method", m));

                var headerList = ObjPairs(a, "headers").ToList();
                if (dlp.CheckMethodOverride(headerList) is { } overrideBlock) return PolicyErr(overrideBlock);
                if (!webSocket && RequestGuards.HostHeaderMismatch(url!, headerList) is { } hostProblem) return Err(hostProblem);
                foreach (var h in headerList)
                    if (HeaderValues.Problem(h.Key, h.Value) is { } valueProblem) return Err(valueProblem);
                string? body = Str(a, "body");
                string? type = Str(a, "contentType");
                if (type is not null)
                {
                    headerList.RemoveAll(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase));
                    headerList.Add(new("Content-Type", type));
                }
                else if (body is not null && !headerList.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)))
                    headerList.Add(new("Content-Type", "application/json"));

                bool credentials = a.TryGetProperty("credentials", out var cr) && cr.ValueKind == JsonValueKind.True;
                bool sendActual = a.TryGetProperty("sendActual", out var sa) && sa.ValueKind == JsonValueKind.True;
                bool preflightOnly = a.TryGetProperty("preflightOnly", out var po) && po.ValueKind == JsonValueKind.True;
                if (sendActual && preflightOnly) return Err("sendActual and preflightOnly contradict each other");
                if ((services.SafeMode || dlp.ReadOnly) && sendActual)
                {
                    foreach (var m in methods)
                    {
                        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(m) is { } safeBlock)
                            return PolicyErr(safeBlock);
                        if (dlp.CheckHttpMethod(m) is { } roBlock)
                            return PolicyErr(roBlock);
                    }
                }
                bool preflightWithoutCert = a.TryGetProperty("preflightWithoutCert", out var pwc) && pwc.ValueKind == JsonValueKind.True;
                bool privateNetwork = a.TryGetProperty("privateNetwork", out var pn) && pn.ValueKind == JsonValueKind.True;
                string? suggestArg = Str(a, "suggest");
                string? suggestFor = null;
                bool wantSuggest = false;
                if (!string.IsNullOrWhiteSpace(suggestArg))
                {
                    wantSuggest = true;
                    if (!suggestArg.Equals("all", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!CorsSuggest.Frameworks.Contains(suggestArg, StringComparer.OrdinalIgnoreCase))
                            return Err($"suggest must be 'all' or one of {string.Join(", ", CorsSuggest.Frameworks)}");
                        suggestFor = suggestArg;
                    }
                }
                int maxAge = a.TryGetProperty("maxAge", out var ma) && ma.TryGetInt32(out var maVal) && maVal >= 0 ? maVal : 600;
                string? diffUrl = Str(a, "diffUrl");
                if (diffUrl is not null)
                {
                    if (webSocket || audit) return Err("diffUrl only applies to standard http(s) CORS checks");
                    if (!Uri.TryCreate(diffUrl, UriKind.Absolute, out var diffTarget) || diffTarget.Scheme is not ("http" or "https"))
                        return Err("diffUrl must be an absolute http:// or https:// URL");
                    if (Gate(diffUrl) is { } diffRefused) return PolicyErr(diffRefused);
                }

                var transport = McpTransport(new TransportOptions()) with { FollowRedirects = false };
                if (budget.DryRun)
                    return DryRunResult("cors_check", methods[0], url!, headerList, body, cert);

                if (webSocket)
                {
                    async Task<(bool, int?, string?)> ConnectWs(string o)
                    {
                        await using var session = new WebSocketSession();
                        var sent = headerList.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                            .Append(new KeyValuePair<string, string>("Origin", o)).ToList();
                        try
                        {
                            using var limit = CancellationTokenSource.CreateLinkedTokenSource(CallCt());
                            limit.CancelAfter(TimeSpan.FromSeconds(timeout));
                            await session.ConnectAsync(url!, cert, sent, transport.IgnoreServerCertificateErrors, transport, predicates.For(target.Host), limit.Token);
                            await session.CloseAsync(CancellationToken.None);
                            return (true, 101, null);
                        }
                        catch (Exception ex) when (ex is System.Net.WebSockets.WebSocketException or HttpRequestException or OperationCanceledException or InvalidOperationException)
                        {
                            return (false, session.HandshakeStatus, ex.Message);
                        }
                    }
                    var trustedWs = origins.FirstOrDefault(o => o != "null") is { } wsO
                        ? new Uri(wsO)
                        : new Uri((target.Scheme == "wss" ? "https://" : "http://") + target.Authority);
                    var probeList = audit ? CorsAudit.ProbesFor(trustedWs) : origins.Select(o => ("origin", o)).ToList();
                    var wsProbes = WebSocketOrigins.ProbeAsync(probeList, ConnectWs).GetAwaiter().GetResult();
                    var wsFindings = audit ? WebSocketOrigins.Grade(wsProbes) : null;
                    return new ToolResult(CorsCommand.WebSocketJson(MarkdownSecrets.RedactUrl(url!), wsProbes, wsFindings), false);
                }

                if (ApiClient.ValidateTransport(transport, url!) is { } transportProblem) return Err(transportProblem);
                // Every hop is checked against the allowlist too: a redirect must not walk the
                // certificate to a host the agent was never allowed to reach.
                Task<ApiResponse> CorsSend(ApiRequest r)
                {
                    bool isPreflight = r.Method == HttpMethod.Options && r.Headers.Any(h => h.Key.Equals("Access-Control-Request-Method", StringComparison.OrdinalIgnoreCase));
                    return CorsSendWith(r, preflightWithoutCert && isPreflight ? null : cert);
                }
                Task<ApiResponse> CorsSendNoCert(ApiRequest r) => CorsSendWith(r, null);
                async Task<ApiResponse> CorsSendWith(ApiRequest r, X509Certificate2? certificate)
                {
                    if (Gate(r.Url) is { } hopRefused)
                        return new ApiResponse { Error = new ApiError(ApiErrorKind.Unknown, hopRefused) };
                    var response = await services.Client.SendAsync(r, certificate, transport,
                        predicates.For(TokenService.HostOf(r.Url)), cancellationToken: CallCt());
                    Record(r, response);
                    return response;
                }

                if (audit)
                {
                    string baseOrigin = origins.FirstOrDefault(o => o != "null") ?? target.GetLeftPart(UriPartial.Authority);
                    bool includeDev = !CorsCommand.TargetIsPrivate(target);
                    Func<ApiRequest, Task<ApiResponse>>? auditNoCert = preflightWithoutCert ? CorsSendNoCert : null;
                    var auditResult = CorsAudit.RunAsync(url!, new Uri(baseOrigin), headerList, CorsSend,
                        TimeSpan.FromSeconds(timeout), includeDev, auditNoCert).GetAwaiter().GetResult();
                    string? suggestion = wantSuggest
                        ? CorsSuggest.For(new CorsNeeds(new[] { auditResult.BaseOrigin }, new[] { "GET" }, Array.Empty<string>(), Array.Empty<string>(), true, false), suggestFor, maxAge)
                        : null;
                    return new ToolResult(CorsCommand.AuditJson(auditResult, MarkdownSecrets.RedactUrl(url!), suggestion), false);
                }

                bool? actualMode = preflightOnly ? false : sendActual ? true : null;
                if (diffUrl is not null)
                {
                    var allDiffs = new List<CorsDiffEntry>();
                    foreach (var o in origins)
                        foreach (var m in methods)
                        {
                            var req = new CorsRequest(o, m, headerList, credentials) { PrivateNetwork = privateNetwork };
                            var left = CorsProbe.RunAsync(url!, req, body, type, actualMode, CorsSend, TimeSpan.FromSeconds(timeout)).GetAwaiter().GetResult();
                            var right = CorsProbe.RunAsync(diffUrl, req, body, type, actualMode, CorsSend, TimeSpan.FromSeconds(timeout)).GetAwaiter().GetResult();
                            allDiffs.AddRange(CorsDiff.Compare(req, left, right));
                        }
                    return new ToolResult(CorsCommand.DiffJson(MarkdownSecrets.RedactUrl(url!), MarkdownSecrets.RedactUrl(diffUrl), allDiffs), false);
                }

                var matrix = new List<(CorsRequest Req, CorsProbeResult Res)>();
                foreach (var o in origins)
                    foreach (var m in methods)
                    {
                        var corsRequest = new CorsRequest(o, m, headerList, credentials) { PrivateNetwork = privateNetwork };
                        var result = CorsProbe.RunAsync(url!, corsRequest, body, type, actualMode,
                            CorsSend, TimeSpan.FromSeconds(timeout)).GetAwaiter().GetResult();
                        matrix.Add((corsRequest, result));
                    }
                string? suggestText = wantSuggest
                    ? CorsSuggest.For(CorsNeeds.From(matrix.Select(x => (x.Req, (CorsProbeResult?)x.Res))), suggestFor, maxAge)
                    : null;
                if (matrix.Count == 1)
                    return new ToolResult(CorsCommand.Json(matrix[0].Res, matrix[0].Req, MarkdownSecrets.RedactUrl(url!), suggestText), false);
                return new ToolResult(CorsCommand.MatrixJson(matrix.Select(x => (x.Req, x.Res)), MarkdownSecrets.RedactUrl(url!), suggestText), false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };

        // ---- self_test ----
        private ToolDef SelfTestTool() => new("self_test",
            "Prove the mutual-TLS path end to end against a built-in loopback server.",
            JsonNode.Parse("""{"type":"object","additionalProperties":false,"properties":{}}"""u8)!,
            _ =>
            {
                if (budget.DryRun)
                    return DryRunResult("self_test", "TLS", "https://127.0.0.1/", null, null, cert);
                var result = new SelfTestRunner().RunAsync().GetAwaiter().GetResult();
                return new ToolResult(CliJson.Passed(result.Passed, result.Detail, indented: false), false);
            })
        {
            Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false),
            OutputSchema = JsonNode.Parse("""
                {"type":"object","properties":{"passed":{"type":"boolean"},"detail":{"type":"string"}}}
                """u8)!
        };

        // ---- doctor ----
        private ToolDef DoctorTool() => new("doctor",
            "Diagnose an mTLS/TLS connection stage by stage (URL, DNS, proxy, TCP, CONNECT tunnel, TLS handshake + server-accepted CAs, HTTP) for an allowed URL.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"https:// or http:// URL on an allowed host"},
                  "checkRevocation":{"type":"boolean","description":"Run online OCSP/CRL revocation check (default false)"}}}
                """u8)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (Gate(url!) is { } refused) return PolicyErr(refused);
                if (budget.DryRun)
                    return DryRunResult("doctor", "GET", url!, null, null, cert);
                notifier?.Progress(0, 3, "Validating target and local store");
                var opts = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                if (a.TryGetProperty("checkRevocation", out var revEl) && revEl.ValueKind == JsonValueKind.True && opts.Revocation == RevocationMode.None)
                    opts = opts with { Revocation = RevocationMode.Online };
                if (ApiClient.ValidateTransport(opts, url!) is { } transportProblem) return Err(transportProblem);
                var storeCerts = new List<X509Certificate2>();
                try
                {
                    foreach (var ci in services.ListCertificates(includeLocalMachine))
                        if (services.FindCertificate(ci.Thumbprint) is { } found) storeCerts.Add(found);
                }
                catch { }
                notifier?.Progress(1, 3, "Running URL, proxy, DNS, TCP, TLS, and HTTP stages");
                var report = ConnectionDoctor.RunAsync(url!, cert, storeCerts, opts, probe: null, CallCt(),
                    trustServerCertificate: predicates.For(TokenService.HostOf(url!))).GetAwaiter().GetResult();
                notifier?.Progress(3, 3, "Doctor complete");
                return new ToolResult(DoctorCommand.ToJson(report), !report.Ok);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- inspect_cert ----
        private ToolDef InspectCertTool() => new("inspect_cert",
            "Inspect full X.509 certificate details (SANs, EKUs, key algorithm/size, CNG/hardware provider, expiry, chain) for a store certificate by thumbprint or subject.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["query"],"properties":{
                  "query":{"type":"string","description":"Certificate thumbprint or subject substring"},
                  "checkRevocation":{"type":"boolean"}}}
                """u8)!,
            a =>
            {
                string? query = Str(a, "query");
                if (string.IsNullOrWhiteSpace(query)) return Err("query is required");
                try
                {
                    var picked = CertPicker.Resolve(services.ListCertificates(includeLocalMachine), query!, TextWriter.Null);
                    bool checkRev = a.TryGetProperty("checkRevocation", out var revEl) && revEl.ValueKind == JsonValueKind.True;
                    if (budget.DryRun && checkRev)
                        return DryRunResult("inspect_cert", "OCSP/CRL", $"revocation://{picked.Certificate.Thumbprint}", null, null, picked.Certificate);
                    var details = CertificateInspector.Inspect(picked.Certificate, checkRev);
                    return new ToolResult(ReportWriter.Write(details, ReportJson.Certificate), false);
                }
                catch (CliDataException ex) { return Err(ex.Message); }
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- inspect_token ----
        private ToolDef InspectTokenTool() => new("inspect_token",
            "Decode a JWT offline (header, claims, scopes, roles, issuer, audience, expiry) without verifying its signature or contacting any external service. Pass a JWT string or a stored workspace origin.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["token"],"properties":{
                  "token":{"type":"string","description":"Raw JWT string (optional Bearer prefix) or workspace origin URL"}}}
                """u8)!,
            a =>
            {
                string? raw = Str(a, "token");
                if (string.IsNullOrWhiteSpace(raw)) return Err("token is required");
                string toParse = raw!;
                if (!JwtInspector.LooksLikeJwt(toParse))
                {
                    string? wanted = TokenService.OriginOf(toParse);
                    var found = state.SessionTokens.FirstOrDefault(t =>
                        (wanted is not null && t.Origin.Equals(wanted, StringComparison.OrdinalIgnoreCase)) ||
                        t.Origin.Contains(toParse, StringComparison.OrdinalIgnoreCase));
                    if (found is null) return Err($"Not a JWT and no captured token matches '{toParse}'.");
                    toParse = found.Token;
                }
                if (!JwtInspector.TryParse(toParse, out var info, out var err))
                    return Err(err ?? "Could not parse JWT.");
                return new ToolResult(ReportWriter.Write(info!, ReportJson.Jwt), false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- inspect_auth ----
        private ToolDef InspectAuthTool() => new("inspect_auth",
            "Decode an authentication token or PKI artifact completely offline (JWT, SAML 2.0 XML/Base64/Deflate, ASN.1 BER/DER/PEM X.509/CRL/OCSP, SPNEGO/NTLM with NTLMv2 hashes redacted, or OIDC discovery JSON). Accepts inline text only; never reads host files.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["value"],"properties":{
                  "value":{"type":"string","description":"Inline token, Base64, PEM, XML, or OIDC JSON string"},
                  "type":{"type":"string","description":"auto (default), jwt, saml, asn1, x509, crl, ocsp, spnego, ntlm, or oidc"}}}
                """u8)!,
            a =>
            {
                string? value = Str(a, "value");
                if (string.IsNullOrWhiteSpace(value)) return Err("value is required");
                if (value!.Length > 2 * 1024 * 1024) return Err("value exceeds the 2 MiB inline inspection limit");
                string type = Str(a, "type") ?? "auto";
                try
                {
                    var res = AuthTokenInspector.InspectText(value, type);
                    return new ToolResult(AuthTokenInspector.SerializeJson(res), false);
                }
                catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidDataException or System.Security.Cryptography.CryptographicException)
                {
                    return Err(ex.Message);
                }
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: false) };

        // ---- cert_health ----
        private ToolDef CertHealthTool() => new("cert_health",
            "Audit local store client certificates and optional allowed https:// target endpoints for expiry windows, trust/pin validation, and optional revocation. Targets must be inline https:// URLs on allowed hosts (max 50; file references are not permitted).",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"properties":{
                  "targets":{"type":"array","items":{"type":"string"},"description":"Optional https:// URLs on allowed hosts (max 50)"},
                  "warnDays":{"type":"integer","description":"Warning threshold in days (default 30)"},
                  "failDays":{"type":"integer","description":"Failure threshold in days (default 14)"},
                  "checkRevocation":{"type":"boolean","description":"Run online OCSP/CRL revocation check (default false)"}}}
                """u8)!,
            a =>
            {
                var targets = new List<string>();
                if (a.TryGetProperty("targets", out var tEl) && tEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in tEl.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String) continue;
                        string raw = (item.GetString() ?? "").Trim();
                        if (raw.Length == 0) continue;
                        if (raw.StartsWith('@')) return Err("cert_health targets cannot reference host files (@file)");
                        if (!Uri.TryCreate(raw, UriKind.Absolute, out var u) || !u.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
                            return Err($"cert_health target '{raw}' must be an absolute https:// URL");
                        if (Gate(raw) is { } refused) return PolicyErr(refused);
                        targets.Add(raw);
                    }
                }
                if (targets.Count > 50) return Err("cert_health accepts at most 50 target URLs per call");
                int warnDays = a.TryGetProperty("warnDays", out var wd) && wd.TryGetInt32(out int wdv) && wdv >= 0 ? wdv : 30;
                int failDays = a.TryGetProperty("failDays", out var fd) && fd.TryGetInt32(out int fdv) && fdv >= 0 ? fdv : 14;
                bool checkRev = a.TryGetProperty("checkRevocation", out var cr) && cr.ValueKind == JsonValueKind.True;
                if (budget.DryRun && (targets.Count > 0 || checkRev))
                    return DryRunResult("cert_health", targets.Count > 0 ? "TLS" : "OCSP/CRL", targets.Count > 0 ? targets[0] : "revocation://local-store", null, null, cert);

                var storeCerts = services.ListCertificates(includeLocalMachine);
                var opts = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure });
                var report = CertHealthRadar.RunAsync(
                    storeCerts, targets, opts, predicates, cert, checkRev,
                    warnDays, failDays, concurrency: 8, timeout: TimeSpan.FromSeconds(timeout), ct: CallCt())
                    .GetAwaiter().GetResult();
                return new ToolResult(CertHealthRadar.SerializeJson(report), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true) };

        // ---- security_audit ----
        private ToolDef SecurityAuditTool() => new("security_audit",
            "Audit an allowed endpoint for TLS/mTLS posture, certificate expiry, security headers (HSTS/CSP/XCTO), CORS, and optional Post-Quantum X25519MLKEM768 support. Active probes and mutating methods are blocked under --read-only / --safe-mode.",
            JsonNode.Parse("""
                {"type":"object","additionalProperties":false,"required":["url"],"properties":{
                  "url":{"type":"string","description":"Absolute http(s):// URL on an allowed host"},
                  "method":{"type":"string","description":"HTTP method (default GET)"},
                  "headers":{"type":"object","additionalProperties":{"type":"string"}},
                  "origin":{"type":"string","description":"Optional Origin header to probe CORS reflection"},
                  "certWarnDays":{"type":"integer","description":"Flag server certs expiring within N days (default 30)"},
                  "probePq":{"type":"boolean","description":"Probe TLS 1.3 Post-Quantum X25519MLKEM768 support (blocked in --read-only / --safe-mode; default false)"},
                  "skipLegacyTlsProbe":{"type":"boolean","description":"Skip legacy TLS 1.0/1.1 probe (default false)"}}}
                """u8)!,
            a =>
            {
                string? url = Str(a, "url");
                if (string.IsNullOrWhiteSpace(url)) return Err("url is required");
                if (!Uri.TryCreate(url, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
                    return Err("url must be an absolute http:// or https:// URL");
                if (Gate(url!) is { } refused) return PolicyErr(refused);

                string method = (Str(a, "method") ?? "GET").Trim().ToUpperInvariant();
                if (services.SafeMode && SafeModePolicy.DescribeHttpBlock(method) is { } safeBlock)
                    return PolicyErr(safeBlock);
                if (dlp.CheckHttpMethod(method) is { } roBlock)
                    return PolicyErr(roBlock);

                bool probePq = a.TryGetProperty("probePq", out var pqEl) && pqEl.ValueKind == JsonValueKind.True;
                if (probePq)
                {
                    if (services.SafeMode) return PolicyErr(SafeModePolicy.DescribeBlockedAction("security_audit probePq"));
                    if (dlp.CheckAction("security_audit probePq") is { } pqBlock) return PolicyErr(pqBlock);
                }

                bool skipLegacy = a.TryGetProperty("skipLegacyTlsProbe", out var slEl) && slEl.ValueKind == JsonValueKind.True;
                int warnDays = a.TryGetProperty("certWarnDays", out var wdEl) && wdEl.TryGetInt32(out int wv) && wv >= 0 ? wv : 30;
                string? origin = Str(a, "origin");
                if (origin is not null && HeaderValues.Problem("Origin", origin) is { } originProb)
                    return Err(originProb);

                var headerList = ObjPairs(a, "headers").ToList();
                if (dlp.CheckMethodOverride(headerList) is { } overrideBlock) return PolicyErr(overrideBlock);
                if (RequestGuards.HostHeaderMismatch(url!, headerList) is { } hostProb) return Err(hostProb);
                foreach (var h in headerList)
                    if (HeaderValues.Problem(h.Key, h.Value) is { } valProb) return Err(valProb);

                if (budget.DryRun)
                    return DryRunResult("security_audit", method, url!, headerList, null, cert);

                notifier?.Progress(0, 3, "Starting security audit");
                var req = new ApiRequest { Method = new HttpMethod(method), Url = url!, Headers = headerList, Timeout = TimeSpan.FromSeconds(timeout) };
                var transport = McpTransport(new TransportOptions { IgnoreServerCertificateErrors = insecure, Retries = 0 });
                var auditOpts = new SecurityAuditOptions(
                    Origin: origin,
                    BearerToken: null,
                    ProbeJwtBypass: false,
                    SwapBearerToken: null,
                    SwapClientCert: null,
                    CertExpiryWarnDays: warnDays,
                    ProbeLegacyTls: !skipLegacy && !services.SafeMode && !dlp.ReadOnly,
                    ProbePostQuantum: probePq && !services.SafeMode && !dlp.ReadOnly,
                    SafeMode: services.SafeMode || dlp.ReadOnly);
                notifier?.Progress(1, 3, "Auditing TLS, headers, and posture");
                var report = SecurityAudit.RunAsync(services.Client, req, cert, transport, auditOpts, predicates.For(target.Host), CallCt())
                    .GetAwaiter().GetResult();
                notifier?.Progress(3, 3, "Security audit complete");
                return new ToolResult(SecurityAudit.SerializeJson(report), IsError: false);
            })
        { Annotations = new ToolAnnotations(ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true) };
    }
}
