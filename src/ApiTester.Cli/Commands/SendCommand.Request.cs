using System.Net.Http;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// From the options to the request that goes out.
public static partial class SendCommand
{
    /// <summary>Multipart form parts: "name=value" (text) or "name=@path" (file, optionally ";type=&lt;ct&gt;"
    /// and ";filename=&lt;name&gt;").</summary>
    internal static void AddFormParts(List<MultipartPart> parts, IEnumerable<string> formSpecs)
    {
        foreach (var raw in formSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"-F expects name=value or name=@file, got '{raw}'.");
            string name = raw[..eq];
            string rest = raw[(eq + 1)..];
            if (rest.StartsWith('@'))
            {
                string spec = rest[1..];
                CurlForm? options = null;
                int semi = spec.IndexOf(";type=", StringComparison.OrdinalIgnoreCase);
                int named = spec.IndexOf(";filename=", StringComparison.OrdinalIgnoreCase);
                if (semi < 0 || (named >= 0 && named < semi)) semi = named;
                if (semi >= 0)
                {
                    try { options = CurlForm.FileOptions(spec[semi..], raw); }
                    catch (FormatException ex) { throw new CliUsageException(ex.Message); }
                    spec = spec[..semi];
                }
                if (!File.Exists(spec)) throw new CliDataException($"Form file not found: {spec}");
                parts.Add(new MultipartPart(name, null, spec, options?.ContentType, options?.FileName));
            }
            else parts.Add(new MultipartPart(name, rest, null));
        }
    }

    private sealed partial class Session
    {
        private void ReadBody()
        {
            parts = curl?.Parts ?? new List<MultipartPart>();
            AddFormParts(parts, formSpecs);
            // As in curl, -d @file reads the body from a file. A body that genuinely starts with '@'
            // goes in a file and is passed with --data-file, which never interprets its contents.
            // A file that is not UTF-8 text goes out as its exact bytes.
            var bodySource = (dataIsLiteral && data is not null ? new BodyFile(data, null) : BodyFile.FromDataOption(data))
                ?? (dataFile is null ? null : BodyFile.Read(dataFile, "--data-file"));
            body = bodySource?.Text;
            bodyBytes = bodySource?.Bytes ?? curl?.Bytes;
            if (urlencodeSpecs.Count > 0)
            {
                if (bodyBytes is not null)
                    throw new CliUsageException("--data-urlencode joins a text -d body; this one is binary.");
                string encoded = string.Join("&", urlencodeSpecs.Select(UrlEncodedPart));
                body = body is null ? encoded : body + "&" + encoded;
                contentType ??= "application/x-www-form-urlencoded";
            }
            if (bodyBytes is not null)
                services.Log.Debug($"body: {bodyBytes.Length} bytes of binary data, sent as they are ({{{{variables}}}} are not resolved in it)");
        }

        /// <summary>The workspace and its variables, filled into the assertions and the address.</summary>
        private void LoadVariables()
        {
            // An explicit --workspace that doesn't exist is an error — unless --capture is
            // creating it (a capture write starts from an empty workspace).
            if (workspace is not null && captureRules.Count == 0 && !WorkspaceStore.Exists(workspace))
                throw new CliDataException($"Workspace not found: {workspace}");

            // Skip loading/decrypting the workspace when nothing in this send reads or writes it.
            // When we only read tokens/cookies/trust/environments (no capture rules and no known-good
            // diff), only those parts are read, and only this request's secrets are decrypted.
            bool needsWorkspace = workspace is not null || envName is not null || captureRules.Count > 0 ||
                !noAutoToken || !insecure ||
                string.Equals(diffBaseline, "known-good", StringComparison.OrdinalIgnoreCase);
            lightLoad = needsWorkspace && captureRules.Count == 0 &&
                !string.Equals(diffBaseline, "known-good", StringComparison.OrdinalIgnoreCase);
            state = !needsWorkspace ? new AppState()
                      : lightLoad ? LoadWorkspaceLightOrEmpty(workspace, services, stderr)
                      : LoadWorkspaceOrEmpty(workspace, services, stderr);
            state.DecryptEnvironment(envName);
            vars = CliWorkspace.BuildVars(state, envName, varOverrides);

            assertRules = AssertionEvaluator.Resolve(assertRules, vars);
            if (untilRule is not null) untilRule = AssertionEvaluator.Resolve([untilRule], vars)[0];
            // It can never pass, so there is nothing to poll for.
            if (untilRule?.WithoutValue is { } untilMissing) throw new CliDataException($"--until: {untilMissing}.");

            checkValues?.Invoke(R);
            url = R(FillEncoded(url, R));
            if (querySpecs.Count > 0) url = RequestUrl.AppendQuery(url, ParseQuery(querySpecs).Select(kv => new KeyValuePair<string, string>(R(kv.Key), R(kv.Value))));
        }

        /// <summary>The text with its variables filled in; one without a value is kept for the warning.</summary>
        private string R(string s)
        {
            var (resolved, missing) = VariableResolver.Resolve(s ?? "", vars);
            foreach (var m in missing) if (!unresolved.Contains(m)) unresolved.Add(m);
            return resolved;
        }

        private void AddHeaders()
        {
            // A Content-Type typed with -H describes the body, as in curl; the HTTP stack only takes it
            // from the body itself, so it becomes the body's type (--content-type still wins). Without a
            // body it stays a header.
            if (curl is { NoContentType: true }) contentType = "";
            if (contentType is null && (body is not null || bodyBytes is not null || graphql is not null) &&
                headers.LastOrDefault(h => h.TrimStart().StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase)) is { } typed)
            {
                contentType = R(typed[(typed.IndexOf(':') + 1)..].Trim());
                headers = headers.Where(h => !h.TrimStart().StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase)).ToList();
            }
            if (corsOrigin is not null)
            {
                corsOrigin = CorsCommand.NormalizeOrigin(corsOrigin);
                if (!headers.Any(h => h.TrimStart().StartsWith("Origin:", StringComparison.OrdinalIgnoreCase)))
                    headerPairs.Add(new("Origin", corsOrigin));
            }
            // `--assert "cors <origin> …"` judges the answer for a page on that origin, so the request
            // comes from it.
            if (corsOrigin is null && !headers.Any(h => h.TrimStart().StartsWith("Origin:", StringComparison.OrdinalIgnoreCase)) &&
                AssertionEvaluator.CorsOrigin(assertRules, headerPairs) is { } assertedOrigin)
                headerPairs.Add(new("Origin", assertedOrigin));
            // As in curl, a User-Agent typed with -H wins over -A.
            if (userAgent is not null && !headers.Any(h => h.TrimStart().StartsWith("User-Agent:", StringComparison.OrdinalIgnoreCase)))
                headerPairs.Add(new("User-Agent", R(userAgent)));
            foreach (var raw in headers)
            {
                int colon = raw.IndexOf(':');
                if (colon <= 0) throw new CliUsageException($"Header must be \"Name: value\", got '{raw}'.");
                headerPairs.Add(new(R(raw[..colon].Trim()), R(raw[(colon + 1)..].Trim())));
            }
        }

        private void AddCookies()
        {
            // -b/--cookie: "name=value; …" as written, or a Netscape cookie file (curl's and browsers'
            // export format) whose cookies for this URL are sent.
            var cookieValues = new List<string>();
            foreach (var spec in cookieSpecs)
                // The file --cookie-jar names is read as a jar further down, and its cookies are sent from there.
                if (spec.Contains('=')) cookieValues.Add(R(spec));
                else if (cookieJarPath is null || !Path.GetFullPath(spec).Equals(Path.GetFullPath(cookieJarPath), StringComparison.OrdinalIgnoreCase))
                    cookieValues.Add(NetscapeCookies.HeaderFor(spec, R(url), stderr));
            cookieValues.RemoveAll(string.IsNullOrEmpty);
            if (cookieValues.Count > 0) headerPairs.Add(new("Cookie", string.Join("; ", cookieValues)));
        }

        private void AddRange()
        {
            if (continueAt is not null)
            {
                if (continueAt == "-") resumeFrom = File.Exists(outFile!) ? new FileInfo(outFile!).Length : 0;
                else if (!long.TryParse(continueAt, out resumeFrom) || resumeFrom < 0)
                    throw new CliUsageException($"-C/--continue-at expects a byte offset or -, got '{continueAt}'.");
                if (resumeFrom > 0) headerPairs.Add(new("Range", $"bytes={resumeFrom}-"));
            }
            if (rangeSpec is not null)
                headerPairs.Add(new("Range", rangeSpec.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase) ? rangeSpec : "bytes=" + rangeSpec));
        }

        private void AddAuthorization()
        {
            // As in curl, an Authorization typed with -H wins over --bearer and -u.
            typedAuthorization = headerPairs.Exists(IsAuthorization);
            if (bearer is not null && !typedAuthorization) headerPairs.Add(new("Authorization", "Bearer " + R(bearer)));
            if (digest)
            {
                string pair = R(basic!);
                int colon = pair.IndexOf(':');
                digestAuth = WindowsAuthOptions.ForDigest(colon < 0 ? pair : pair[..colon], colon < 0 ? "" : pair[(colon + 1)..]);
            }
            else if (sigv4 is not null)
                awsAuth = SigV4Options(sigv4, basic is null ? null : R(basic), url, services.Environment);
            else if (basic is not null && !typedAuthorization) headerPairs.Add(new("Authorization",
                "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(R(basic)))));
        }

        private void ReadHmac()
        {
            if (hmacSecret is not null)
            {
                var scheme = httpSignature?.ToLowerInvariant() switch
                {
                    null => HmacScheme.Template,
                    "rfc9421" or "9421" => HmacScheme.Rfc9421,
                    "cavage" => HmacScheme.Cavage,
                    _ => throw new CliUsageException($"--http-signature expects rfc9421 or cavage, got '{httpSignature}'.")
                };
                var settings = new HmacSettings
                {
                    Scheme = scheme,
                    Algorithm = hmacAlg ?? "sha256",
                    SecretEncoding = hmacSecretEncoding ?? "utf8",
                    StringToSign = hmacSign is null ? null : R(hmacSign),
                    Header = hmacHeader ?? "X-Signature: {signature}",
                    Encoding = hmacEncoding ?? "hex",
                    AlsoSend = hmacSet.ToList(),
                    Components = hmacComponents
                };
                hmacAuth = new HmacOptions(settings, R(hmacSecret), hmacKeyId is null ? null : R(hmacKeyId));
                if (hmacAuth.Problem() is { } hmacProblem) throw new CliUsageException(hmacProblem);
            }
        }

        private void AddProfileHeaders()
        {
            // These sign in through the Authorization header themselves: a profile's header or a stored token
            // in it would be judged in their place. A signature in another header goes beside a token.
            signsIn = digest || awsAuth is not null || windowsAuth || winUser is not null ||
                (hmacSecret is not null && (NamesAuthorization(hmacHeader) || hmacSet.Exists(NamesAuthorization)));
            // The profile's standing headers fill in behind whatever was typed: a name set here wins.
            if (services.Profile is { } sendProfile)
            {
                headerPairs = new List<KeyValuePair<string, string>>(sendProfile.WithStandingHeaders(headerPairs));
                if (signsIn && !typedAuthorization) headerPairs.RemoveAll(IsAuthorization);
            }
        }

        private void ResolveBody()
        {
            if (body is not null) body = R(FillEncoded(body, R));
            string? resolvedGraphql = null;
            if (graphql is not null)
            {
                resolvedGraphql = R(graphql);
                try { body = GraphQL.BuildBody(resolvedGraphql, string.IsNullOrWhiteSpace(gqlVars) ? null : R(gqlVars)); }
                catch (System.Text.Json.JsonException ex)
                { throw new CliDataException($"--gql-variables must be a JSON object: {ex.Message}"); }
            }
            if (services.SafeMode && (SafeModePolicy.DescribeHttpBlock(method, resolvedGraphql) ?? SafeModePolicy.DescribeHttpBlock("GET", HmacOptions.Beside(headerPairs, hmacAuth))) is { } safeBlock)
                throw new CliUsageException(safeBlock);
        }

        private void ReportUnresolved()
        {
            if (unresolved.Count > 0)
            {
                var tokens = string.Join(", ", unresolved.Select(u => "{{" + u + "}}"));
                if (strictVars) throw new CliDataException($"Unresolved variables: {tokens}");
                stderr.WriteLine($"warning: unresolved variables: {tokens}");
            }
        }

        private void ResolveTransport()
        {
            // Built once the URL is final, because whether a pinned address can be honoured depends on
            // whether *this* URL goes through a proxy. An unusable combination is a usage error here,
            // before any network contact, rather than a setting silently dropped on the floor.
            transport = transportOverrides.ApplyTo(new TransportOptions { IgnoreServerCertificateErrors = insecure });
            // One byte past the cap, so a body of exactly the cap is not mistaken for a bigger one.
            if (maxFilesize is { } fileCap) transport = transport with { MaxResponseBytes = fileCap + 1 };
            if (ApiClient.ValidateTransport(transport, url) is { } transportProblem)
                throw new CliUsageException(transportProblem);

            // A pinned thumbprint for this host lets the send through even without the blanket
            // --insecure bypass; --insecure (above) already trusts anything and is untouched.
            host = TokenService.HostOf(url);
            trustCert = c =>
                c is not null && TrustService.IsTrustedHere(state, host, c);
        }

        private void ResolveBaseline()
        {
            // Resolved after the URL is fully variable-resolved but before anything goes over the wire:
            // a baseline that doesn't exist has to fail the command without making a network call.
            diffOptions = diffBaseline is null ? null : new DiffOptions
            {
                IgnorePaths = diffIgnorePaths,
                // Added to the volatile defaults rather than replacing them: a user naming one noisy
                // header has said nothing about wanting Date and Set-Cookie compared from now on.
                IgnoreHeaders = diffIgnoreHeaders.Count == 0
                    ? DiffOptions.DefaultIgnoredHeaders
                    : DiffOptions.DefaultIgnoredHeaders.Concat(diffIgnoreHeaders).ToList(),
                CompareHeaderValues = true
            };
            baseline = diffBaseline is null ? null : DiffBaseline.Resolve(diffBaseline, method, url, state, vars, transport.FollowRedirects);
        }

        /// <summary>The token an earlier answer brought for this host, when nothing else signs in.</summary>
        private void AttachToken()
        {
            if (!noAutoToken) state.DecryptFor(url);
            if (lightLoad) CliWorkspace.ReportSecretWarnings(state, stderr);

            if (!noAutoToken && !signsIn)
            {
                var used = TokenService.AutoAttach(state, url, headerPairs, out var expired);
                if (used is not null)
                {
                    if (!quiet) stderr.WriteLine($"note: using captured token for {TokenService.HostOf(url)}");
                    services.Log.Debug($"auto token attached for {used.Origin} ({used.Source})");
                }
                else if (expired is not null && !quiet)
                {
                    stderr.WriteLine($"note: the captured token for {TokenService.HostOf(url)} has expired — sending without it");
                }
            }
        }

        private void BuildRequest()
        {
            request = new ApiRequest
            {
                Method = new HttpMethod(method.ToUpperInvariant()),
                Url = url,
                Headers = headerPairs,
                Body = body,
                BodyBytes = bodyBytes,
                Parts = parts.Count > 0
                    ? parts.Select(p => p with { Name = R(p.Name), Value = p.Value is null ? null : R(p.Value) }).ToList()
                    : null,
                ContentType = body is not null ? (contentType ?? "application/json")
                            : bodyBytes is not null ? (contentType ?? "application/octet-stream") : null,
                WindowsAuth = winUser is not null ? WindowsAuthOptions.FromCredentials(winUser, winPass)
                           : windowsAuth ? new WindowsAuthOptions(true)
                           : digestAuth,
                AwsSigV4 = awsAuth,
                Hmac = hmacAuth,
                Timeout = timeout,
                KeepMethodOnRedirect = curl is { MethodGiven: true },
                KeepBodyOnRedirect = curl is { IsUpload: true }
            };
            services.Log.Debug($"{request.Method} {MarkdownSecrets.RedactUrl(request.Url)}");
            foreach (var h in headerPairs)
                services.Log.Debug($"header: {h.Key}: {SecretHeaders.MaskValue(h.Key, h.Value)}");
            services.Log.Debug(cert is null ? "certificate: none" : $"certificate: {cert.Subject} ({cert.Thumbprint})");
            services.Log.Debug($"timeout: {timeout.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)} s · insecure: {insecure} · store: {store}");
            services.Log.Debug($"transport: {DescribeTransport(transport)}");
            foreach (var pin in transport.Resolve)
                services.Log.Debug($"resolve: {pin.Host}:{pin.Port} -> {pin.Address}");
        }

        private void LoadCookies()
        {
            // Attach any browser-captured session cookies for this origin (honors --no-auto-token
            // and the workspace's AutoCookies switch).
            if (!noAutoToken) CookieService.SeedContainer(state, url, cookieJar);
            if (cookieJarPath is not null)
            {
                try { services.Log.Debug($"cookie jar: loaded {CookieJarFile.Load(cookieJarPath, cookieJar, out jarWas)} cookie(s) from {cookieJarPath}"); }
                catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
            }
        }

        /// <summary>After every response of --watch and --all-ips: an interrupted run keeps what it was given.</summary>
        private bool SaveJar()
        {
            if (cookieJarPath is null) return true;
            try { CookieJarFile.SaveChanges(cookieJarPath, cookieJar, ref jarWas); return true; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeoutException)
            {
                stderr.WriteLine($"error: could not write --cookie-jar {cookieJarPath}: {ex.Message}");
                return false;
            }
        }
    }
}
