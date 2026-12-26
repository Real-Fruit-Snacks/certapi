using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class TokenCommand
{
    public static string Help => HelpText.For("token");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        var grant = ParseGrant(args.Value("--grant"));
        string? tokenUrl = args.Value("--token-url");
        string? clientId = args.Value("--client-id");
        string? clientSecret = args.Value("--client-secret");
        string? clientAuthRaw = args.Value("--client-auth");
        var clientAuth = clientAuthRaw?.Trim().ToLowerInvariant() switch
        {
            null or "body" or "client_secret_post" => OAuthClientAuth.Body,
            "basic" or "client_secret_basic" => OAuthClientAuth.Basic,
            "basic-raw" => OAuthClientAuth.BasicRaw,
            "private_key_jwt" or "jwt" => OAuthClientAuth.PrivateKeyJwt,
            "tls_client_auth" or "self_signed_tls_client_auth" or "mtls" => OAuthClientAuth.TlsClientAuth,
            var other => throw new CliUsageException($"--client-auth is body, basic, basic-raw, private_key_jwt or tls_client_auth, got '{other}'.")
        };
        string? assertionAud = args.Value("--assertion-aud");
        string? authorizeUrl = args.Value("--authorize-url");
        string? redirectPortRaw = args.Value("--redirect-port");
        bool noBrowser = args.Flag("--no-browser");
        string? scope = args.Value("--scope");
        string? username = args.Value("--username");
        string? password = args.Value("--password");
        string? refreshToken = args.Value("--refresh-token");
        var paramSpecs = args.Values("--param");
        bool save = args.Flag("--save");
        var forUrls = args.Values("--for");
        string? workspace = args.Value("--workspace") ?? services.Profile?.Workspace;
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        bool json = args.Flag("--json");
        bool quiet = args.Flag("-q", "--quiet");
        string? deviceUrl = args.Value("--device-url");
        string? pkcs11Module = args.Value("--pkcs11-module");
        string? pkcs11SlotRaw = args.Value("--pkcs11-slot");
        string? pkcs11Label = args.Value("--pkcs11-label");
        string? pkcs11Pin = pkcs11Module is not null
            ? (args.Value("--cert-pin") ?? services.Environment(SmartCardPin.EnvironmentVariable))
            : null;
        var transport = TransportFlags.ParseStreamSubset(args, insecure, environment: null, services.Profile);
        // When --pkcs11-module is given, only check explicit CLI cert flags (never let a config
        // profile's default Cert/CertFile collide with an explicit --pkcs11-module choice).
        System.Security.Cryptography.X509Certificates.X509Certificate2? cert = null;
        if (string.IsNullOrWhiteSpace(pkcs11Module))
        {
            cert = CliCert.Resolve(args, store, services, stderr);
        }
        else if (args.Value("--cert") is not null || args.Value("--cert-file") is not null || args.Value("-E") is not null)
        {
            throw new CliUsageException("--pkcs11-module cannot be combined with --cert, --cert-file, or -E.");
        }

        var positionals = args.Positionals();
        if (positionals.Count >= 1 && positionals[0].Equals("inspect", StringComparison.OrdinalIgnoreCase))
        {
            if (pkcs11Module is not null || pkcs11SlotRaw is not null || pkcs11Label is not null)
                throw new CliUsageException("--pkcs11-* options do not apply to 'token inspect'.");
            return RunInspect(positionals, workspace, json, stdout, stderr, services);
        }
        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("token (OAuth token POST / workspace mutation)"));

        if (positionals.Count != 0)
            throw new CliUsageException("token takes no positional arguments — pass the endpoint with --token-url.\n" + Help);
        if (string.IsNullOrWhiteSpace(tokenUrl)) throw new CliUsageException("--token-url is required.");

        // Per-grant required fields.
        switch (grant)
        {
            case OAuthGrant.Password when string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password):
                throw new CliUsageException("the password grant needs --username and --password.");
            case OAuthGrant.RefreshToken when string.IsNullOrEmpty(refreshToken):
                throw new CliUsageException("the refresh grant needs --refresh-token.");
            case OAuthGrant.DeviceCode when string.IsNullOrWhiteSpace(deviceUrl) || string.IsNullOrEmpty(clientId):
                throw new CliUsageException("the device grant needs --device-url and --client-id.");
            case OAuthGrant.AuthorizationCode when string.IsNullOrWhiteSpace(authorizeUrl) || string.IsNullOrEmpty(clientId):
                throw new CliUsageException("the code grant needs --authorize-url and --client-id.");
        }
        ulong? pkcs11Slot = null;
        if ((pkcs11SlotRaw is not null || pkcs11Label is not null) && string.IsNullOrWhiteSpace(pkcs11Module))
            throw new CliUsageException("--pkcs11-slot and --pkcs11-label require --pkcs11-module <path>.");
        if (!string.IsNullOrWhiteSpace(pkcs11Module))
        {
            if (pkcs11SlotRaw is not null)
            {
                if (!ulong.TryParse(pkcs11SlotRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out ulong parsedSlot))
                    throw new CliUsageException($"--pkcs11-slot expects a non-negative integer, got '{pkcs11SlotRaw}'.");
                pkcs11Slot = parsedSlot;
            }
            if (clientAuth != OAuthClientAuth.PrivateKeyJwt)
                throw new CliUsageException(
                    "--pkcs11-module signs RFC 7523 assertions and requires --client-auth private_key_jwt. " +
                    "For mTLS tls_client_auth on Windows, SChannel uses a CNG KSP store certificate (--cert + --cert-pin).");
            if (grant == OAuthGrant.DeviceCode)
                throw new CliUsageException("--pkcs11-module is not supported with --grant device.");
        }

        if (clientAuth is OAuthClientAuth.PrivateKeyJwt or OAuthClientAuth.TlsClientAuth)
        {
            if (cert is null && string.IsNullOrWhiteSpace(pkcs11Module))
            {
                string hint = clientAuth == OAuthClientAuth.PrivateKeyJwt
                    ? "give --cert, --cert-file, or --pkcs11-module."
                    : "give --cert or --cert-file.";
                throw new CliUsageException($"--client-auth {clientAuthRaw ?? clientAuth.ToString()} needs the client certificate: {hint}");
            }
            if (string.IsNullOrEmpty(clientId)) throw new CliUsageException("--client-auth private_key_jwt and tls_client_auth need --client-id.");
            if (clientSecret is not null) throw new CliUsageException("--client-secret has no place with a certificate client: the certificate is the credential.");
        }
        if (assertionAud is not null && clientAuth != OAuthClientAuth.PrivateKeyJwt)
            throw new CliUsageException("--assertion-aud only applies with --client-auth private_key_jwt.");
        int redirectPort = 0;
        if (redirectPortRaw is not null && (!int.TryParse(redirectPortRaw, out redirectPort) || redirectPort is < 1 or > 65535))
            throw new CliUsageException($"--redirect-port expects a port number, got '{redirectPortRaw}'.");
        if ((authorizeUrl is not null || redirectPortRaw is not null || noBrowser) && grant != OAuthGrant.AuthorizationCode)
            throw new CliUsageException("--authorize-url, --redirect-port and --no-browser are for --grant code.");
        if (!save && forUrls.Count > 0)
            throw new CliUsageException("--for names the API a saved token is for: it needs --save.");
        if (save && forUrls.Count == 0)
            throw new CliUsageException("--save needs at least one --for <api-url> so the token can be scoped to an origin.");
        // Checked before anything is asked of the server: a token that then cannot be kept may be the
        // only one a one-time code or refresh token gives.
        if (save && forUrls.FirstOrDefault(url => TokenService.OriginOf(url) is null) is { } notAUrl)
            throw new CliUsageException($"--for expects an http(s) URL such as https://api.example.com, got '{notAUrl}'.");

        var extra = new List<KeyValuePair<string, string>>();
        foreach (var raw in paramSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"--param expects k=v, got '{raw}'.");
            extra.Add(new(raw[..eq], raw[(eq + 1)..]));
        }

        var request = new OAuthRequest
        {
            Grant = grant,
            TokenEndpoint = tokenUrl,
            DeviceAuthorizationEndpoint = deviceUrl,
            ClientId = clientId,
            ClientSecret = clientSecret,
            ClientAuth = clientAuth,
            Scope = scope,
            Username = username,
            Password = password,
            RefreshToken = refreshToken,
            ExtraParams = extra.Count > 0 ? extra : null,
            AssertionAudience = assertionAud
        };

        // Pins come from the same state file --save writes to; read here so an internal auth
        // server pinned with `trust add` is reachable without --insecure, like everywhere else.
        // --save may be about to CREATE the named workspace, and a file that does not exist yet
        // has no pins in it — that must stay exit 0, not become a data error.
        var trustState = workspace is not null && !WorkspaceStore.Exists(workspace)
            ? new AppState()
            : CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trust = c =>
            c is not null && TrustService.IsTrustedHere(trustState, TokenService.HostOf(tokenUrl), c);

        using var pkcs11 = string.IsNullOrWhiteSpace(pkcs11Module)
            ? null
            : OpenPkcs11(pkcs11Module, pkcs11Slot, pkcs11Label, pkcs11Pin);
        var effectiveCert = pkcs11?.PublicCertificate ?? cert;

        services.Log.Debug($"OAuth {grant} → {MarkdownSecrets.RedactUrl(tokenUrl)} · client {clientId ?? "—"} · auth {clientAuth} · cert {(effectiveCert is null ? "none" : effectiveCert.Subject)}");
        if (!quiet) stderr.WriteLine($"requesting a token ({GrantLabel(grant)}) from {MarkdownSecrets.RedactUrl(tokenUrl)} …");

        if (grant == OAuthGrant.AuthorizationCode)
        {
            // PKCE (S256) and a state value; the redirect is caught on loopback, the only redirect a
            // command line can receive, and a state that does not match is refused.
            int port = redirectPort != 0 ? redirectPort : OAuthRedirect.FreeLoopbackPort();
            string redirectUri = $"http://127.0.0.1:{port}/";
            string verifier = OAuthAuthorization.CreateCodeVerifier();
            string state = OAuthAuthorization.CreateState();
            string signIn = OAuthAuthorization.BuildAuthorizationUrl(authorizeUrl!, clientId!, redirectUri, scope, state,
                OAuthAuthorization.CodeChallenge(verifier));
            var waiting = OAuthRedirect.WaitForCodeAsync(port, services.Cancel);
            if (noBrowser) stderr.WriteLine($"To sign in, open: {signIn}");
            else
            {
                stderr.WriteLine($"opening the browser to sign in (redirect {redirectUri}) …");
                try { services.OpenFile(signIn); }
                catch (Exception ex) { stderr.WriteLine($"could not open the browser ({ex.Message}); open this instead: {signIn}"); }
            }
            OAuthRedirectResult redirect;
            try { redirect = waiting.GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { stderr.WriteLine("cancelled."); return ExitCodes.Failure; }
            if (redirect.Error is not null)
            {
                stderr.WriteLine($"error: sign-in failed: {redirect.Error}{(redirect.ErrorDescription is { } d ? ": " + d : "")}");
                return ExitCodes.Failure;
            }
            if (redirect.State != state)
            {
                stderr.WriteLine("error: the redirect's state does not match this sign-in; nothing was exchanged.");
                return ExitCodes.Failure;
            }
            request = request with { Code = redirect.Code, RedirectUri = redirectUri, CodeVerifier = verifier };
        }

        var result = grant == OAuthGrant.DeviceCode
            ? OAuthClient.RequestDeviceTokenAsync(request,
                // The prompt is the flow: it goes to stderr even under -q, or the user could
                // never approve anything.
                prompt => stderr.WriteLine(prompt.VerificationUriComplete is { } complete
                    ? $"To sign in, visit: {complete}  (code {prompt.UserCode}, expires in {prompt.ExpiresInSeconds}s)"
                    : $"To sign in, visit {prompt.VerificationUri} and enter code: {prompt.UserCode}  (expires in {prompt.ExpiresInSeconds}s)"),
                effectiveCert, insecure, transport, trust, delay: null, services.Cancel)
                .GetAwaiter().GetResult()
            : OAuthClient.RequestTokenAsync(request, effectiveCert, insecure, transport, trust, services.Cancel, pkcs11?.Signer)
                .GetAwaiter().GetResult();

        if (!result.Success)
        {
            stderr.WriteLine("error: " + result.FailureMessage);
            if (clientAuth == OAuthClientAuth.Basic && OAuthClient.FormEncoded(clientId + clientSecret) != clientId + clientSecret)
                stderr.WriteLine("note: basic encodes the special characters of the client id and secret, as RFC 6749 asks. A server that takes them as they are needs --client-auth basic-raw.");
            services.Log.Debug("token endpoint response: " + MarkdownSecrets.RedactBody(result.RawResponse ?? "", "application/json"));
            return ExitCodes.Failure;
        }

        if (!quiet)
        {
            string exp = result.ExpiresInSeconds is { } s ? $", expires in {s / 60} min" : "";
            stderr.WriteLine($"got an access token ({result.TokenType ?? "Bearer"}{exp})" +
                             (result.RefreshToken is not null ? " with a refresh token" : ""));
            // RFC 8705 §3: a token bound to the certificate only works when sent with it.
            if (effectiveCert is not null && ClientAssertion.BoundTo(result.AccessToken!, effectiveCert) is { } bound)
                stderr.WriteLine(bound
                    ? "the token is bound to this certificate (cnf x5t#S256): send it with the same --cert"
                    : "warning: the token is bound to a different certificate than --cert");
        }

        bool saved = !save || SaveToken(result, forUrls, workspace, services, stderr);

        if (json)
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("access_token", result.AccessToken);
                CliJson.WriteNullableString(w, "token_type", result.TokenType);
                CliJson.WriteNullableString(w, "refresh_token", result.RefreshToken);
                CliJson.WriteNullableString(w, "scope", result.Scope);
                CliJson.WriteNullableInt(w, "expires_in", result.ExpiresInSeconds);
                CliJson.WriteNullableDateTime(w, "expires_utc", result.ExpiresUtc);
                w.WriteEndObject();
            }));
        else
            stdout.WriteLine(result.AccessToken);

        return saved ? ExitCodes.Ok : ExitCodes.Failure;
    }

    private static int RunInspect(
        List<string> positionals, string? workspace, bool json,
        TextWriter stdout, TextWriter stderr, CliServices services)
    {
        if (positionals.Count > 2)
            throw new CliUsageException("Usage: certapi token inspect [<jwt-or-origin>] [--workspace <file>] [--json]");

        string? arg = positionals.Count == 2 ? positionals[1] : null;
        if (arg is not null && JwtInspector.LooksLikeJwt(arg))
        {
            if (!JwtInspector.TryParse(arg, out var jwt, out var err))
                throw new CliDataException(err ?? "Could not parse JWT.");
            if (json) stdout.WriteLine(ReportWriter.Write(jwt!, ReportJson.Jwt, indented: true));
            else stdout.WriteLine(JwtInspector.FormatText(jwt!));
            return ExitCodes.Ok;
        }

        var state = CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        var tokens = state.SessionTokens;
        if (arg is not null)
        {
            string? wantedOrigin = TokenService.OriginOf(arg);
            var match = tokens.FirstOrDefault(t =>
                (wantedOrigin is not null && t.Origin.Equals(wantedOrigin, StringComparison.OrdinalIgnoreCase)) ||
                t.Origin.Equals(arg, StringComparison.OrdinalIgnoreCase) ||
                t.Origin.Contains(arg, StringComparison.OrdinalIgnoreCase));
            if (match is null)
                throw new CliDataException($"No stored token matches '{arg}' (and it is not a JWT).");
            if (!JwtInspector.TryParse(match.Token, out var jwt, out var err))
                throw new CliDataException($"Stored token for {match.Origin} is opaque (not a JWT): {err}");
            if (json)
                stdout.WriteLine(CliJson.WriteIndented(w =>
                {
                    w.WriteStartObject();
                    w.WriteString("origin", match.Origin);
                    w.WriteString("source", match.Source);
                    w.WritePropertyName("jwt");
                    ReportWriter.Write(w, jwt!, ReportJson.Jwt);
                    w.WriteEndObject();
                }));
            else
            {
                stdout.WriteLine($"Origin:  {match.Origin}  (source: {match.Source})");
                stdout.WriteLine(JwtInspector.FormatText(jwt!));
            }
            return ExitCodes.Ok;
        }

        if (tokens.Count == 0)
        {
            stderr.WriteLine("No captured session tokens in workspace.");
            return ExitCodes.Ok;
        }

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartArray();
                foreach (var t in tokens)
                {
                    w.WriteStartObject();
                    w.WriteString("origin", t.Origin);
                    w.WriteString("source", t.Source);
                    w.WriteString("capturedUtc", t.CapturedUtc);
                    CliJson.WriteNullableDateTime(w, "expiresUtc", t.ExpiresUtc);
                    w.WritePropertyName("jwt");
                    if (JwtInspector.TryParse(t.Token, out var info, out _) && info is not null)
                        ReportWriter.Write(w, info, ReportJson.Jwt);
                    else
                        w.WriteNullValue();
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }));
            return ExitCodes.Ok;
        }

        for (int i = 0; i < tokens.Count; i++)
        {
            var t = tokens[i];
            if (i > 0) stdout.WriteLine();
            stdout.WriteLine($"=== {t.Origin}  ({t.Source}) ===");
            if (JwtInspector.TryParse(t.Token, out var info, out _))
                stdout.WriteLine(JwtInspector.FormatText(info!));
            else
                stdout.WriteLine($"Opaque token ({t.Token.Length} chars), captured {t.CapturedUtc.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)} UTC");
        }
        return ExitCodes.Ok;
    }

    private static bool SaveToken(OAuthTokenResult result, IReadOnlyList<string> forUrls,
        string? workspace, CliServices services, TextWriter stderr)
    {
        var origins = forUrls.Select(TokenService.OriginOf).OfType<string>().ToList();
        DateTime capturedUtc = DateTime.UtcNow;
        try
        {
            // Read and written under the workspace lock, so a save another process made meanwhile
            // is kept. A --workspace file that doesn't exist yet is created (like `send --capture`);
            // a missing live state is read as an empty one.
            CliWorkspace.Update(workspace, services.LiveStatePath, state =>
            {
                foreach (string origin in origins)
                {
                    state.SessionTokens.RemoveAll(t => t.Origin == origin);
                    state.SessionTokens.Add(new SessionToken
                    {
                        Origin = origin,
                        Token = result.AccessToken!,
                        Source = "oauth",
                        CapturedUtc = capturedUtc,
                        ExpiresUtc = result.ExpiresUtc
                    });
                }
            }, stderr, createIfMissing: workspace is not null);
            stderr.WriteLine("saved the token for " + string.Join(", ", origins));
            return true;
        }
        catch (CliDataException ex) { stderr.WriteLine($"error: could not load state to save the token ({ex.Message})"); }
        catch (Exception ex) { stderr.WriteLine($"error: could not save the token: {ex.Message}"); }
        return false;
    }

    private static OAuthGrant ParseGrant(string? raw) => raw?.ToLowerInvariant() switch
    {
        null or "" or "client_credentials" or "client-credentials" or "cc" => OAuthGrant.ClientCredentials,
        "password" or "pw" => OAuthGrant.Password,
        "refresh" or "refresh_token" or "refresh-token" => OAuthGrant.RefreshToken,
        "device" or "device_code" or "device-code" => OAuthGrant.DeviceCode,
        "code" or "authorization_code" or "authorization-code" or "pkce" => OAuthGrant.AuthorizationCode,
        _ => throw new CliUsageException($"unknown --grant '{raw}'. Use client_credentials, password, refresh, device, or code.")
    };

    private static string GrantLabel(OAuthGrant g) => g switch
    {
        OAuthGrant.ClientCredentials => "client credentials",
        OAuthGrant.Password => "password",
        OAuthGrant.RefreshToken => "refresh token",
        OAuthGrant.DeviceCode => "device code",
        OAuthGrant.AuthorizationCode => "browser sign-in",
        _ => g.ToString()
    };

    private static Pkcs11SigningContext OpenPkcs11(string modulePath, ulong? slotId, string? label, string? pin)
    {
        try { return Pkcs11Signer.Open(modulePath, slotId, label, pin); }
        catch (Exception ex) { throw new CliDataException($"PKCS#11 signer error: {ex.Message}"); }
    }
}
