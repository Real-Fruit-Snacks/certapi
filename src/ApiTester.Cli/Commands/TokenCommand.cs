using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class TokenCommand
{
    public const string Help = """
        Usage: certapi token [options]
               certapi token inspect [<jwt-or-origin>] [--workspace <file>] [--json]

        Fetch an OAuth 2.0 access token from a token endpoint, or inspect a JWT offline without
        sending it to an external decoder. By default the fetched access token is printed to
        stdout; --save stores it so later `certapi send` calls attach it automatically.

        Grant (default client_credentials):
          --grant client_credentials   Machine-to-machine (client id + secret)
          --grant password             Resource-owner password (--username / --password)
          --grant refresh              Exchange a --refresh-token for a new access token
          --grant device               Device-code flow (RFC 8628): prints a verification URL and
                                       code, then polls until you approve in a browser anywhere.
                                       Needs --device-url and --client-id; Ctrl+C abandons it.
          --grant code                 Browser sign-in (authorization code with PKCE): opens the
                                       browser at --authorize-url, catches the redirect on
                                       http://127.0.0.1:<port>/ and exchanges the code. Needs
                                       --authorize-url and --client-id

        Endpoint & client:
          --token-url <url>            The token endpoint (required)
          --device-url <url>           The device-authorization endpoint (device grant only)
          --client-id <id>
          --client-secret <secret>
          --client-auth <how>          How the client proves who it is:
                                         body (default)   client_id and client_secret in the form
                                         basic            client_id:client_secret as HTTP Basic
                                         private_key_jwt  a JWT signed with --cert's private key
                                                          (RFC 7523; no secret — Entra ID, Okta,
                                                          Ping and Keycloak "certificate credentials")
                                         tls_client_auth  the TLS client certificate itself
                                                          (RFC 8705); only client_id is sent
          --assertion-aud <aud>        private_key_jwt's audience, when not the token endpoint
          --authorize-url <url>        The authorization endpoint (code grant)
          --redirect-port <n>          Loopback port for the code grant's redirect (default: any
                                       free port; register http://127.0.0.1:<n>/ with the server)
          --no-browser                 Print the sign-in URL instead of opening the browser
          --scope "<a b c>"            Space-separated scopes
          --username <u> / --password <p>   For the password grant
          --refresh-token <t>          For the refresh grant
          --param k=v                  Extra form parameter (audience, resource, …); repeatable

        Reuse:
          --save                       Store the access token for reuse by `certapi send`
          --for <api-url>              API origin the saved token applies to (repeatable; required
                                       with --save). e.g. --for https://api.example.com
          --workspace <file>           Save into a workspace file instead of the live state

        TLS / certificates (the token endpoint itself may require mTLS):
          --cert <thumb|subject>  --cert-file <path>  --cert-password <pw>  --key-file <path>
          -E <file[:password]>
          --cert-issuer <substr>  --cert-serial <hex>  --cert-pin <pin> (or CERTAPI_CERT_PIN)
          --store <location>      --insecure
          --pkcs11-module <path>  Sign private_key_jwt assertions directly via PKCS#11 C_Sign
                                  (YubiKey PIV, OpenSC, SoftHSM2 — private key stays on token)
          --pkcs11-slot <id>      PKCS#11 token slot ID (requires --pkcs11-module)
          --pkcs11-label <label>  PKCS#11 CKA_LABEL / ID / thumbprint selector (requires --pkcs11-module)
        A token endpoint pinned with `certapi trust add` needs no --insecure.

        """ + "\n" + TransportFlags.StreamHelp + "\n" + """

        Output:
          --json                       Print the full token result (access/refresh/expiry/scope)
          -q, --quiet                  No notes on stderr

        Global: --debug and --log-file <path> work here too.

        Examples:
          # Client-credentials, print the token
          certapi token --token-url https://auth.example.com/token \
              --client-id app --client-secret s3cret --scope "api.read api.write"

          # Fetch and store it so subsequent sends to the API attach it automatically
          certapi token --token-url https://auth.example.com/token --client-id app \
              --client-secret s3cret --save --for https://api.example.com
          certapi send https://api.example.com/orders

        Exit 0 on a token, 1 if the endpoint returned an error, 2/3 on usage/data errors.
        """;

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
            "private_key_jwt" or "jwt" => OAuthClientAuth.PrivateKeyJwt,
            "tls_client_auth" or "self_signed_tls_client_auth" or "mtls" => OAuthClientAuth.TlsClientAuth,
            var other => throw new CliUsageException($"--client-auth is body, basic, private_key_jwt or tls_client_auth, got '{other}'.")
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
        string? workspace = args.Value("--workspace");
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
        if (services.SafeMode)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("token (OAuth token POST / workspace mutation)"));
        if (positionals.Count >= 1 && positionals[0].Equals("inspect", StringComparison.OrdinalIgnoreCase))
        {
            if (pkcs11Module is not null || pkcs11SlotRaw is not null || pkcs11Label is not null)
                throw new CliUsageException("--pkcs11-* options do not apply to 'token inspect'.");
            return RunInspect(positionals, workspace, json, stdout, stderr, services);
        }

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
        if (save && forUrls.Count == 0)
            throw new CliUsageException("--save needs at least one --for <api-url> so the token can be scoped to an origin.");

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
        var trustState = workspace is not null && !System.IO.File.Exists(workspace)
            ? new AppState()
            : CliWorkspace.Load(workspace, services.LiveStatePath, stderr);
        Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool> trust = c =>
            c is not null &&
            (TrustService.IsTrusted(trustState, TokenService.HostOf(tokenUrl), c, TrustContext.CurrentChain) ||
             (deviceUrl is not null && TrustService.IsTrusted(trustState, TokenService.HostOf(deviceUrl), c, TrustContext.CurrentChain)));

        using var pkcs11 = string.IsNullOrWhiteSpace(pkcs11Module)
            ? null
            : OpenPkcs11(pkcs11Module, pkcs11Slot, pkcs11Label, pkcs11Pin);
        var effectiveCert = pkcs11?.PublicCertificate ?? cert;

        services.Log.Debug($"OAuth {grant} → {MarkdownSecrets.RedactUrl(tokenUrl)} · client {clientId ?? "—"} · auth {clientAuth} · cert {(effectiveCert is null ? "none" : effectiveCert.Subject)}");
        if (!quiet) stderr.WriteLine($"requesting a token ({GrantLabel(grant)}) from {tokenUrl} …");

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
            services.Log.Debug("token endpoint response: " + result.RawResponse);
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

        if (save)
        {
            SaveToken(result, forUrls, workspace, services, stderr);
        }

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

        return ExitCodes.Ok;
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
            if (json) stdout.WriteLine(JsonSerializer.Serialize(jwt!, CliIndentedJsonContext.Default.JwtInfo));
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
                    JsonSerializer.Serialize(w, jwt!, CliIndentedJsonContext.Default.JwtInfo);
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
                        JsonSerializer.Serialize(w, info, CliIndentedJsonContext.Default.JwtInfo);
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
                stdout.WriteLine($"Opaque token ({t.Token.Length} chars), captured {t.CapturedUtc:yyyy-MM-dd HH:mm:ss} UTC");
        }
        return ExitCodes.Ok;
    }

    private static void SaveToken(OAuthTokenResult result, IReadOnlyList<string> forUrls,
        string? workspace, CliServices services, TextWriter stderr)
    {
        var origins = new List<string>();
        foreach (var url in forUrls)
        {
            if (TokenService.OriginOf(url) is not { } origin)
            {
                stderr.WriteLine($"warning: --for '{url}' is not an http(s) URL — skipped");
                continue;
            }
            origins.Add(origin);
        }

        if (origins.Count == 0) return;
        if (workspace is null && services.IsGuiRunning())
        {
            stderr.WriteLine("note: the GUI is running — the token was not saved (it would overwrite it on close).");
            return;
        }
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
        }
        catch (CliDataException ex) { stderr.WriteLine($"warning: could not load state to save the token ({ex.Message})"); }
        catch (Exception ex) { stderr.WriteLine($"warning: could not save the token: {ex.Message}"); }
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
