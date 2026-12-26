using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>The OAuth 2.0 grant types this client can run against a token endpoint.</summary>
public enum OAuthGrant { ClientCredentials, Password, RefreshToken, AuthorizationCode, DeviceCode }

/// <summary>How the client authenticates to the token endpoint.</summary>
public enum OAuthClientAuth
{
    /// <summary>client_id / client_secret in the form body (client_secret_post).</summary>
    Body,
    /// <summary>HTTP Basic with client_id:client_secret, each form-encoded first (client_secret_basic,
    /// RFC 6749 section 2.3.1).</summary>
    Basic,
    /// <summary>The same with both as they are, for a server that does not decode them.</summary>
    BasicRaw,
    /// <summary>A JWT client assertion signed with the client certificate's private key
    /// (private_key_jwt, RFC 7523). No secret exists; the key can stay in the Windows store.</summary>
    PrivateKeyJwt,
    /// <summary>The TLS client certificate itself authenticates the client (RFC 8705
    /// tls_client_auth / self_signed_tls_client_auth); only client_id is sent.</summary>
    TlsClientAuth
}

/// <summary>Everything needed to ask a token endpoint for a token. Only the fields a given grant
/// uses need to be set (e.g. Username/Password for the password grant).</summary>
public sealed record OAuthRequest
{
    public OAuthGrant Grant { get; init; }
    public string TokenEndpoint { get; init; } = "";
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public OAuthClientAuth ClientAuth { get; init; } = OAuthClientAuth.Body;
    public string? Scope { get; init; }

    // Password grant.
    public string? Username { get; init; }
    public string? Password { get; init; }

    // Refresh-token grant.
    public string? RefreshToken { get; init; }

    // Authorization-code grant.
    public string? Code { get; init; }
    public string? RedirectUri { get; init; }
    public string? CodeVerifier { get; init; }   // PKCE

    // Device-code grant (RFC 8628).
    public string? DeviceAuthorizationEndpoint { get; init; }
    public string? DeviceCode { get; init; }

    /// <summary>Extra form parameters (audience, resource, custom vendor fields).</summary>
    public IReadOnlyList<KeyValuePair<string, string>>? ExtraParams { get; init; }

    /// <summary>For <see cref="OAuthClientAuth.PrivateKeyJwt"/>: the assertion's audience, when the
    /// server wants something other than the token endpoint (some want their issuer URL).</summary>
    public string? AssertionAudience { get; init; }
}

/// <summary>The outcome of a token request. <see cref="Success"/> is true only when the endpoint
/// returned an access token; otherwise <see cref="Error"/> carries the reason.</summary>
public sealed record OAuthTokenResult(
    bool Success,
    string? AccessToken,
    string? TokenType,
    string? RefreshToken,
    string? Scope,
    DateTime? ExpiresUtc,
    int? ExpiresInSeconds,
    string? Error,
    string? ErrorDescription,
    string RawResponse)
{
    /// <summary>A one-line reason for a failure, combining the error code and description.</summary>
    public string FailureMessage =>
        Error is null ? "The token endpoint did not return an access_token."
        : ErrorDescription is { Length: > 0 } d ? $"{Error}: {d}" : Error;
}

/// <summary>Runs the non-interactive OAuth 2.0 grants against a token endpoint and parses the token
/// response. The request can carry a client certificate (mTLS token endpoints are supported) and
/// the same insecure option as any other request.</summary>
public static class OAuthClient
{
    public static async Task<OAuthTokenResult> RequestTokenAsync(
        OAuthRequest req,
        X509Certificate2? clientCertificate = null,
        bool ignoreServerCertificateErrors = false,
        TransportOptions? transport = null,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        CancellationToken ct = default,
        AsymmetricAlgorithm? signingKey = null)
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", GrantType(req.Grant))
        };

        switch (req.Grant)
        {
            case OAuthGrant.Password:
                Add(form, "username", req.Username);
                Add(form, "password", req.Password);
                break;
            case OAuthGrant.RefreshToken:
                Add(form, "refresh_token", req.RefreshToken);
                break;
            case OAuthGrant.AuthorizationCode:
                Add(form, "code", req.Code);
                Add(form, "redirect_uri", req.RedirectUri);
                Add(form, "code_verifier", req.CodeVerifier);
                break;
            case OAuthGrant.DeviceCode:
                Add(form, "device_code", req.DeviceCode);
                break;
        }
        Add(form, "scope", req.Scope);

        // client_secret_post puts the credentials in the body; client_secret_basic uses a header.
        // A public client (PKCE, no secret) still sends its client_id in the body.
        if (req.ClientAuth == OAuthClientAuth.PrivateKeyJwt)
        {
            if (clientCertificate is null)
                return Failure("no_certificate", "private_key_jwt signs with the client certificate: give one (--cert).", "");
            if (string.IsNullOrEmpty(req.ClientId))
                return Failure("no_client_id", "private_key_jwt needs a client id.", "");
            string assertion;
            try
            {
                assertion = signingKey is not null
                    ? ClientAssertion.Create(clientCertificate, signingKey, req.ClientId, req.AssertionAudience ?? req.TokenEndpoint, DateTimeOffset.UtcNow)
                    : ClientAssertion.Create(clientCertificate, req.ClientId, req.AssertionAudience ?? req.TokenEndpoint, DateTimeOffset.UtcNow);
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or NotSupportedException)
            { return Failure("signing_failed", ex.Message, ""); }
            Add(form, "client_id", req.ClientId);
            Add(form, "client_assertion_type", ClientAssertion.Type);
            Add(form, "client_assertion", assertion);
        }
        else if (req.ClientAuth == OAuthClientAuth.TlsClientAuth)
        {
            if (clientCertificate is null)
                return Failure("no_certificate", "tls_client_auth authenticates with the client certificate: give one (--cert).", "");
            Add(form, "client_id", req.ClientId);
        }
        else if (req.ClientAuth == OAuthClientAuth.Body)
        {
            Add(form, "client_id", req.ClientId);
            Add(form, "client_secret", req.ClientSecret);
        }
        else if (req.ClientId is { Length: > 0 } && string.IsNullOrEmpty(req.ClientSecret))
        {
            Add(form, "client_id", req.ClientId);
        }

        if (req.ExtraParams is { } extra)
            foreach (var kv in extra) form.Add(kv);

        var options = transport ?? new TransportOptions();
        if (ignoreServerCertificateErrors) options = options with { IgnoreServerCertificateErrors = true };
        // Do not attach a private-key-less public certificate (e.g. direct PKCS#11 private_key_jwt)
        // to SocketsHttpHandler's TLS options, since Windows SChannel requires a CNG private key.
        var tlsCert = clientCertificate is { HasPrivateKey: true } ? clientCertificate : null;
        string? refused = null;
        var handler = StreamTransport.CreateHandler(tlsCert, options, trustServerCertificate,
            Uri.TryCreate(req.TokenEndpoint, UriKind.Absolute, out var tokenDestination) ? tokenDestination : null,
            why => refused = why);
        // Never followed: a token request's body is the client secret or the user's password, and
        // a 307 would replay it — and present the client certificate — wherever Location points.
        handler.AllowAutoRedirect = false;

        using var http = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(100) };
        using var message = new HttpRequestMessage(HttpMethod.Post, req.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(form)
        };
        message.Headers.TryAddWithoutValidation("Accept", "application/json");
        AddBasic(message, req);

        string raw;
        try
        {
            using var response = await http.SendAsync(message, ct);
            raw = TextOf(await response.Content.ReadAsByteArrayAsync(ct), response.Content);
            if ((int)response.StatusCode is >= 300 and < 400)
                return Failure("redirected",
                    $"The token endpoint answered {(int)response.StatusCode} pointing at {response.Headers.Location?.ToString() ?? "(no Location)"}. " +
                    "A token request is never sent on to another address — its body carries the secret; if that is the real endpoint, use it.", raw);
            return Parse(raw);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return Failure("timeout", "The token request timed out.", "");
        }
        catch (HttpRequestException ex)
        {
            return Failure("request_failed", refused ?? ex.Message, "");
        }
    }

    /// <summary>The text of an answer, whatever its charset is called: ReadAsStringAsync throws for a name .NET
    /// does not know (utf8), and the token in the answer, or the code it was given for, would be lost.</summary>
    private static string TextOf(byte[] body, HttpContent content)
    {
        string? contentType = content.Headers.NonValidated.TryGetValues("Content-Type", out var type) ? type.ToString() : null;
        return Encoding.UTF8.GetString(Utf8Json.Body(ResponseCharset.ToUtf8(body, contentType)).Span);
    }

    /// <summary>Runs the whole RFC 8628 device-authorization flow: asks the device endpoint for a
    /// code, hands the user instructions to <paramref name="onPrompt"/>, then polls the token
    /// endpoint at the server's stated interval until the user approves, refuses, or the code
    /// expires. `authorization_pending` keeps polling; `slow_down` adds five seconds per the RFC;
    /// anything else — a token or a terminal error — is the answer. The countdown is logical
    /// (expires_in minus the intervals actually waited), never a wall-clock race, and
    /// <paramref name="delay"/> exists so a test can run the flow with no waiting at all.</summary>
    public static async Task<OAuthTokenResult> RequestDeviceTokenAsync(
        OAuthRequest req,
        Action<OAuthDevicePrompt> onPrompt,
        X509Certificate2? clientCertificate = null,
        bool ignoreServerCertificateErrors = false,
        TransportOptions? transport = null,
        Func<X509Certificate2?, bool>? trustServerCertificate = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(req.DeviceAuthorizationEndpoint))
            return Failure("invalid_request", "The device grant needs a device-authorization endpoint.", "");
        delay ??= Task.Delay;

        var options = transport ?? new TransportOptions();
        if (ignoreServerCertificateErrors) options = options with { IgnoreServerCertificateErrors = true };
        string? refused = null;
        // Both endpoints are nearly always on one server; when they are not, there is no one destination.
        var handler = StreamTransport.CreateHandler(clientCertificate, options, trustServerCertificate,
            Uri.TryCreate(req.DeviceAuthorizationEndpoint, UriKind.Absolute, out var deviceUrl) &&
            Uri.TryCreate(req.TokenEndpoint, UriKind.Absolute, out var tokenUrl) && deviceUrl.Authority == tokenUrl.Authority ? deviceUrl : null,
            why => refused = why);
        // Never followed: a token request's body is the client secret or the user's password, and
        // a 307 would replay it — and present the client certificate — wherever Location points.
        handler.AllowAutoRedirect = false;
        using var http = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(100) };

        // ---- step 1: the device-authorization request ------------------------------------
        var form = new List<KeyValuePair<string, string>>();
        if (req.ClientAuth == OAuthClientAuth.Body || string.IsNullOrEmpty(req.ClientSecret))
            Add(form, "client_id", req.ClientId);
        Add(form, "scope", req.Scope);
        if (req.ExtraParams is { } extra) foreach (var kv in extra) form.Add(kv);

        string raw;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, req.DeviceAuthorizationEndpoint)
            { Content = new FormUrlEncodedContent(form) };
            message.Headers.TryAddWithoutValidation("Accept", "application/json");
            AddBasic(message, req);
            using var response = await http.SendAsync(message, ct);
            raw = TextOf(await response.Content.ReadAsByteArrayAsync(ct), response.Content);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return Failure("timeout", "The device-authorization request timed out.", "");
        }
        catch (HttpRequestException ex)
        {
            return Failure("request_failed", refused ?? ex.Message, "");
        }

        JsonElement device;
        try { device = JsonDocument.Parse(raw).RootElement; }
        catch (JsonException) { return Failure("invalid_response", "The device endpoint did not return JSON.", raw); }
        if (device.ValueKind != JsonValueKind.Object)
            return Failure("invalid_response", "The device response was not a JSON object.", raw);
        if (Str(device, "error") is { } deviceError)
            return new OAuthTokenResult(false, null, null, null, null, null, null,
                deviceError, Str(device, "error_description"), raw);

        string? deviceCode = Str(device, "device_code");
        string? userCode = Str(device, "user_code");
        string? verificationUri = Str(device, "verification_uri");
        if (deviceCode is null || userCode is null || verificationUri is null)
            return Failure("invalid_response",
                "The device response was missing device_code, user_code, or verification_uri.", raw);

        int interval = Int(device, "interval") ?? 5;
        int remaining = Int(device, "expires_in") ?? 1800;
        onPrompt(new OAuthDevicePrompt(
            userCode, verificationUri, Str(device, "verification_uri_complete"), interval, remaining));

        // ---- step 2: poll the token endpoint until the user decides ----------------------
        var poll = req with { Grant = OAuthGrant.DeviceCode, DeviceCode = deviceCode, Scope = null };
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            if (remaining <= 0)
                return Failure("expired_token", "The device code expired before the user approved it.", "");
            await delay(TimeSpan.FromSeconds(interval), ct);
            remaining -= Math.Max(interval, 1);

            var result = await RequestTokenAsync(poll, clientCertificate, ignoreServerCertificateErrors,
                transport, trustServerCertificate, ct);
            switch (result.Error)
            {
                case "authorization_pending":
                    continue;
                case "slow_down":
                    interval += 5;   // RFC 8628 §3.5: the polling interval MUST increase by 5 seconds
                    continue;
                default:
                    return result;   // a token, or a terminal error — either way, the answer
            }
        }
    }

    private static OAuthTokenResult Parse(string raw)
    {
        JsonElement root;
        try { root = JsonDocument.Parse(raw).RootElement; }
        catch (JsonException) { return Failure("invalid_response", "The token endpoint did not return JSON.", raw); }

        if (root.ValueKind != JsonValueKind.Object)
            return Failure("invalid_response", "The token response was not a JSON object.", raw);

        if (Str(root, "error") is { } err)
            return new OAuthTokenResult(false, null, null, null, null, null, null,
                err, Str(root, "error_description"), raw);

        string? access = Str(root, "access_token");
        if (string.IsNullOrEmpty(access))
            return Failure(null, null, raw);

        int? expiresIn = Int(root, "expires_in");
        DateTime? expiresUtc = expiresIn is { } s ? DateTime.UtcNow.AddSeconds(s) : null;

        return new OAuthTokenResult(
            true, access, Str(root, "token_type"), Str(root, "refresh_token"),
            Str(root, "scope"), expiresUtc, expiresIn, null, null, raw);
    }

    private static void AddBasic(HttpRequestMessage message, OAuthRequest req)
    {
        if (req.ClientAuth is not (OAuthClientAuth.Basic or OAuthClientAuth.BasicRaw) || req.ClientId is not { Length: > 0 }) return;
        string pair = req.ClientAuth == OAuthClientAuth.BasicRaw ? $"{req.ClientId}:{req.ClientSecret}" : FormEncoded(req.ClientId) + ":" + FormEncoded(req.ClientSecret);
        message.Headers.TryAddWithoutValidation("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(pair)));
    }

    /// <summary>A value as a form carries it: percent-encoded, a space as '+'.</summary>
    internal static string FormEncoded(string? value) => Uri.EscapeDataString(value ?? "").Replace("%20", "+");

    private static OAuthTokenResult Failure(string? error, string? desc, string raw) =>
        new(false, null, null, null, null, null, null, error, desc, raw);

    private static string GrantType(OAuthGrant g) => g switch
    {
        OAuthGrant.ClientCredentials => "client_credentials",
        OAuthGrant.Password => "password",
        OAuthGrant.RefreshToken => "refresh_token",
        OAuthGrant.AuthorizationCode => "authorization_code",
        OAuthGrant.DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
        _ => "client_credentials"
    };

    private static void Add(List<KeyValuePair<string, string>> form, string key, string? value)
    {
        if (!string.IsNullOrEmpty(value)) form.Add(new(key, value));
    }

    private static string? Str(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int? Int(JsonElement o, string name)
    {
        if (!o.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n;
        if (v.ValueKind == JsonValueKind.String && int.TryParse(v.GetString(), out var s)) return s;
        return null;
    }
}

/// <summary>What the user must be told for a device-code flow to proceed: visit the URI, enter the
/// code (or just visit the complete form when the server offers one).</summary>
public sealed record OAuthDevicePrompt(
    string UserCode, string VerificationUri, string? VerificationUriComplete,
    int IntervalSeconds, int ExpiresInSeconds);

/// <summary>Helpers for the interactive authorization-code grant: PKCE (RFC 7636) and building the
/// authorization URL that a browser is sent to.</summary>
public static class OAuthAuthorization
{
    /// <summary>A fresh, high-entropy PKCE code verifier (RFC 7636 §4.1) — 43 base64url chars.</summary>
    public static string CreateCodeVerifier()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Base64Url(bytes);
    }

    /// <summary>The S256 code challenge for a verifier: base64url(SHA-256(verifier)).</summary>
    public static string CodeChallenge(string verifier) =>
        Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    /// <summary>An opaque state / nonce value for CSRF protection on the redirect.</summary>
    public static string CreateState() => Base64Url(RandomNumberGenerator.GetBytes(16));

    /// <summary>Build the authorization endpoint URL a browser is redirected to. When
    /// <paramref name="codeChallenge"/> is given, PKCE (S256) parameters are added.</summary>
    public static string BuildAuthorizationUrl(
        string authorizationEndpoint, string clientId, string redirectUri,
        string? scope, string state, string? codeChallenge)
    {
        var q = new List<KeyValuePair<string, string>>
        {
            new("response_type", "code"),
            new("client_id", clientId),
            new("redirect_uri", redirectUri),
            new("state", state)
        };
        if (!string.IsNullOrEmpty(scope)) q.Add(new("scope", scope));
        if (!string.IsNullOrEmpty(codeChallenge))
        {
            q.Add(new("code_challenge", codeChallenge));
            q.Add(new("code_challenge_method", "S256"));
        }
        string sep = authorizationEndpoint.Contains('?') ? "&" : "?";
        string query = string.Join("&", q.Select(kv =>
            $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        return authorizationEndpoint + sep + query;
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>What came back on the OAuth redirect: the authorization code and state, or an error.</summary>
public sealed record OAuthRedirectResult(string? Code, string? State, string? Error, string? ErrorDescription);

/// <summary>A tiny loopback listener for the authorization-code redirect. It waits on
/// 127.0.0.1:&lt;port&gt; for the browser callback, reads the <c>code</c>/<c>state</c> (or an
/// <c>error</c>) from the query, and serves a plain "you can close this tab" page. A browser also
/// opens connections it does not use and asks for an icon, before or after: what has neither a code
/// nor an error is not the callback, and does not end the wait.</summary>
public static class OAuthRedirect
{
    /// <summary>Reserve a free loopback port for a redirect URI before the browser is launched.</summary>
    public static int FreeLoopbackPort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    public static async Task<OAuthRedirectResult> WaitForCodeAsync(int port, CancellationToken ct = default)
    {
        var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        // Also ends the connections still open when the callback has been answered.
        using var over = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var callback = new TaskCompletionSource<OAuthRedirectResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            while (true)
            {
                var accepted = listener.AcceptTcpClientAsync(over.Token).AsTask();
                if (await Task.WhenAny(callback.Task, accepted) == callback.Task) return await callback.Task;
                _ = AnswerAsync(await accepted, callback, over.Token);
            }
        }
        finally
        {
            over.Cancel();
            try { listener.Stop(); } catch { /* ignore */ }
        }
    }

    /// <summary>Answers one connection, and hands over its request when that is the callback.</summary>
    private static async Task AnswerAsync(TcpClient client, TaskCompletionSource<OAuthRedirectResult> callback, CancellationToken ct)
    {
        OAuthRedirectResult? result = null;
        try
        {
            using var _ = client;
            await using var stream = client.GetStream();

            var buffer = new byte[8192];
            var sb = new StringBuilder();
            while (sb.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal) < 0)
            {
                int n = await stream.ReadAsync(buffer, ct);
                if (n == 0) break;
                sb.Append(Encoding.ASCII.GetString(buffer, 0, n));
                if (sb.Length > 65536) break;   // a redirect line is small; guard against a flood
            }
            if (sb.Length == 0) return;

            string requestLine = sb.ToString().Split("\r\n")[0];
            result = ParseRedirect(requestLine);

            string body = result is null ? ""
                : result.Error is null
                ? "<!doctype html><html><body style='font-family:sans-serif;padding:2rem'>" +
                  "<h2>Authorization complete</h2><p>You can close this tab and return to certapi.</p></body></html>"
                : "<!doctype html><html><body style='font-family:sans-serif;padding:2rem'>" +
                  $"<h2>Authorization failed</h2><p>{WebUtility.HtmlEncode(result.ErrorDescription ?? result.Error)}</p></body></html>";
            var bytes = Encoding.UTF8.GetBytes(body);
            string head =
                $"HTTP/1.1 {(result is null ? "404 Not Found" : "200 OK")}\r\nContent-Type: text/html; charset=utf-8\r\n" +
                $"Content-Length: {bytes.Length}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head), ct);
            await stream.WriteAsync(bytes, ct);
            await stream.FlushAsync(ct);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // A connection that broke. One that had brought the code by then has done its part.
        }
        finally { if (result is not null) callback.TrySetResult(result); }
    }

    /// <summary>What a request carries of the answer to the sign-in; null when it is some other request.</summary>
    private static OAuthRedirectResult? ParseRedirect(string requestLine)
    {
        // e.g. "GET /callback?code=abc&state=xyz HTTP/1.1"
        var parts = requestLine.Split(' ');
        if (parts.Length < 2) return null;
        string target = parts[1];
        int q = target.IndexOf('?');
        if (q < 0) return null;

        string? code = null, state = null, error = null, desc = null;
        foreach (var pair in target[(q + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string key = Uri.UnescapeDataString((eq >= 0 ? pair[..eq] : pair).Replace('+', ' '));
            string val = eq >= 0 ? Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' ')) : "";
            switch (key)
            {
                case "code": code = val; break;
                case "state": state = val; break;
                case "error": error = val; break;
                case "error_description": desc = val; break;
            }
        }
        return error is null && code is null ? null : new(code, state, error, desc);
    }
}


/// <summary>RFC 7523 client assertions signed by a certificate's private key — the form Microsoft
/// Entra ID, Okta, Ping and Keycloak call "certificate credentials". RS256 for an RSA key (what
/// Entra requires), ES256/384/512 for an EC key. The header names the certificate by its SHA-1 and
/// SHA-256 thumbprints (x5t, x5t#S256), which is how the server finds the key it registered.</summary>
public static class ClientAssertion
{
    public const string Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    public static string Create(X509Certificate2 certificate, string clientId, string audience, DateTimeOffset now)
    {
        if (certificate.GetRSAPrivateKey() is { } rsa)
        {
            using (rsa) return Create(certificate, rsa, clientId, audience, now);
        }
        if (certificate.GetECDsaPrivateKey() is { } ec)
        {
            using (ec) return Create(certificate, ec, clientId, audience, now);
        }
        throw new InvalidOperationException("The certificate has no RSA or EC private key this machine can sign with.");
    }

    /// <summary>Creates a signed RFC 7523 <c>private_key_jwt</c> client assertion using an external
    /// <see cref="AsymmetricAlgorithm"/> (for example, a non-extractable <see cref="Pkcs11Rsa"/> or
    /// <see cref="Pkcs11ECDsa"/> hardware signer) paired with <paramref name="certificate"/>'s public
    /// thumbprints.</summary>
    public static string Create(X509Certificate2 certificate, AsymmetricAlgorithm signingKey, string clientId, string audience, DateTimeOffset now)
    {
        string alg;
        Func<byte[], byte[]> sign;
        if (signingKey is RSA rsa)
        {
            alg = "RS256";
            sign = data => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        else if (signingKey is ECDsa ec)
        {
            int bits = ec.KeySize;
            (alg, var hash) = bits switch { <= 256 => ("ES256", HashAlgorithmName.SHA256), <= 384 => ("ES384", HashAlgorithmName.SHA384), _ => ("ES512", HashAlgorithmName.SHA512) };
            sign = data => ec.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else throw new NotSupportedException($"Unsupported signing key algorithm: {signingKey.GetType().Name}.");

        long iat = now.ToUnixTimeSeconds();
        byte[] headerBytes;
        using (var ms = new MemoryStream())
        {
            using (var w = new Utf8JsonWriter(ms))
            {
                w.WriteStartObject();
                w.WriteString("alg", alg);
                w.WriteString("typ", "JWT");
                w.WriteString("x5t", B64Url(certificate.GetCertHash(HashAlgorithmName.SHA1)));
                w.WriteString("x5t#S256", B64Url(certificate.GetCertHash(HashAlgorithmName.SHA256)));
                w.WriteEndObject();
            }
            headerBytes = ms.ToArray();
        }
        byte[] payloadBytes;
        using (var ms = new MemoryStream())
        {
            using (var w = new Utf8JsonWriter(ms))
            {
                w.WriteStartObject();
                w.WriteString("iss", clientId);
                w.WriteString("sub", clientId);
                w.WriteString("aud", audience);
                w.WriteString("jti", Guid.NewGuid().ToString());
                w.WriteNumber("iat", iat);
                w.WriteNumber("nbf", iat);
                w.WriteNumber("exp", iat + 300);
                w.WriteEndObject();
            }
            payloadBytes = ms.ToArray();
        }
        string signingInput = B64Url(headerBytes) + "." + B64Url(payloadBytes);
        return signingInput + "." + B64Url(sign(Encoding.ASCII.GetBytes(signingInput)));
    }

    /// <summary>Whether a JWT access token is bound to <paramref name="certificate"/> (RFC 8705
    /// cnf.x5t#S256): true or false when it carries a binding, null when it carries none or is not
    /// a JWT at all — most tokens are opaque to their client, and that is allowed.</summary>
    public static bool? BoundTo(string accessToken, X509Certificate2 certificate)
    {
        var parts = accessToken.Split('.');
        if (parts.Length != 3) return null;
        try
        {
            string b64 = parts[1].Replace('-', '+').Replace('_', '/');
            b64 = b64.PadRight((b64.Length + 3) / 4 * 4, '=');
            using var doc = JsonDocument.Parse(Convert.FromBase64String(b64));
            if (!doc.RootElement.TryGetProperty("cnf", out var cnf) || cnf.ValueKind != JsonValueKind.Object ||
                !cnf.TryGetProperty("x5t#S256", out var bound) || bound.ValueKind != JsonValueKind.String) return null;
            return bound.GetString() == B64Url(certificate.GetCertHash(HashAlgorithmName.SHA256));
        }
        catch (Exception ex) when (ex is FormatException or JsonException) { return null; }
    }

    private static string B64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
